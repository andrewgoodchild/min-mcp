//! Composite workflows: linear step chains run as one tool call. Which step
//! runs next, and whether to run one again, is in `workflow_core`, and is
//! proved (`proofs/`).

use super::*;
use crate::backend::Reach;
use crate::workflow_core::{Again, Next, Outcome, Run, Step};

/// Before a read is sent again. Doubles each time.
const RETRY_PAUSE: std::time::Duration = std::time::Duration::from_millis(250);

impl Surface {
    /// Run a composite: each step resolves its inputs from the workflow inputs +
    /// prior step outputs, calls its tool, and extracts named outputs. One
    /// upstream chain, one round-trip for the agent. A failed step aborts, and
    /// the failure says which earlier steps already took effect (see
    /// [`workflow_failure`]). The client's request `_meta` rides on every
    /// step: each is a call made on its behalf.
    pub(super) async fn execute_workflow(
        &self,
        caller: &Caller,
        wf: &crate::config::Workflow,
        mut inputs: Value,
        fields: &[String],
        meta: Option<&Map<String, Value>>,
    ) -> Result<Value> {
        // Before the first step: found missing at step two, a required input has
        // already cost step one's write. Not under `preflight: false`, which is
        // for upstream schemas that overstate their needs; this one is ours.
        decode_stringified(&wf.inputs, &mut inputs);
        if let Some(e) = input_error(&wf.inputs, &inputs) {
            self.log_event(caller, "workflow", json!({"workflow": wf.id, "steps": wf.steps.len(), "refused": "inputs"}));
            return Ok(text_result(format!("PREFLIGHT_ERROR: {e}"), true));
        }
        let mut outs: HashMap<String, Value> = HashMap::new();
        // As the tools are listed now, for the whole run.
        let writes: Vec<bool> = wf.steps.iter().map(|s| self.step_writes(&s.tool)).collect();
        let mut run = Run::new(
            wf.steps.iter().zip(&writes).map(|(s, &writes)| Step { writes, retries: s.retries }).collect(),
        );
        let mut failure = (String::new(), Reach::NotSent);
        let mut pause = RETRY_PAUSE;
        loop {
            let i = match run.next() {
                Next::Call(i) => i,
                Next::Finished => break,
                Next::Stopped(i) => {
                    let (error, reach) = failure;
                    let report = workflow_failure(wf, i, &error, reach, &outs, &writes, run.run_again());
                    self.log_event(
                        caller,
                        "workflow",
                        json!({
                            "workflow": wf.id, "steps": wf.steps.len(), "failed_step": wf.steps[i].id,
                            "failed_step_outcome": reach.outcome(), "completed": i,
                        }),
                    );
                    return Ok(text_result(format!("WORKFLOW_FAILED: {report}"), true));
                }
            };
            let step = &wf.steps[i];
            let args = resolve_input(&step.input, &inputs, &outs);
            // A transport-level Err is folded into the same failure report: by
            // then earlier steps may have written, and the agent must hear which.
            failure = match self.dispatch_reach(caller, &step.tool, args, &[], meta, None).await {
                Ok((r, _)) if !r.get("isError").and_then(Value::as_bool).unwrap_or(false) => {
                    let payload = result_payload(&r, self.tool_from_spec(&step.tool));
                    for (name, path) in &step.output {
                        if let Some(v) = get_path(&payload, path) {
                            outs.insert(format!("{}.{}", step.id, name), v.clone());
                        }
                    }
                    run.report(Outcome::Done);
                    pause = RETRY_PAUSE;
                    continue;
                }
                Ok((r, reach)) => (result_text(&r).to_string(), reach),
                Err(e) => (format!("{e:#}"), Reach::NoAnswer),
            };
            run.report(match failure.1 {
                Reach::NoAnswer => Outcome::Lost,
                Reach::NotSent | Reach::Answered => Outcome::Failed,
            });
            if matches!(run.next(), Next::Call(_)) {
                tokio::time::sleep(pause).await;
                pause *= 2;
            }
        }
        let mut final_out = Value::Object(
            wf.outputs.iter().map(|(name, expr)| (name.clone(), resolve_input(expr, &inputs, &outs))).collect(),
        );
        if !fields.is_empty() {
            final_out = crate::project::project(&final_out, fields);
        }
        self.log_event(caller, "workflow", json!({"workflow": wf.id, "steps": wf.steps.len()}));
        Ok(text_result(final_out.to_string(), false))
    }

    /// Reads only on the upstream's own read-only signal; anything else is
    /// assumed to write. Stricter than the read cache, which also treats an
    /// overlay `cacheable: true` as a read: a re-run verdict must not lean on
    /// an operator's caching opt-in.
    fn step_writes(&self, tool_id: &str) -> bool {
        self.def_for(tool_id).and_then(|t| t.read_only) != Some(true)
    }
}

/// What a composite's `inputs` schema finds wrong with a call. Also catches a
/// `required` name the schema never describes under `properties`.
fn input_error(schema: &Value, inputs: &Value) -> Option<Value> {
    preflight_error(schema, inputs).or_else(|| {
        let required = schema.get("required")?.as_array()?;
        // A described one was judged above, null included.
        let described = |n: &str| schema.get("properties").is_some_and(|p| p.get(n).is_some());
        let missing = required
            .iter()
            .filter_map(Value::as_str)
            .find(|n| !described(n) && inputs.get(n).is_none_or(Value::is_null))?;
        Some(json!({
            "error": "missing_required_field", "field": missing, "required": true,
            "fix": format!("set {missing} in the arguments, then retry"),
        }))
    })
}

/// Room for the failed step's error text inside the failure report.
const WORKFLOW_ERROR_BUDGET: usize = 2_000;

/// The structured failure of a composite whose step `failed` did not succeed:
/// how it failed (`not_run` refused locally, `failed` the upstream answered
/// with an error, `unknown` sent with no answer so it may have taken effect),
/// which steps already ran (with their effect and extracted outputs, from
/// `outs`), which never ran, and what to do next. `writes` says which steps may
/// write, and `again` whether to run it again.
///
/// A composite is not a transaction. Before this, the agent got only
/// `failed at step "price"` and the natural move — re-run the composite —
/// repeats every write that already committed. The `fix` line is the point:
/// it says whether a re-run is safe, and when it is not, to finish the
/// remaining steps individually with the outputs already in hand.
pub(super) fn workflow_failure(
    wf: &crate::config::Workflow,
    failed: usize,
    error: &str,
    reach: Reach,
    outs: &HashMap<String, Value>,
    writes: &[bool],
    again: Again,
) -> Value {
    let step = &wf.steps[failed];
    let mut wrote: Vec<&str> = Vec::new();
    let completed: Vec<Value> = wf.steps[..failed]
        .iter()
        .zip(writes)
        .map(|(s, &writes)| {
            if writes {
                wrote.push(&s.id);
            }
            let e = if writes { "write" } else { "read" };
            let outputs: serde_json::Map<String, Value> = s
                .output
                .keys()
                .filter_map(|name| Some((name.clone(), outs.get(&format!("{}.{}", s.id, name))?.clone())))
                .collect();
            json!({"step": s.id, "tool": s.tool, "effect": e, "outputs": outputs})
        })
        .collect();
    let in_doubt = reach == Reach::NoAnswer && writes[failed];
    let mut fix = match again {
        Again::Repeats => format!(
            "Step(s) {wrote:?} already took effect upstream and are NOT rolled back. Do not re-run this \
             workflow — that repeats them. Fix the cause, then finish the failed and remaining steps \
             individually with call_tool, using the outputs above."
        ),
        Again::Unclear => "No earlier step wrote anything, but do not re-run this workflow until the failed step's state is known."
            .to_string(),
        Again::Safe => "No earlier step wrote anything, so re-running this workflow after fixing the cause repeats no effect."
            .to_string(),
    };
    if in_doubt {
        fix.push_str(&format!(
            " Step {:?} may or may not have completed, and may still be running; check state with a read before \
             retrying it, and if nothing shows yet, check again later.",
            step.id
        ));
    }
    // `fix` first and the error capped: the agent boundary truncates the
    // whole report to AGENT_RESULT_BUDGET, and an upstream's error body (an
    // HTML 502 page) must not push the one line that matters off the end.
    let error = budget_truncate(error.to_string(), WORKFLOW_ERROR_BUDGET, "…[truncated]");
    let not_run: Vec<Value> =
        wf.steps[failed + 1..].iter().map(|s| json!({"step": s.id, "tool": s.tool})).collect();
    json!({
        "workflow": wf.id,
        "fix": fix,
        "failed_step": {"step": step.id, "tool": step.tool, "outcome": reach.outcome(), "error": error},
        "completed": completed,
        "not_run": not_run,
    })
}

/// Resolve a workflow input template: substitute `$inputs.<path>` and
/// `$steps.<stepId>.<name>` string refs; recurse into objects/arrays; pass
/// literals through unchanged. `steps` is keyed `"stepId.name"`.
pub(super) fn resolve_input(tmpl: &Value, inputs: &Value, steps: &HashMap<String, Value>) -> Value {
    match tmpl {
        Value::String(s) => resolve_ref(s, inputs, steps).unwrap_or_else(|| tmpl.clone()),
        Value::Object(m) => {
            Value::Object(m.iter().map(|(k, v)| (k.clone(), resolve_input(v, inputs, steps))).collect())
        }
        Value::Array(a) => Value::Array(a.iter().map(|v| resolve_input(v, inputs, steps)).collect()),
        other => other.clone(),
    }
}

pub(super) fn resolve_ref(s: &str, inputs: &Value, steps: &HashMap<String, Value>) -> Option<Value> {
    if let Some(rest) = s.strip_prefix("$inputs.") {
        // workflow inputs are optional: an omitted one resolves to null, which
        // form/JSON encoding then drops (so it isn't sent as a literal).
        return Some(get_path(inputs, rest).cloned().unwrap_or(Value::Null));
    }
    if let Some(rest) = s.strip_prefix("$steps.") {
        // a missing prior-step output is a workflow bug — keep the literal so it
        // is visibly wrong rather than silently null.
        return steps.get(rest).cloned();
    }
    None // not an expression -> the caller keeps the literal
}
