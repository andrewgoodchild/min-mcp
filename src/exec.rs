//! Execute one OpenAPI operation as a real HTTP call. The body encoding is
//! chosen from the spec's declared request media type — form (Stripe's
//! bracket notation) vs JSON (GitHub) — so mechanics are data-driven, never
//! per-API special cases (design law 1). Ported/generalized from the Python
//! executor (ported from a Python prototype).

use anyhow::{Context, Result};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Value};

use crate::config::ResultFormat;
use crate::secrets::Secrets;
use crate::spec::{BodyEncoding, Operation, QueryStyle, Spec};

// A high safety net only — NOT the agent-facing budget. The budget truncation
// happens in the surface AFTER overlays/projection shrink the payload; if we
// truncated to a small size here, a large body would be cut mid-JSON and the
// overlay/projection transform couldn't parse it (defeating filtering on
// exactly the large responses it's meant for).
const MAX_RESPONSE_CHARS: usize = 2_000_000;

/// Shape a raw response body per the configured format, then apply the safety
/// cap. `Raw` keeps the upstream bytes as a string; `Json` embeds the parsed
/// value AS JSON in the result envelope — `{"status":200,"body":{...}}` — so
/// the agent never reads a JSON blob escaped inside a string (measured ~15%
/// token overhead, and it blinded downstream structural transforms). A body
/// that isn't JSON (empty, HTML error) stays a string either way.
fn format_body(text: &str, fmt: ResultFormat) -> (Value, bool) {
    if fmt == ResultFormat::Json {
        if let Ok(v) = serde_json::from_str::<Value>(text) {
            // Cap by the compact rendering's char count — same budget the string
            // path uses. An over-budget body degrades to a truncated string
            // (truncated JSON can't be embedded as a value).
            let compact = serde_json::to_string(&v).unwrap_or_else(|_| text.to_string());
            if compact.chars().count() <= MAX_RESPONSE_CHARS {
                return (v, false);
            }
            let (cut, _) = truncate_chars(&compact);
            return (Value::String(cut), true);
        }
    }
    let (cut, truncated) = truncate_chars(text);
    (Value::String(cut), truncated)
}

/// Truncate by CHARACTER count (byte-boundary safe) and report whether a char
/// actually had to be cut — not byte length, which would mislabel a multibyte
/// body that fits in the char budget.
fn truncate_chars(rendered: &str) -> (String, bool) {
    match rendered.char_indices().nth(MAX_RESPONSE_CHARS) {
        Some((byte_idx, _)) => (rendered[..byte_idx].to_string(), true),
        None => (rendered.to_string(), false),
    }
}

/// Percent-encode an agent-supplied value as a single URL path segment (RFC
/// 3986 unreserved kept; everything else — crucially `/` — encoded). A pure `.`
/// or `..` segment is encoded too, since it would otherwise traverse a level.
pub(crate) fn encode_path_segment(s: &str) -> String {
    if s == "." {
        return "%2E".to_string();
    }
    if s == ".." {
        return "%2E%2E".to_string();
    }
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// {"a": {"b": 1}, "c": [{"d": 2}]} -> [("a[b]","1"), ("c[0][d]","2")]
/// (Stripe's form-encoding convention for nested bodies.)
pub fn flatten_form(value: &Value, prefix: &str, out: &mut Vec<(String, String)>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let key = if prefix.is_empty() { k.clone() } else { format!("{prefix}[{k}]") };
                flatten_form(v, &key, out);
            }
        }
        Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                flatten_form(v, &format!("{prefix}[{i}]"), out);
            }
        }
        Value::Bool(b) => out.push((prefix.to_string(), if *b { "true" } else { "false" }.into())),
        Value::Null => {}
        Value::String(s) => out.push((prefix.to_string(), s.clone())),
        n => out.push((prefix.to_string(), n.to_string())),
    }
}

/// Serialize one query parameter (`key` -> `value`) into wire pairs per its
/// OpenAPI serialization `style`. Scalars are always `key=value`; the style only
/// decides how arrays expand. Objects always use bracket notation (`deepObject` /
/// the Stripe convention). An array whose elements aren't all scalar has no
/// well-defined flat form, so it falls back to indexed brackets.
fn serialize_query(key: &str, value: &Value, style: QueryStyle, out: &mut Vec<(String, String)>) {
    match value {
        Value::Array(items) => {
            let scalars: Option<Vec<String>> = items.iter().map(scalar_str).collect();
            match (style, scalars) {
                (QueryStyle::Deep, _) | (_, None) => flatten_form(value, key, out),
                (QueryStyle::Repeated, Some(vs)) => {
                    out.extend(vs.into_iter().map(|v| (key.to_string(), v)));
                }
                (QueryStyle::Delimited(sep), Some(vs)) => {
                    out.push((key.to_string(), vs.join(&sep.to_string())));
                }
            }
        }
        Value::Object(_) => flatten_form(value, key, out), // deepObject / nested
        Value::Null => {}
        scalar => {
            if let Some(s) = scalar_str(scalar) {
                out.push((key.to_string(), s));
            }
        }
    }
}

/// A single query/form value as a string — matching `flatten_form`'s rendering
/// (bool → `true`/`false`, numbers verbatim). `None` for anything non-scalar
/// (array/object/null), which the caller treats as "no flat form".
pub(crate) fn scalar_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// One operation's arguments, as the agent sent them.
pub struct Args<'a> {
    pub path: &'a Value,
    pub query: &'a Value,
    pub headers: &'a Value,
    pub body: &'a Value,
}

/// The headers the agent set, checked against the ones this operation takes. An
/// unknown one is an error, not dropped: the agent would think it was sent.
fn agent_headers(spec: &Spec, op: &Operation, given: &Value) -> Result<Vec<(String, SecretString)>, String> {
    let given = match given {
        Value::Null => return Ok(vec![]),
        Value::Object(o) => o,
        _ => return Err("header_params must be an object of header names and values; nothing was sent".into()),
    };
    let known = spec.header_params(op);
    let mut out = Vec::new();
    for (name, v) in given.iter().filter(|(_, v)| !v.is_null()) {
        let Some(known) = known.iter().find(|k| k.eq_ignore_ascii_case(name)) else {
            let takes = if known.is_empty() { "none".to_string() } else { known.join(", ") };
            return Err(format!("{} takes no header_params.{name} (it takes: {takes}); nothing was sent", op.op_id));
        };
        let text = match v {
            Value::Array(items) => items.iter().map(scalar_str).collect::<Option<Vec<_>>>().map(|v| v.join(",")),
            v => scalar_str(v),
        };
        let text = text.filter(|t| http::HeaderValue::from_str(t).is_ok()).ok_or_else(|| {
            format!("header_params.{name} must be a single line of plain text, or a list of them; nothing was sent")
        })?;
        out.push((known.clone(), text.into()));
    }
    Ok(out)
}

pub struct Executor {
    client: reqwest::Client,
    base_url: String,
    /// The bearer, if any — a secret, so never in Debug output.
    api_key: SecretString,
    /// Sent as the Accept header (GitHub wants application/vnd.github+json).
    accept: Option<String>,
    /// Extra static request headers (already ${VAR}-resolved). Covers mandatory
    /// runtime headers a spec omits — e.g. Notion's `Notion-Version` — which the
    /// "From REST to MCP" study (arXiv:2507.16044) found caused 47% of real
    /// API-wrapping failures.
    headers: Vec<(String, SecretString)>,
    /// How response bodies are serialized back to the agent.
    result_format: ResultFormat,
}

/// Resolve a spec upstream's static header map: expand `${…}` references (env,
/// file, vault) so a required runtime header can be set without hardcoding a
/// secret. An unresolvable reference is a hard error (fail loud). Reserved
/// headers (Authorization, Accept, User-Agent) are set elsewhere and skipped.
pub async fn resolve_headers(
    headers: &std::collections::HashMap<String, String>,
    secrets: &Secrets,
) -> Result<Vec<(String, SecretString)>> {
    const RESERVED: [&str; 3] = ["authorization", "accept", "user-agent"];
    let mut out = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        if RESERVED.contains(&k.to_lowercase().as_str()) {
            continue;
        }
        out.push((k.clone(), secrets.expand(v).await?));
    }
    Ok(out)
}

impl Executor {
    pub fn new(
        base_url: &str,
        api_key: SecretString,
        accept: Option<String>,
        headers: Vec<(String, SecretString)>,
        result_format: ResultFormat,
    ) -> Result<Self> {
        // Same 120s transport ceiling the MCP clients have — a spec upstream
        // that accepts the connection but never responds must not wedge the
        // whole proxy behind the surface mutex (reqwest has NO default). A
        // builder failure is an error, not a silent fallback to a client
        // WITHOUT the ceiling.
        crate::crypto::install_provider();
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .redirect(crate::redirect::same_origin())
            .build()
            .context("building HTTP client for spec upstream")?;
        Ok(Executor {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
            accept,
            headers,
            result_format,
        })
    }

    /// The result envelope, `{status, body, truncated}` or `{error}`, and the MCP
    /// content block of a body that isn't text.
    pub async fn execute(
        &self,
        spec: &Spec,
        op: &Operation,
        args: Args<'_>,
        extra_headers: &[(String, SecretString)],
        deadline: Option<std::time::Duration>,
    ) -> Result<(Value, Option<Value>)> {
        let Args { path: path_params, query: query_params, headers: header_params, body } = args;
        let refuse = |why: String| Ok((json!({"error": why}), None));
        // fill {placeholders}. Path param values are agent-controlled, so they
        // are percent-encoded as a single path segment — otherwise a value like
        // "../charges" or ".." would let the agent reach a DIFFERENT endpoint on
        // the upstream host, bypassing the tool boundary and scope filtering.
        let mut path = op.path.clone();
        if let Some(pp) = path_params.as_object() {
            // A null is a missing value, not the text "null": left out, its
            // placeholder survives and is reported below.
            for (k, v) in pp.iter().filter(|(_, v)| !v.is_null()) {
                let val = v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
                path = path.replace(&format!("{{{k}}}"), &encode_path_segment(&val));
            }
        }
        if let Some(start) = path.find('{') {
            let missing = &path[start + 1..path[start..].find('}').map(|e| start + e).unwrap_or(path.len())];
            return refuse(format!("missing path parameter {missing:?} for {}", op.op_id));
        }
        let agent_headers = match agent_headers(spec, op, header_params) {
            Ok(h) => h,
            Err(e) => return refuse(e),
        };

        // `base_url` has no trailing slash, and a path must start with one; a
        // spec that forgets would otherwise run the two together (`…/v1users`).
        let sep = if path.starts_with('/') { "" } else { "/" };
        let url = format!("{}{sep}{}", self.base_url, path);
        let mut req = self
            .client
            .request(reqwest::Method::from_bytes(op.method.to_uppercase().as_bytes())?, &url);
        // Assemble the FULL header set as one case-insensitive-deduped list so a
        // per-operation overlay header *overrides* any base header of the same name
        // — including the reserved User-Agent/Authorization/Accept — instead of being
        // sent as a second, duplicate header (reqwest's `.header()` appends, and two
        // conflicting Authorization headers is exactly the ambiguity to avoid).
        let mut merged: Vec<(String, SecretString)> = vec![("user-agent".into(), "min-mcp".into())];
        // Only send Authorization when we actually have a key — a no-auth public API
        // (auth_env unset/empty) must not receive an empty `Bearer `, which many
        // servers reject with a 4xx/5xx.
        if !self.api_key.expose_secret().is_empty() {
            merged.push(("authorization".into(), format!("Bearer {}", self.api_key.expose_secret()).into()));
        }
        if let Some(accept) = &self.accept {
            merged.push(("accept".into(), accept.clone().into()));
        }
        merged.extend(self.headers.iter().cloned());
        // The agent's can't collide with those above: `Spec::header_params`
        // leaves out every name the config or min-mcp sends.
        merged.extend(agent_headers);
        for (k, v) in extra_headers {
            merged.retain(|(mk, _)| !mk.eq_ignore_ascii_case(k)); // overlay wins over any prior
            merged.push((k.clone(), v.clone()));
        }
        let has_body = !body.is_null() && body.as_object().map(|o| !o.is_empty()).unwrap_or(true);
        let declared = if has_body { spec.declared_body(op) } else { Value::Null };
        let encoding = if has_body { spec.body_encoding(op, &declared) } else { BodyEncoding::Form };
        if matches!(encoding, BodyEncoding::Multipart(_)) {
            // It has to name the boundary, which only the encoder knows.
            merged.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
        }
        let typed = merged.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
        for (k, v) in &merged {
            req = req.header(k, v.expose_secret());
        }

        // query params — serialized per each parameter's OpenAPI style/explode
        // (or Swagger 2.0 collectionFormat), so array params are correct for both
        // GitHub-style repeated keys and Stripe-style bracket notation.
        if let Some(q) = query_params.as_object() {
            let styles = spec.query_styles(op);
            let default = spec.default_query_style();
            let mut pairs = Vec::new();
            for (k, v) in q {
                let style = styles.get(k).copied().unwrap_or(default);
                serialize_query(k, v, style, &mut pairs);
            }
            req = req.query(&pairs);
        }

        // body: encode per the operation's declared media type
        if has_body {
            req = match &encoding {
                BodyEncoding::Json => req.json(body),
                BodyEncoding::Form => {
                    let mut pairs = Vec::new();
                    flatten_form(body, "", &mut pairs);
                    req.form(&pairs)
                }
                BodyEncoding::Multipart(encoding) => {
                    let Some(fields) = body.as_object() else {
                        return refuse("body must be an object of form fields; nothing was sent".into());
                    };
                    match crate::files::multipart(fields, &declared, encoding) {
                        Ok(form) => req.multipart(form),
                        Err(e) => return refuse(e),
                    }
                }
                BodyEncoding::Raw(media) => {
                    let file = match crate::files::file_arg(body, "body") {
                        Ok(f) => f,
                        Err(e) => return refuse(e),
                    };
                    // A range (`image/*`) is what the API takes, not what this is.
                    let fallback = if media.contains('*') { "application/octet-stream" } else { media };
                    let mime = file.content_type.as_deref().unwrap_or(fallback);
                    if http::HeaderValue::from_str(mime).is_err() {
                        return refuse(format!("body.content_type {mime:?} is not a media type; nothing was sent"));
                    }
                    if !typed {
                        req = req.header(reqwest::header::CONTENT_TYPE, mime);
                    }
                    req.body(file.bytes)
                }
            };
        }

        if let Some(d) = deadline {
            req = req.timeout(d); // overlay timeout_s: tighter than the 120s default
        }
        // Spec-path transport issues surface as error envelopes (not Err), so the
        // timeout does too — worded for the agent. The deadline covers the body
        // as well as the headers, so it can expire at either point.
        let timed_out = || {
            json!({"error": format!(
                "TIMEOUT after {}s: {}",
                deadline.unwrap_or_default().as_secs(),
                crate::upstream::TIMEOUT_GUIDANCE
            )})
        };
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) if deadline.is_some() && e.is_timeout() => return Ok((timed_out(), None)),
            // `{:#}` keeps the cause, e.g. why a redirect was refused.
            Err(e) => return refuse(format!("transport error: {:#}", anyhow::Error::from(e))),
        };
        let status = resp.status().as_u16();
        let content_type =
            resp.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).map(str::to_string);
        let bytes = match crate::http_upstream::read_capped_bytes(resp, crate::http_upstream::MAX_RESPONSE_BYTES).await {
            Ok(t) => t,
            Err(e) if deadline.is_some() && crate::http_upstream::is_timeout(&e) => return Ok((timed_out(), None)),
            // The status is in the text, not the `status` field: that field means
            // "the upstream answered", and a composite would take a write whose
            // reply was lost for one that is safe to re-run.
            Err(e) => {
                return refuse(format!(
                    "upstream response unreadable (HTTP {status}): {e:#}. {}",
                    crate::upstream::TIMEOUT_GUIDANCE
                ))
            }
        };
        if let Some(a) = crate::files::attachment(&op.op_id, content_type.as_deref(), &bytes) {
            return Ok((json!({"status": status, "body": a.note, "truncated": a.block.is_none()}), a.block));
        }
        let text = String::from_utf8_lossy(&bytes);
        let (body_out, truncated) = format_body(&text, self.result_format);
        Ok((json!({"status": status, "body": body_out, "truncated": truncated}), None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flat(v: Value) -> Vec<(String, String)> {
        let mut out = Vec::new();
        flatten_form(&v, "", &mut out);
        out
    }

    #[tokio::test]
    async fn resolve_headers_expands_env_and_skips_reserved() {
        use std::collections::HashMap;
        let secrets = Secrets::env_only();
        std::env::set_var("MINMCP_TEST_HDR", "2022-06-28");
        let mut h = HashMap::new();
        h.insert("Notion-Version".to_string(), "${MINMCP_TEST_HDR}".to_string());
        h.insert("X-Static".to_string(), "literal".to_string());
        h.insert("Authorization".to_string(), "Bearer nope".to_string()); // reserved -> dropped
        let mut got: Vec<(String, String)> = resolve_headers(&h, &secrets)
            .await
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, v.expose_secret().to_string()))
            .collect();
        got.sort();
        assert_eq!(got, vec![
            ("Notion-Version".to_string(), "2022-06-28".to_string()),
            ("X-Static".to_string(), "literal".to_string()),
        ]);
        // an unset var is a hard error (no empty header sent)
        let mut bad = HashMap::new();
        bad.insert("X".to_string(), "${MINMCP_DEFINITELY_UNSET_XYZ}".to_string());
        assert!(resolve_headers(&bad, &secrets).await.is_err());
    }

    #[test]
    fn nested_bracket_notation() {
        assert_eq!(
            flat(json!({"line_items": [{"price": "p_1", "quantity": 1}]})),
            vec![("line_items[0][price]".into(), "p_1".into()),
                 ("line_items[0][quantity]".into(), "1".into())]
        );
    }

    #[test]
    fn booleans_and_nulls() {
        assert_eq!(flat(json!({"active": true, "x": null, "n": 2})),
                   vec![("active".into(), "true".into()), ("n".into(), "2".into())]);
    }

    fn q(key: &str, v: Value, style: QueryStyle) -> Vec<(String, String)> {
        let mut out = Vec::new();
        serialize_query(key, &v, style, &mut out);
        out
    }

    #[test]
    fn query_array_repeated_is_openapi_default() {
        // GitHub declares no style -> form+explode default -> repeated keys.
        // (The old code sent exclude[0]=/exclude[1]=, which GitHub ignores.)
        assert_eq!(
            q("exclude", json!(["repos", "issues"]), QueryStyle::Repeated),
            vec![("exclude".into(), "repos".into()), ("exclude".into(), "issues".into())]
        );
    }

    #[test]
    fn query_array_deepobject_keeps_brackets() {
        // Stripe `expand` is style=deepObject -> bracketed (unchanged behavior).
        assert_eq!(
            q("expand", json!(["customer", "data.source"]), QueryStyle::Deep),
            vec![("expand[0]".into(), "customer".into()), ("expand[1]".into(), "data.source".into())]
        );
    }

    #[test]
    fn query_array_delimited_joins() {
        assert_eq!(
            q("status", json!(["available", "sold"]), QueryStyle::Delimited(',')),
            vec![("status".into(), "available,sold".into())]
        );
        assert_eq!(q("t", json!([1, 2, 3]), QueryStyle::Delimited('|')), vec![("t".into(), "1|2|3".into())]);
    }

    #[test]
    fn query_object_and_scalar_unaffected_by_style() {
        // Objects always bracket (Stripe created[gte]=), regardless of the style
        // that would apply to an array; scalars are always key=value.
        assert_eq!(
            q("created", json!({"gte": 1600}), QueryStyle::Repeated),
            vec![("created[gte]".into(), "1600".into())]
        );
        assert_eq!(q("limit", json!(10), QueryStyle::Deep), vec![("limit".into(), "10".into())]);
        // array of objects has no flat form -> indexed brackets even under Repeated
        assert_eq!(
            q("f", json!([{"k": "v"}]), QueryStyle::Repeated),
            vec![("f[0][k]".into(), "v".into())]
        );
    }

    #[test]
    fn path_segment_encoding_blocks_traversal() {
        // agent-supplied path params can't escape their segment
        assert_eq!(encode_path_segment("../charges"), "..%2Fcharges");
        assert!(!encode_path_segment("../charges").contains('/'));
        assert_eq!(encode_path_segment(".."), "%2E%2E");
        assert_eq!(encode_path_segment("."), "%2E");
        // legitimate ids pass through unchanged
        assert_eq!(encode_path_segment("cus_ABC123"), "cus_ABC123");
        // spaces / reserved chars are encoded
        assert_eq!(encode_path_segment("a b"), "a%20b");
    }

    #[test]
    fn format_body_json_embeds_parsed_value() {
        let raw = "{ \"data\": [ {\"id\": 1} ] }"; // whitespace + valid JSON
        let (body, t) = format_body(raw, ResultFormat::Json);
        assert_eq!(body, json!({"data": [{"id": 1}]})); // real JSON, not an escaped string
        assert!(!t);
    }

    #[test]
    fn format_body_raw_and_non_json_pass_through() {
        let (out, _) = format_body("plain text, not json", ResultFormat::Raw);
        assert_eq!(out, json!("plain text, not json"));
        // Json mode falls back to the raw text when the body isn't JSON
        let (out, _) = format_body("<html>500</html>", ResultFormat::Json);
        assert_eq!(out, json!("<html>500</html>"));
    }

    #[test]
    fn format_body_truncation_flag_counts_chars_not_bytes() {
        // A body of exactly MAX multibyte chars fits the char budget: NOT truncated,
        // even though its byte length far exceeds MAX (the code-review fix).
        let fits = "€".repeat(MAX_RESPONSE_CHARS); // 3 bytes each
        let (out, truncated) = format_body(&fits, ResultFormat::Raw);
        assert!(!truncated, "char count within budget must not be flagged truncated");
        assert_eq!(out.as_str().unwrap().chars().count(), MAX_RESPONSE_CHARS);
        // One more char and it must truncate, on a char boundary.
        let over = "€".repeat(MAX_RESPONSE_CHARS + 100);
        let (out, truncated) = format_body(&over, ResultFormat::Raw);
        assert!(truncated);
        let s = out.as_str().unwrap();
        assert_eq!(s.chars().count(), MAX_RESPONSE_CHARS);
        assert!(std::str::from_utf8(s.as_bytes()).is_ok());
    }

    #[test]
    fn format_body_json_preserves_number_literals_byte_for_byte() {
        // The spec path's default `json` format parses the body into a Value and
        // re-serializes it. Without serde_json's `arbitrary_precision` a 128-bit
        // id became 3.4e38 and a 23-digit decimal lost six digits — the exact
        // corruption the MCP path's lexical compactor guards against. This pins
        // the feature so it can't be dropped from Cargo.toml unnoticed. (Digits
        // are exact; an unsigned exponent is normalised to `1e+400`, same value.)
        let raw = r#"{ "id": 340282366920938463463374607431768211455, "rate": 0.12345678901234567890123 }"#;
        let (body, truncated) = format_body(raw, ResultFormat::Json);
        assert!(!truncated);
        assert_eq!(
            serde_json::to_string(&body).unwrap(),
            r#"{"id":340282366920938463463374607431768211455,"rate":0.12345678901234567890123}"#
        );
    }

    #[test]
    fn format_body_json_over_budget_degrades_to_truncated_string() {
        // A parseable JSON body larger than the cap can't be embedded whole —
        // it degrades to a truncated string and flags `truncated`.
        let big = format!("{{\"blob\":\"{}\"}}", "x".repeat(MAX_RESPONSE_CHARS + 10));
        let (out, truncated) = format_body(&big, ResultFormat::Json);
        assert!(truncated);
        assert!(out.is_string());
    }

    async fn call_at(base: &str, path: &str, args: Value, deadline: Option<std::time::Duration>) -> Value {
        crate::crypto::install_provider();
        let spec = Spec::from_value(json!({"paths": {path: {"get": {"operationId": "Op"}}}})).unwrap();
        let ex = Executor::new(base, String::new().into(), None, vec![], ResultFormat::Raw).unwrap();
        let args = Args { path: &args["path_params"], query: &Value::Null, headers: &Value::Null, body: &Value::Null };
        ex.execute(&spec, spec.get("Op").unwrap(), args, &[], deadline).await.unwrap().0
    }

    #[tokio::test]
    async fn a_null_path_param_is_missing_and_a_bare_path_gets_its_slash() {
        let srv = crate::testserver::spawn(|_, _| crate::testserver::Reply::json("{}")).await;
        let base = format!("{}v1", srv.url());
        let r = call_at(&base, "/w/{id}", json!({"path_params": {"id": null}}), None).await;
        assert!(r["error"].as_str().is_some_and(|e| e.contains("id")), "{r}");
        assert_eq!(srv.hits(), 0, "nothing is sent to /w/null");
        call_at(&base, "users", json!({}), None).await;
        assert_eq!(srv.seen()[0].path, "/v1/users");
    }

    #[tokio::test]
    async fn a_body_that_never_finishes_is_a_timeout_and_a_lost_one_is_in_doubt() {
        let slow = crate::testserver::cut_short("200 OK\r\nContent-Length: 99", "{", std::time::Duration::from_secs(5));
        let r = call_at(&slow, "/x", json!({}), Some(std::time::Duration::from_millis(300))).await;
        assert!(r["error"].as_str().is_some_and(|e| e.starts_with("TIMEOUT")), "{r}");

        let cut = crate::testserver::cut_short("200 OK\r\nContent-Length: 99", "{", std::time::Duration::ZERO);
        let r = call_at(&cut, "/x", json!({}), None).await;
        assert!(r["error"].as_str().is_some_and(|e| e.contains("may or may not have")), "{r}");
        assert!(r.get("status").is_none(), "no status, or a composite takes the write for one that is safe to repeat: {r}");
    }

    /// Run `op` (a POST at `/x`) with these arguments: the result, and what the
    /// server got.
    async fn post(
        op: Value,
        args: Value,
        config: &[(&str, &str)],
        overlay: &[(&str, &str)],
        reply: fn() -> crate::testserver::Reply,
    ) -> ((Value, Option<Value>), Vec<crate::testserver::Received>) {
        crate::crypto::install_provider();
        let srv = crate::testserver::spawn(move |_, _| reply()).await;
        let mut op = op;
        op["operationId"] = json!("Op");
        let owned = |h: &[(&str, &str)]| h.iter().map(|(k, v)| (k.to_string(), SecretString::from(*v))).collect::<Vec<_>>();
        let mut spec = Spec::from_value(json!({"paths": {"/x": {"post": op}}})).unwrap();
        spec.withhold_headers(config.iter().map(|(k, _)| k.to_string()));
        let ex = Executor::new(&srv.url(), "key".to_string().into(), None, owned(config), ResultFormat::Json).unwrap();
        let parts = Args { path: &args["path_params"], query: &args["query_params"], headers: &args["header_params"], body: &args["body"] };
        let r = ex.execute(&spec, spec.get("Op").unwrap(), parts, &owned(overlay), None).await.unwrap();
        (r, srv.seen())
    }

    fn ok() -> crate::testserver::Reply {
        crate::testserver::Reply::json("{}")
    }

    #[tokio::test]
    async fn declared_headers_are_sent_and_no_others() {
        let op = json!({"parameters": [
            {"name": "If-Match", "in": "header"}, {"name": "Prefer", "in": "header"},
            {"name": "X-Version", "in": "header"}, {"name": "Authorization", "in": "header"}]});
        let args = json!({"header_params": {"if-match": "\"v1\"", "Prefer": ["a", "b"]}});
        let (_, seen) = post(op.clone(), args, &[("X-Version", "7")], &[("Prefer", "overlay")], ok).await;
        assert_eq!(seen[0].header("If-Match"), Some("\"v1\""));
        assert_eq!(seen[0].header("X-Version"), Some("7"), "the config's still goes out");
        let prefer: Vec<_> = seen[0].headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("prefer")).collect();
        assert_eq!(prefer.len(), 1, "{prefer:?}");
        assert_eq!(prefer[0].1, "overlay", "an overlay's header wins");

        // the config's, the key, one the spec never named, and one that would split the request
        for (name, value) in [("X-Version", "8"), ("Authorization", "Bearer x"), ("X-Admin", "1"), ("If-Match", "a\r\nX-Admin: 1")] {
            let args = json!({"header_params": {name: value}});
            let ((r, _), seen) = post(op.clone(), args, &[("X-Version", "7")], &[], ok).await;
            assert!(r["error"].as_str().is_some_and(|e| e.contains(name) && e.contains("nothing was sent")), "{name}: {r}");
            assert!(seen.is_empty(), "{name}");
        }
    }

    #[tokio::test]
    async fn a_multipart_body_is_sent_as_one() {
        let op = json!({"requestBody": {"content": {"multipart/form-data": {
            "encoding": {"link": {"style": "deepObject", "explode": true}},
            "schema": {"type": "object", "properties": {
                "file": {"type": "string", "format": "binary"}, "docs": {"type": "array", "items": {"type": "string", "format": "binary"}},
                "purpose": {"type": "string"}, "tags": {"type": "array"}, "meta": {"type": "object"}, "link": {"type": "object"}}}}}}});
        let args = json!({"body": {
            "file": {"base64": "aGVsbG8=", "filename": "a \"b\".png", "content_type": "image/png"}, "docs": ["one", {"text": "two"}],
            "purpose": "logo", "tags": ["x", "y"], "meta": {"k": 1}, "link": {"create": true}, "gone": null}});
        // a configured content type can't name the boundary, so it must not go out
        let ((r, _), seen) = post(op.clone(), args, &[("Content-Type", "multipart/form-data")], &[], ok).await;
        assert_eq!(r["status"], 200, "{r}");
        let types: Vec<_> = seen[0].headers.iter().filter(|(k, _)| k == "content-type").collect();
        assert!(types.len() == 1 && types[0].1.starts_with("multipart/form-data; boundary="), "{types:?}");
        let body = &seen[0].body;
        for want in [
            "name=\"file\"; filename=\"a \\\"b\\\".png\"\r\nContent-Type: image/png\r\n\r\nhello\r\n",
            "name=\"docs\"; filename=\"docs\"\r\nContent-Type: application/octet-stream\r\n\r\none\r\n",
            "\r\n\r\ntwo\r\n",
            "name=\"purpose\"\r\n\r\nlogo\r\n",
            "name=\"tags\"\r\n\r\nx\r\n",
            "name=\"tags\"\r\n\r\ny\r\n",
            "name=\"meta\"\r\nContent-Type: application/json\r\n\r\n{\"k\":1}\r\n",
            "name=\"link[create]\"\r\n\r\ntrue\r\n",
        ] {
            assert!(body.contains(want), "missing {want:?} in {body}");
        }
        assert!(!body.contains("gone"), "{body}");

        let ((r, _), seen) = post(op, json!({"body": {"file": {"base64": "%%"}}}), &[], &[], ok).await;
        assert!(r["error"].as_str().is_some_and(|e| e.contains("body.file.base64")), "{r}");
        assert!(seen.is_empty());
    }

    #[tokio::test]
    async fn a_raw_body_is_sent_as_its_bytes() {
        let op = |media: &str, schema: Value| json!({"requestBody": {"content": {media: {"schema": schema}}}});
        let binary = json!({"type": "string", "format": "binary"});
        let (_, seen) = post(op("application/octet-stream", binary.clone()), json!({"body": {"base64": "aGk="}}), &[], &[], ok).await;
        assert_eq!((seen[0].body.as_str(), seen[0].header("content-type")), ("hi", Some("application/octet-stream")));
        let (_, seen) = post(op("text/plain", json!({"type": "string"})), json!({"body": "# hi & bye"}), &[], &[], ok).await;
        assert_eq!((seen[0].body.as_str(), seen[0].header("content-type")), ("# hi & bye", Some("text/plain")));
        let png = json!({"body": {"base64": "aGk=", "content_type": "image/png"}});
        let (_, seen) = post(op("image/*", binary), png, &[], &[], ok).await;
        assert_eq!(seen[0].header("content-type"), Some("image/png"));
        // what was form-encoded before still is
        let (_, seen) = post(op("application/x-www-form-urlencoded", json!({"type": "object"})), json!({"body": {"a": {"b": 1}}}), &[], &[], ok).await;
        assert_eq!(seen[0].body, "a%5Bb%5D=1");
    }

    #[tokio::test]
    async fn a_binary_response_keeps_its_bytes() {
        let png = || crate::testserver::Reply::binary("image/png", b"\x89PNG\r\n\xff");
        let ((r, block), _) = post(json!({}), json!({}), &[], &[], png).await;
        assert_eq!(r["body"], "[image/png, 7 bytes: attached to this result]");
        assert_eq!(block.unwrap(), json!({"type": "image", "data": "iVBORw0K/w==", "mimeType": "image/png"}));
        let ((r, block), _) = post(json!({}), json!({}), &[], &[], || crate::testserver::Reply::json("{\"a\":1}")).await;
        assert_eq!((r["body"].clone(), block), (json!({"a": 1}), None));
    }
}
