//! Local schema validation and structured field errors (errors as continuation prompts).

use super::*;

/// Render a machine-shaped error for one field from its container schema:
/// `{error, field, required, allowed_values?, description?, fix}`. Structured
/// errors let a weak agent fix its call in one step (measured 0%→100% vs prose).
/// `display` is the dotted path shown to the agent; `field` is the leaf key in
/// `container.properties`. None if the field isn't present.
pub(super) fn structured_field_error(container: &Value, field: &str, display: &str, reason: &str) -> Option<Value> {
    let prop = container.get("properties")?.get(field)?;
    let required = container
        .get("required")
        .and_then(Value::as_array)
        .map(|a| a.iter().any(|v| v.as_str() == Some(field)))
        .unwrap_or(false);
    let mut obj = serde_json::Map::new();
    obj.insert("error".into(), json!(reason));
    obj.insert("field".into(), json!(display));
    obj.insert("required".into(), json!(required));
    let has_enum = prop.get("enum").is_some();
    if let Some(e) = prop.get("enum") {
        obj.insert("allowed_values".into(), e.clone());
    }
    if let Some(d) = prop.get("description").and_then(Value::as_str) {
        obj.insert("description".into(), json!(d));
    }
    let fix = if has_enum {
        format!("set {display} to one of allowed_values, then retry")
    } else {
        format!("set {display} (see description) in the arguments, then retry")
    };
    obj.insert("fix".into(), json!(fix));
    Some(Value::Object(obj))
}

/// Render the structured error for a dotted path against a whole input schema.
pub(super) fn structured_field_error_at(root: &Value, dotted: &str, reason: &str) -> Option<Value> {
    let (container, field) = nav_ref(root, dotted)?;
    structured_field_error(container, &field, dotted, reason)
}

/// Pre-flight validation: the first required-missing / out-of-enum violation in
/// `args` against the (patched) input `schema`, as a structured error. Recurses
/// into object-typed properties (so `body.zone` is reached). None if the call
/// satisfies the schema's `required`/`enum` constraints.
pub(super) fn preflight_error(schema: &Value, args: &Value) -> Option<Value> {
    preflight_walk(schema, args, "")
}

pub(super) fn preflight_walk(container: &Value, args: &Value, prefix: &str) -> Option<Value> {
    let props = container.get("properties").and_then(Value::as_object)?;
    let required: Vec<&str> = container
        .get("required")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    for (name, pschema) in props {
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}.{name}") };
        let val = args.get(name);
        // A present null is "absent-ish" (form encoding drops it; workflows emit
        // it for omitted optional inputs) — it violates `required` only when the
        // schema doesn't explicitly allow null.
        if required.contains(&name.as_str()) {
            match val {
                None => return structured_field_error(container, name, &path, "missing_required_field"),
                Some(Value::Null) if !null_allowed(pschema) => {
                    return structured_field_error(container, name, &path, "missing_required_field");
                }
                _ => {}
            }
        }
        let Some(v) = val else { continue };
        if v.is_null() {
            continue; // never validate a null beyond requiredness (see above)
        }
        // A schema with alternative branches can't be evaluated by this walker —
        // be permissive: preflight must never reject a call the upstream accepts.
        if pschema.get("anyOf").is_some() || pschema.get("oneOf").is_some() {
            continue;
        }
        if let Some(en) = pschema.get("enum").and_then(Value::as_array) {
            if !en.iter().any(|x| enum_value_matches(x, v)) {
                return structured_field_error(container, name, &path, "invalid_enum_value");
            }
        }
        if sole_type(pschema) == Some("object") {
            if let Some(inner) = preflight_walk(pschema, v, &path) {
                if v.is_object() {
                    return Some(inner);
                }
                // Not an object at all: naming a field missing INSIDE it would
                // send the agent looking for the wrong thing.
                let mut e = structured_field_error(container, name, &path, "expected_object")?;
                e["fix"] = json!(format!("send {path} as a JSON object, then retry"));
                return Some(e);
            }
        }
    }
    None
}

/// Undo a double-encoded argument: models regularly send an object- or
/// array-typed parameter as a JSON string (`"path_params": "{\"owner\": …}"`).
/// The intent is unambiguous, and left alone preflight reports the fields inside
/// it as missing, which the agent can't act on because it did supply them. Only a
/// string that parses to the declared type is replaced.
pub(super) fn decode_stringified(schema: &Value, args: &mut Value) {
    let (Some(props), Some(args)) = (schema.get("properties").and_then(Value::as_object), args.as_object_mut()) else {
        return;
    };
    for (name, pschema) in props {
        let Some(val) = args.get_mut(name) else { continue };
        let declared = sole_type(pschema);
        if let (Some(text), Some("object" | "array")) = (val.as_str(), declared) {
            match serde_json::from_str::<Value>(text) {
                Ok(parsed) if parsed.is_object() && declared == Some("object") => *val = parsed,
                Ok(parsed) if parsed.is_array() && declared == Some("array") => *val = parsed,
                _ => continue,
            }
        }
        if declared == Some("object") {
            decode_stringified(pschema, val);
        }
    }
}

/// Enum membership with JSON-Schema number semantics: `2` and `2.0` are the
/// same number even though `serde_json::Value` equality says otherwise (a JS or
/// YAML client that float-encodes an integer is spec-valid, and preflight must
/// never reject a call the upstream accepts).
fn enum_value_matches(allowed: &Value, got: &Value) -> bool {
    if allowed == got {
        return true;
    }
    match (allowed.as_f64(), got.as_f64()) {
        (Some(a), Some(g)) => a == g,
        _ => false,
    }
}

/// The one type a schema declares, null aside: `"object"` and
/// `["object", "null"]` both say object.
fn sole_type(pschema: &Value) -> Option<&str> {
    match pschema.get("type")? {
        Value::Array(types) => {
            let mut named = types.iter().filter_map(Value::as_str).filter(|t| *t != "null");
            named.next().filter(|_| named.next().is_none())
        }
        ty => ty.as_str(),
    }
}

/// Does this property schema explicitly admit null? (OpenAPI 3.0
/// `nullable: true`, a JSON-Schema `type` array containing "null", an enum
/// listing null, or a null branch.)
fn null_allowed(pschema: &Value) -> bool {
    if pschema.get("nullable").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    if let Some(types) = pschema.get("type").and_then(Value::as_array) {
        if types.iter().any(|t| t.as_str() == Some("null")) {
            return true;
        }
    }
    let branches = ["anyOf", "oneOf"].iter().filter_map(|k| pschema.get(*k)?.as_array()).flatten();
    if branches.into_iter().any(|b| b.get("type").and_then(Value::as_str) == Some("null") || null_allowed(b)) {
        return true;
    }
    pschema
        .get("enum")
        .and_then(Value::as_array)
        .map(|e| e.iter().any(Value::is_null))
        .unwrap_or(false)
}

/// Immutable twin of `nav_to_container`: walk a dotted path to the container
/// object that holds the leaf `field` (through nested `properties`).
pub(super) fn nav_ref<'a>(schema: &'a Value, path: &str) -> Option<(&'a Value, String)> {
    let mut parts: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    let field = parts.pop()?.to_string();
    let mut node = schema;
    for s in parts {
        node = node.get("properties")?.get(s)?;
    }
    Some((node, field))
}
