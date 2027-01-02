//! The fields a person fills in (`user_supplied: "ask:…"`): what the form
//! offers, by the tool's own schema, and whether an answer fits it. A client
//! is meant to check that too, but need not.

use super::*;
use crate::config::FieldSpec;

/// An answer to a field: its path, and the value that goes out.
pub(super) type Given = Vec<(String, Value)>;

pub(super) struct Field {
    pub(super) path: String,
    question: String,
    required: bool,
    kind: Kind,
}

enum Kind {
    /// With the constraints a form can have.
    Text { limits: Map<String, Value> },
    Number { whole: bool, limits: Map<String, Value> },
    YesNo,
    /// What is shown, and the value it stands for: a form's choices are text.
    Choice(Vec<(String, Value)>),
}

impl Field {
    /// The field at `path` of a tool's own schema, as the overlay has it. `Err`
    /// says why a form can't ask for it.
    pub(super) fn new(schema: &Value, path: &str, spec: &FieldSpec, question: &str) -> Result<Field, String> {
        let (parent, name) = path.rsplit_once('.').unwrap_or(("", path));
        let within = parent.split('.').filter(|s| !s.is_empty()).try_fold(schema, |v, s| v.get("properties")?.get(s));
        let found = within.and_then(|w| Some((w, w.get("properties")?.get(name)?)));
        let Some((within, declared)) = found else {
            return Err(format!("asks the user for {path:?}, which the tool's schema doesn't have"));
        };
        let s = not_null(declared);
        let listed = within.get("required").and_then(Value::as_array).is_some_and(|r| r.iter().any(|f| f == name));
        let format = spec.format.as_deref().or(s.get("format").and_then(Value::as_str));
        if format == Some("password") {
            return Err(format!("asks the user for {path:?}, a password: a form is no place for one. Use `env:`, `file:` or `vault:`"));
        }
        let only = |keys: &[&str]| keys.iter().filter_map(|k| Some((k.to_string(), s.get(*k)?.clone()))).collect::<Map<_, _>>();
        let choices = spec.enum_values.as_ref().or(s.get("enum").and_then(Value::as_array));
        let ty = spec.ty.as_deref().or_else(|| one_type(s));
        let kind = match (choices, ty) {
            (Some(all), t) if t != Some("array") => {
                let shown = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_string);
                let all: Vec<_> = all.iter().filter(|v| !v.is_null()).map(|v| (shown(v), v.clone())).collect();
                if all.is_empty() || all.iter().any(|(_, v)| v.is_object() || v.is_array()) {
                    return Err(format!("asks the user for {path:?}, whose choices a form can't show"));
                }
                Kind::Choice(all)
            }
            (_, Some("string")) if format == Some("binary") => return Err(format!("asks the user for {path:?}, a file: a form can't take one")),
            (_, Some("string")) => {
                let mut limits = only(&["minLength", "maxLength"]);
                // the ones a form knows
                if let Some(f) = format.filter(|f| ["email", "uri", "date", "date-time"].contains(f)) {
                    limits.insert("format".into(), json!(f));
                }
                Kind::Text { limits }
            }
            (_, Some(t @ ("integer" | "number"))) => Kind::Number { whole: t == "integer", limits: only(&["minimum", "maximum"]) },
            (_, Some("boolean")) => Kind::YesNo,
            _ => return Err(format!("asks the user for {path:?}, but a form can only ask for text, a number, yes or no, or one of a list")),
        };
        Ok(Field { path: path.into(), question: question.trim().into(), required: spec.required.unwrap_or(listed), kind })
    }

    pub(super) fn is_required(&self) -> bool {
        self.required
    }

    fn schema(&self) -> Value {
        let mut s = match &self.kind {
            Kind::Text { limits } | Kind::Number { limits, .. } => limits.clone(),
            Kind::Choice(all) => Map::from_iter([("enum".into(), all.iter().map(|(shown, _)| shown.as_str()).collect())]),
            Kind::YesNo => Map::new(),
        };
        let ty = match self.kind {
            Kind::Text { .. } | Kind::Choice(_) => "string",
            Kind::Number { whole: true, .. } => "integer",
            Kind::Number { .. } => "number",
            Kind::YesNo => "boolean",
        };
        s.insert("type".into(), json!(ty));
        s.insert("title".into(), json!(self.question));
        Value::Object(s)
    }

    /// The value to send for this answer. `None`: left empty, and it may be.
    /// `Err` says what is wrong, without the answer in it.
    fn read(&self, answer: Option<&Value>) -> Result<Option<Value>, String> {
        let answer = answer.filter(|a| !a.is_null() && a.as_str().is_none_or(|s| !s.trim().is_empty()));
        let Some(a) = answer else {
            return if self.required { Err(format!("{} was left empty", self.path)) } else { Ok(None) };
        };
        let wrong = |what: String| Err(format!("{} {what}", self.path));
        let value = match &self.kind {
            Kind::Choice(all) => {
                let text = a.as_str().map_or_else(|| a.to_string(), str::to_string);
                match all.iter().find(|(shown, _)| *shown == text) {
                    Some((_, v)) => v.clone(),
                    None => return wrong("isn't one of the choices".into()),
                }
            }
            Kind::YesNo => match a.as_bool().or_else(|| a.as_str()?.parse().ok()) {
                Some(b) => json!(b),
                None => return wrong("isn't yes or no".into()),
            },
            Kind::Number { whole, limits } => {
                let n = a.as_str().map_or_else(|| Some(a.clone()), |s| serde_json::from_str(s.trim()).ok()).filter(Value::is_number);
                let Some((n, f)) = n.and_then(|n| n.as_f64().map(|f| (n, f))) else { return wrong("isn't a number".into()) };
                if *whole && f.fract() != 0.0 {
                    return wrong("isn't a whole number".into());
                }
                let limit = |k: &str| limits.get(k).and_then(Value::as_f64);
                if limit("minimum").is_some_and(|m| f < m) || limit("maximum").is_some_and(|m| f > m) {
                    return wrong("is too small or too large".into());
                }
                // 5.0 is whole, but not to every API
                if *whole && n.as_i64().is_none() && n.as_u64().is_none() && f.abs() < 9e15 { json!(f as i64) } else { n }
            }
            Kind::Text { limits } => {
                let Some(text) = a.as_str() else { return wrong("isn't text".into()) };
                let (len, limit) = (text.chars().count() as u64, |k: &str| limits.get(k).and_then(Value::as_u64));
                if limit("minLength").is_some_and(|m| len < m) || limit("maxLength").is_some_and(|m| len > m) {
                    return wrong("is too short or too long".into());
                }
                a.clone()
            }
        };
        Ok(Some(value))
    }
}

/// The form for these fields. With none it is a yes-or-no question.
pub(super) fn form(fields: &[Field]) -> Value {
    let all: Map<String, Value> = fields.iter().map(|f| (f.path.clone(), f.schema())).collect();
    let mut form = json!({"type": "object", "properties": all});
    let required: Vec<&str> = fields.iter().filter(|f| f.required).map(|f| f.path.as_str()).collect();
    if !required.is_empty() {
        form["required"] = json!(required);
    }
    form
}

/// What was answered, as it goes out. `Err` says all that is wrong with it.
pub(super) fn read<'a>(fields: &[Field], answer: impl Fn(&str) -> Option<&'a Value>) -> Result<Given, String> {
    let (mut given, mut wrong) = (Given::new(), Vec::new());
    for f in fields {
        match f.read(answer(&f.path)) {
            Ok(v) => given.extend(v.map(|v| (f.path.clone(), v))),
            Err(e) => wrong.push(e),
        }
    }
    if wrong.is_empty() { Ok(given) } else { Err(wrong.join("; ")) }
}

/// Take the field at `path` out of `args`, and what it leaves empty. So the call
/// is the same one whether the agent left the field out or made it up.
pub(super) fn take_out(args: &mut Value, path: &str) {
    let (first, rest) = path.split_once('.').unwrap_or((path, ""));
    let Some(o) = args.as_object_mut() else { return };
    if rest.is_empty() {
        o.remove(first);
    } else if let Some(inner) = o.get_mut(first) {
        take_out(inner, rest);
        if inner.as_object().is_some_and(Map::is_empty) {
            o.remove(first);
        }
    }
}

/// The one schema that isn't `null`, where a value may also be that.
fn not_null(s: &Value) -> &Value {
    for k in ["anyOf", "oneOf", "allOf"] {
        let all = s.get(k).and_then(Value::as_array);
        let mut rest = all.into_iter().flatten().filter(|v| v.get("type").and_then(Value::as_str) != Some("null"));
        if let (Some(one), None) = (rest.next(), rest.next()) {
            return not_null(one);
        }
    }
    s
}

fn one_type(s: &Value) -> Option<&str> {
    match s.get("type")? {
        Value::Array(all) => {
            let mut rest = all.iter().filter_map(Value::as_str).filter(|t| *t != "null");
            rest.next().filter(|_| rest.next().is_none())
        }
        t => t.as_str(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(declared: Value, spec: FieldSpec) -> Result<Field, String> {
        let schema = json!({"properties": {"body": {"properties": {"x": declared}, "required": ["x"]}}});
        Field::new(&schema, "body.x", &spec, " What? ")
    }

    fn plain(declared: Value) -> Field {
        field(declared, FieldSpec::default()).unwrap()
    }

    #[test]
    fn a_form_offers_what_the_schema_allows() {
        for (declared, offered) in [
            (json!({"type": "string", "maxLength": 9, "format": "email", "pattern": "a"}), json!({"maxLength": 9, "format": "email", "type": "string"})),
            (json!({"type": ["string", "null"], "format": "uuid"}), json!({"type": "string"})),
            (json!({"type": "integer", "minimum": 1, "maximum": 5}), json!({"minimum": 1, "maximum": 5, "type": "integer"})),
            (json!({"anyOf": [{"type": "number"}, {"type": "null"}]}), json!({"type": "number"})),
            (json!({"type": "boolean"}), json!({"type": "boolean"})),
            (json!({"type": "string", "enum": ["a", "b", null]}), json!({"enum": ["a", "b"], "type": "string"})),
            (json!({"type": "integer", "enum": [1, 2]}), json!({"enum": ["1", "2"], "type": "string"})),
        ] {
            let mut offered = offered;
            offered["title"] = json!("What?");
            let form = form(&[plain(declared.clone())]);
            assert_eq!(form, json!({"type": "object", "properties": {"body.x": offered}, "required": ["body.x"]}), "{declared}");
        }
        // what the overlay says goes before the schema
        let spec = FieldSpec { enum_values: Some(vec![json!("a")]), required: Some(false), ..Default::default() };
        let form = form(&[field(json!({"type": "string"}), spec).unwrap()]);
        assert_eq!(form, json!({"type": "object", "properties": {"body.x": {"enum": ["a"], "type": "string", "title": "What?"}}}));
    }

    #[test]
    fn what_a_form_cannot_ask_for_is_refused() {
        for declared in [
            json!({"type": "object"}),
            json!({"type": "array", "items": {"type": "string", "enum": ["a"]}}),
            json!({"type": ["string", "integer"]}),
            json!({"oneOf": [{"type": "string"}, {"type": "integer"}]}),
            json!({"enum": [{"a": 1}]}),
            json!({"type": "string", "format": "password"}),
            json!({"type": "string", "format": "binary"}),
            json!({}),
        ] {
            assert!(field(declared.clone(), FieldSpec::default()).is_err(), "{declared}");
        }
        assert!(Field::new(&json!({"properties": {}}), "body.x", &FieldSpec::default(), "?").is_err());
    }

    #[test]
    fn a_field_is_taken_out_with_what_it_leaves_empty() {
        for (args, left) in [
            (json!({"body": {"a": {"b": 1}}, "q": 1}), json!({"q": 1})),
            (json!({"body": {"a": {"b": 1}, "c": {}}}), json!({"body": {"c": {}}})),
            (json!({"body": {"a": 1}}), json!({"body": {"a": 1}})),
            (json!({"body": {}}), json!({})),
            (json!({}), json!({})),
        ] {
            let mut out = args.clone();
            take_out(&mut out, "body.a.b");
            assert_eq!(out, left, "{args}");
        }
    }

    #[test]
    fn an_answer_has_to_fit() {
        let read = |declared: Value, answer: Value| plain(declared).read(Some(&answer)).map(|v| v.unwrap());
        let text = json!({"type": "string", "minLength": 2, "maxLength": 3});
        let whole = json!({"type": "integer", "minimum": 1, "maximum": 5});
        let choice = json!({"enum": ["a", 2, true]});
        for (declared, answer, sent) in [
            (&text, json!("äöü"), json!("äöü")),
            (&whole, json!(5), json!(5)),
            (&whole, json!("5"), json!(5)),
            (&whole, json!(5.0), json!(5)),
            (&json!({"type": "number"}), json!(0.5), json!(0.5)),
            (&json!({"type": "boolean"}), json!(false), json!(false)),
            (&choice, json!("2"), json!(2)),
            (&choice, json!("true"), json!(true)),
        ] {
            assert_eq!(read(declared.clone(), answer.clone()), Ok(sent), "{answer}");
        }
        for (declared, answer) in [
            (&text, json!("a")), (&text, json!("abcd")), (&text, json!(12)), (&text, json!("  ")), (&text, json!({"a": 1})),
            (&whole, json!(0)), (&whole, json!(6)), (&whole, json!(1.5)), (&whole, json!("five")), (&whole, json!(true)),
            (&json!({"type": "boolean"}), json!("maybe")), (&choice, json!("b")), (&choice, Value::Null),
        ] {
            let e = plain(declared.clone()).read(Some(&answer)).expect_err("doesn't fit");
            assert!(e.starts_with("body.x ") && !e.contains("abcd") && !e.contains("five"), "{e}");
        }
        // one that isn't required may be left empty, and is then left out
        let spec = FieldSpec { required: Some(false), ..Default::default() };
        let f = field(json!({"type": "string"}), spec).unwrap();
        for empty in [None, Some(json!("")), Some(Value::Null)] {
            assert_eq!(f.read(empty.as_ref()), Ok(None));
        }
    }
}
