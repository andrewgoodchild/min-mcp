//! Load an OpenAPI spec (3.x or Swagger 2.0) and expose its operations in a
//! uniform shape, with $ref resolution. Ported from the Python spec_loader
//! (a Python prototype), whose logic is unit-tested there.
//!
//! This is the "API spec -> tools" half of the converter: it turns a spec into
//! ToolDef-shaped operations. The exec module is the other half (calling them).

use std::collections::HashMap;

use anyhow::{Context, Result};
use serde_json::{json, Value};

const HTTP_METHODS: &[&str] = &["get", "post", "put", "patch", "delete", "head", "options"];
/// Cap on a $ref expansion chain (ref -> schema -> ref -> ...). Structural
/// nesting does not count; cycles are cut via the seen-set.
const MAX_REF_CHAIN: usize = 12;
/// JSON nodes one resolved schema may hold. Three times the largest real schema
/// measured (Stripe, 2,978 nodes), so only runaway expansion is cut.
const MAX_RESOLVED_NODES: usize = 10_000;

/// State of one depth-limited pass of [`Spec::resolve`].
struct Expansion {
    limit: usize,
    budget: usize,
    cut: bool,
}

#[derive(Debug, Clone)]
pub struct Operation {
    pub op_id: String,
    pub method: String,
    pub path: String,
    pub summary: String,
    pub description: String,
    pub raw: Value,
}

impl Operation {
    pub fn one_line(&self) -> String {
        let text = if !self.summary.is_empty() {
            self.summary.clone()
        } else {
            self.description.lines().next().unwrap_or("").chars().take(120).collect()
        };
        format!("{}: {} {} — {text}", self.op_id, self.method.to_uppercase(), self.path)
    }
}

/// Header names an agent never sets: OpenAPI ignores the first three as
/// parameters, and the rest are the HTTP client's or the connection's.
const RESERVED_HEADERS: [&str; 15] = [
    "accept", "content-type", "authorization", "host", "content-length", "transfer-encoding", "connection",
    "keep-alive", "te", "trailer", "upgrade", "expect", "cookie", "user-agent", "proxy-authorization",
];

const MULTIPART: &str = "multipart/form-data";

/// How a request body goes on the wire.
#[derive(Debug, Clone, PartialEq)]
pub enum BodyEncoding {
    Json,
    /// `application/x-www-form-urlencoded`, and the default.
    Form,
    /// `multipart/form-data`, with the media type's `encoding` map.
    Multipart(Value),
    /// The bytes themselves, as this media type.
    Raw(String),
}

/// How one query parameter's value is serialized onto the wire. Arrays are the
/// only interesting case — scalars are always `key=value` — and different specs
/// disagree: `Repeated` is the OpenAPI 3 default (`form`+`explode`, e.g. GitHub);
/// `Deep` is bracket notation (`deepObject`, e.g. Stripe's `expand[0]=`);
/// `Delimited` joins with a separator (`form`+`explode:false`, or Swagger 2.0
/// `collectionFormat` csv/ssv/tsv/pipes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryStyle {
    Repeated,
    Delimited(char),
    Deep,
}

pub struct Spec {
    // spec metadata, surfaced by `minmcp inspect` diagnostics
    #[allow(dead_code)]
    pub title: String,
    #[allow(dead_code)]
    pub version: String,
    /// Swagger 2.0 (`swagger: "2.0"`) vs OpenAPI 3.x — they differ on the default
    /// array-query serialization (2.0 defaults to csv; 3.x to repeated keys).
    swagger2: bool,
    root: Value,
    /// Header parameters the agent is not offered: what the config sends, and
    /// what the spec's own security schemes use for a credential.
    withheld_headers: Vec<String>,
    pub operations: Vec<Operation>,
    by_id: HashMap<String, usize>,
}

impl Spec {
    pub fn load(path: &str) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read spec {path}"))?;
        let root: Value = if path.ends_with(".yaml") || path.ends_with(".yml") {
            serde_yaml::from_str(&text).context("parse spec yaml")?
        } else {
            serde_json::from_str(&text).context("parse spec json")?
        };
        Self::from_value(root)
    }

    pub fn from_value(root: Value) -> Result<Self> {
        let info = root.get("info").cloned().unwrap_or(json!({}));
        let title = info.get("title").and_then(Value::as_str).unwrap_or("?").to_string();
        let version = match info.get("version") {
            Some(Value::String(s)) => s.clone(),
            Some(v) => v.to_string(),
            None => "?".to_string(),
        };

        let mut operations = Vec::new();
        if let Some(paths) = root.get("paths").and_then(Value::as_object) {
            for (path, item) in paths {
                let Some(item) = deref(&root, item).as_object() else { continue };
                let shared = item.get("parameters").and_then(Value::as_array);
                for (method, op) in item {
                    let m = method.to_lowercase();
                    if !HTTP_METHODS.contains(&m.as_str()) || !op.is_object() {
                        continue;
                    }
                    operations.push(Operation {
                        op_id: make_op_id(op, &m, path),
                        method: m,
                        path: path.clone(),
                        summary: op.get("summary").and_then(Value::as_str).unwrap_or("").to_string(),
                        description: op
                            .get("description")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        raw: with_shared_params(&root, op, shared),
                    });
                }
            }
        }
        // Guarantee unique op_ids so every operation stays reachable and dispatch
        // is unambiguous. Messy real specs (min-mcp's target) ship duplicate
        // operationIds, or omit them so two paths generate the same slug; without
        // this the by_id map would silently drop all but the last, and the surface
        // would list two tools sharing one id. Collisions get a numeric suffix,
        // re-checked so a bumped id can't land on an existing one.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for op in &mut operations {
            if seen.contains(&op.op_id) {
                let base = op.op_id.clone();
                let mut i = 2;
                while seen.contains(&format!("{base}_{i}")) {
                    i += 1;
                }
                op.op_id = format!("{base}_{i}");
            }
            seen.insert(op.op_id.clone());
        }
        let by_id = operations.iter().enumerate().map(|(i, o)| (o.op_id.clone(), i)).collect();
        let swagger2 = root.get("swagger").is_some();
        let withheld_headers = credential_headers(&root);
        Ok(Spec { title, version, swagger2, root, withheld_headers, operations, by_id })
    }

    /// Leave these header parameters out of the tools: the config sends them.
    pub fn withhold_headers(&mut self, names: impl IntoIterator<Item = String>) {
        self.withheld_headers.extend(names);
    }

    /// The header parameters the agent may set on an operation. Nothing else it
    /// sends as a header reaches the upstream.
    pub fn header_params(&self, op: &Operation) -> Vec<String> {
        let params = op.raw.get("parameters").and_then(Value::as_array);
        params
            .into_iter()
            .flatten()
            .map(|p| deref(&self.root, p))
            .filter(|p| p.get("in").and_then(Value::as_str) == Some("header"))
            .filter_map(|p| p.get("name").and_then(Value::as_str))
            .filter(|n| self.offers_header(n))
            .map(str::to_string)
            .collect()
    }

    fn offers_header(&self, name: &str) -> bool {
        !RESERVED_HEADERS.iter().any(|r| name.eq_ignore_ascii_case(r))
            && !self.withheld_headers.iter().any(|w| name.eq_ignore_ascii_case(w))
    }

    pub fn get(&self, op_id: &str) -> Option<&Operation> {
        self.by_id.get(op_id).map(|&i| &self.operations[i])
    }

    /// Inline $refs, cutting cycles, within [`MAX_RESOLVED_NODES`].
    ///
    /// A cycle is only cut along the current path, so a densely cross-linked spec
    /// re-expands the same schema on every route to it, and the tree grows
    /// exponentially: Microsoft Graph reached a 165 GB footprint resolving its
    /// catalog. So expansion deepens one ref level at a time and keeps the deepest
    /// pass that fits. Shallow passes come first, which means top-level fields always
    /// survive, and a schema that fits comes out whole.
    pub fn resolve(&self, node: &Value) -> Value {
        let mut best = None;
        for limit in 0..=MAX_REF_CHAIN {
            let mut pass = Expansion { limit, budget: MAX_RESOLVED_NODES, cut: false };
            let Some(value) = self.expand(node, 0, &[], &mut pass) else { break };
            best = Some(value);
            if !pass.cut {
                break;
            }
        }
        best.unwrap_or_else(|| node.clone())
    }

    /// One pass of [`Spec::resolve`]; `None` means the pass ran out of budget.
    /// `depth` counts ref expansions only.
    fn expand(&self, node: &Value, depth: usize, seen: &[String], pass: &mut Expansion) -> Option<Value> {
        pass.budget = pass.budget.checked_sub(1)?;
        Some(match node {
            Value::Object(map) => {
                if let Some(Value::String(r)) = map.get("$ref") {
                    if seen.iter().any(|s| s == r) {
                        return Some(json!({ "$circular": r }));
                    }
                    if !r.starts_with("#/") {
                        return Some(node.clone());
                    }
                    if depth >= pass.limit {
                        pass.cut = true;
                        // the chain cap keeps the raw ref; a size cut says what it left out
                        return Some(if pass.limit == MAX_REF_CHAIN { node.clone() } else { json!({ "$omitted": r }) });
                    }
                    let Some(target) = lookup(&self.root, r) else {
                        return Some(node.clone()); // dangling
                    };
                    let mut next = seen.to_vec();
                    next.push(r.clone());
                    return self.expand(target, depth + 1, &next, pass);
                }
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), self.expand(v, depth, seen, pass)?);
                }
                Value::Object(out)
            }
            Value::Array(a) => {
                let mut out = Vec::with_capacity(a.len());
                for v in a {
                    out.push(self.expand(v, depth, seen, pass)?);
                }
                Value::Array(out)
            }
            other => other.clone(),
        })
    }

    /// The request-body schema (the JSON the caller's `body` fills), or null.
    /// `resolve` expands `$ref`s inline (get_tool_details); skipping it keeps load
    /// O(op) for huge specs — refs are expanded lazily on demand.
    pub fn body_schema(&self, op: &Operation, resolve: bool) -> Value {
        let rb = op.raw.get("requestBody").unwrap_or(&Value::Null);
        // `resolve` expands $refs inline (needed for get_tool_details); skipping it
        // keeps load O(op) for huge specs — refs are expanded lazily on demand.
        // The body's own ref is followed either way, or it would look absent.
        let rb = if resolve { self.resolve(rb) } else { deref(&self.root, rb).clone() };
        let content = rb.get("content").and_then(Value::as_object);
        let Some(content) = content else { return Value::Null };
        pick_media(content)
            .and_then(|(_, media)| media.get("schema").cloned())
            .unwrap_or(Value::Null)
    }

    /// The media type an operation's request body is sent as (drives encoding).
    /// Chosen by the SAME rule as [`Spec::body_schema`], so the schema the agent
    /// fills and the encoding the request uses can never disagree (an op that
    /// lists `application/x-www-form-urlencoded` before `application/json` used
    /// to show the JSON schema but send form-encoded bytes).
    ///
    /// Swagger 2.0 has no `requestBody`: an `in: body` parameter is sent as what
    /// the operation (else the document) `consumes`, JSON when it says nothing.
    pub fn body_media_type(&self, op: &Operation) -> Option<String> {
        if let Some(rb) = op.raw.get("requestBody") {
            let content = deref(&self.root, rb).get("content")?.as_object()?;
            return pick_media(content).map(|(k, _)| k.clone());
        }
        let params = op.raw.get("parameters")?.as_array()?;
        let is_in = |p: &Value, place: &str| p.get("in").and_then(Value::as_str) == Some(place);
        let params: Vec<&Value> = params.iter().map(|p| deref(&self.root, p)).collect();
        // Swagger 2.0 allows a file only in a multipart form.
        if params.iter().any(|p| is_in(p, "formData") && crate::files::is_file(p)) {
            return Some(MULTIPART.to_string());
        }
        if !params.iter().any(|p| is_in(p, "body")) {
            return None;
        }
        let consumes: Vec<&str> = op
            .raw
            .get("consumes")
            .or_else(|| self.root.get("consumes"))
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let json = consumes.iter().find(|m| m.contains("json"));
        Some(json.or(consumes.first()).copied().unwrap_or("application/json").to_string())
    }

    /// How an operation's body goes on the wire. `declared` is its schema as the
    /// spec has it ([`Spec::declared_body`]).
    pub fn body_encoding(&self, op: &Operation, declared: &Value) -> BodyEncoding {
        let media = self.body_media_type(op).unwrap_or_default();
        if media.contains("json") {
            BodyEncoding::Json
        } else if media.starts_with(MULTIPART) {
            let content = op.raw.get("requestBody").and_then(|rb| deref(&self.root, rb).get("content"));
            let encoding = content.and_then(Value::as_object).and_then(pick_media).and_then(|(_, m)| m.get("encoding"));
            BodyEncoding::Multipart(encoding.cloned().unwrap_or(Value::Null))
        } else if !media.is_empty()
            && !media.contains("x-www-form-urlencoded")
            && (declared.is_null()
                || crate::files::is_file(declared)
                || declared.get("type").and_then(Value::as_str) == Some("string"))
        {
            BodyEncoding::Raw(media)
        } else {
            BodyEncoding::Form // Stripe and most legacy APIs
        }
    }

    /// The body's schema as the spec declares it, `$ref`s followed: the request
    /// body's, or for Swagger 2.0 its `in: body` or `in: formData` parameters'.
    pub fn declared_body(&self, op: &Operation) -> Value {
        let params = self.resolve(op.raw.get("parameters").unwrap_or(&Value::Null));
        self.body_of(op, params.as_array().map_or(&[], Vec::as_slice), true)
    }

    fn body_of(&self, op: &Operation, params: &[Value], resolve: bool) -> Value {
        let mut body = self.body_schema(op, resolve); // OpenAPI 3.0 requestBody
        let mut form_props = serde_json::Map::new();
        let mut form_req: Vec<&str> = Vec::new();
        for p in params {
            let Some(name) = p.get("name").and_then(Value::as_str).filter(|n| !n.is_empty()) else { continue };
            match p.get("in").and_then(Value::as_str) {
                // Swagger 2.0 body/form
                Some("body") => {
                    let s = p.get("schema").cloned().unwrap_or(Value::Null);
                    body = if resolve { self.resolve(&s) } else { s };
                }
                Some("formData") => {
                    form_props.insert(name.to_string(), param_prop(p));
                    if p.get("required").and_then(Value::as_bool).unwrap_or(false) {
                        form_req.push(name);
                    }
                }
                _ => {}
            }
        }
        if body.is_null() && !form_props.is_empty() {
            body = json!({"type": "object", "properties": Value::Object(form_props)});
            if !form_req.is_empty() {
                body["required"] = json!(form_req);
            }
        }
        body
    }

    /// Per-query-parameter wire serialization, resolved from each parameter's
    /// declared `style`/`explode` (OpenAPI 3) or `collectionFormat` (Swagger 2.0).
    /// This is what makes array query params correct across APIs: GitHub declares
    /// nothing, so its arrays take the OpenAPI default (`form`+`explode` → repeated
    /// keys), while Stripe declares `deepObject` (bracketed). Serializing every
    /// array the same way is wrong for one of them.
    pub fn query_styles(&self, op: &Operation) -> HashMap<String, QueryStyle> {
        let raw = op.raw.get("parameters").cloned().unwrap_or(json!([]));
        let params = self.resolve(&raw);
        let empty = Vec::new();
        params
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .filter(|p| p.get("in").and_then(Value::as_str) == Some("query"))
            .filter_map(|p| {
                let name = p.get("name").and_then(Value::as_str)?;
                Some((name.to_string(), self.query_style_of(p)))
            })
            .collect()
    }

    /// The serialization to assume for a query parameter the spec doesn't declare
    /// (an agent-supplied key not in `parameters`): the version's array default —
    /// csv for Swagger 2.0, repeated keys for OpenAPI 3.
    pub fn default_query_style(&self) -> QueryStyle {
        if self.swagger2 {
            QueryStyle::Delimited(',')
        } else {
            QueryStyle::Repeated
        }
    }

    fn query_style_of(&self, p: &Value) -> QueryStyle {
        // Swagger 2.0: collectionFormat (has no style/explode).
        if let Some(cf) = p.get("collectionFormat").and_then(Value::as_str) {
            return match cf {
                "multi" => QueryStyle::Repeated,
                "ssv" => QueryStyle::Delimited(' '),
                "tsv" => QueryStyle::Delimited('\t'),
                "pipes" => QueryStyle::Delimited('|'),
                _ => QueryStyle::Delimited(','), // csv — the Swagger 2.0 default
            };
        }
        // OpenAPI 3: style + explode (explode defaults to true only for `form`).
        match p.get("style").and_then(Value::as_str) {
            Some("deepObject") => QueryStyle::Deep,
            Some("spaceDelimited") => delimited_or_repeated(p, ' '),
            Some("pipeDelimited") => delimited_or_repeated(p, '|'),
            Some("form") => {
                if param_explode(p, true) {
                    QueryStyle::Repeated
                } else {
                    QueryStyle::Delimited(',')
                }
            }
            // No style declared (or an unknown one) → the version default.
            _ => self.default_query_style(),
        }
    }

    /// A tool input schema describing the {path_params, query_params, header_params,
    /// body} envelope the caller uses, with only the parts the operation takes
    /// for the last two. Its params are surfaced as real named
    /// properties (with their spec descriptions), and the body schema is resolved
    /// inline. Handles BOTH OpenAPI 3.0 (`requestBody`) and Swagger 2.0 (`in: body`
    /// / `in: formData` parameters). This is what get_tool_details shows for a
    /// spec-backed tool.
    pub fn tool_input_schema(&self, op: &Operation) -> Value {
        let mut schema = self.build_input_schema(op, true);
        state_null(&mut schema);
        schema
    }

    /// [`Self::tool_input_schema`] as `authored_sha` fingerprints it: before what
    /// the spec says is restated for JSON Schema. Users keep those pins in their
    /// configs, so it also keeps the `"body": null` that an operation without a
    /// request body had up to 0.6.
    pub fn pinned_input_schema(&self, op: &Operation) -> Value {
        let mut schema = self.build_input_schema(op, true);
        if let Some(props) = schema["properties"].as_object_mut() {
            props.entry("body").or_insert(Value::Null);
        }
        schema
    }

    /// A cheap input schema for LOAD time: the same envelope, but `$ref`s are left
    /// unexpanded. Resolving a shared schema once per op (× thousands of ops) is
    /// what made a 11k-op spec (Microsoft Graph) unloadable; this defers it so a
    /// single tool is resolved only when `get_tool_details` asks for it.
    pub fn tool_input_schema_shallow(&self, op: &Operation) -> Value {
        self.build_input_schema(op, false)
    }

    fn build_input_schema(&self, op: &Operation, resolve: bool) -> Value {
        let raw_params = op.raw.get("parameters").cloned().unwrap_or(json!([]));
        let params = if resolve { self.resolve(&raw_params) } else { raw_params };
        let empty = Vec::new();
        let params = params.as_array().unwrap_or(&empty);

        let mut path_props = serde_json::Map::new();
        let mut path_req: Vec<String> = Vec::new();
        let mut query_props = serde_json::Map::new();
        let mut query_req: Vec<String> = Vec::new();
        let mut header_props = serde_json::Map::new();
        let mut header_req: Vec<String> = Vec::new();

        for p in params {
            let name = p.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            if name.is_empty() {
                continue; // an unresolved $ref-param (shallow mode) — surfaced when resolved
            }
            let required = p.get("required").and_then(Value::as_bool).unwrap_or(false);
            match p.get("in").and_then(Value::as_str).unwrap_or("") {
                "path" => {
                    path_props.insert(name.clone(), param_prop(p));
                    if required {
                        path_req.push(name);
                    }
                }
                "query" => {
                    query_props.insert(name.clone(), param_prop(p));
                    if required {
                        query_req.push(name);
                    }
                }
                "header" if self.offers_header(&name) => {
                    header_props.insert(name.clone(), param_prop(p));
                    if required {
                        header_req.push(name);
                    }
                }
                _ => {} // a body or form field (`body_of`), a withheld header, a cookie
            }
        }

        let mut body = self.body_of(op, params, resolve);
        let encoding = self.body_encoding(op, &body);
        if body.is_null() && matches!(op.method.as_str(), "post" | "put" | "patch") && self.body_media_type(op).is_some() {
            // Declared with no schema: anything goes, but it does take one. Not
            // on a GET, where a body means nothing and GitHub's spec has one.
            body = match &encoding {
                BodyEncoding::Raw(media) => json!({"type": "string", "format": "binary", "description": format!("The request body, sent as {media}.")}),
                _ => json!({"description": "The request body."}),
            };
        }
        if matches!(encoding, BodyEncoding::Multipart(_) | BodyEncoding::Raw(_)) {
            crate::files::describe_files(&mut body);
        }

        // `path_params` and `query_params` are always there, as they have been;
        // the other two only when the operation has them. `body: null` in
        // particular is not a schema, and strict clients refuse the tool for it.
        let mut properties = serde_json::Map::new();
        properties.insert("path_params".into(), param_object(path_props, path_req, "Values for {placeholders} in the path."));
        properties.insert("query_params".into(), param_object(query_props, query_req, "Query-string parameters."));
        let mut parts = "path_params, query_params, body";
        if !header_props.is_empty() {
            parts = "path_params, query_params, header_params, body";
            properties.insert("header_params".into(), param_object(header_props, header_req, "HTTP request headers."));
        }
        if !body.is_null() {
            properties.insert("body".into(), body);
        }
        json!({
            "type": "object",
            "description": format!("{} {} — call via {{{parts}}}.", op.method.to_uppercase(), op.path),
            "properties": properties,
        })
    }
}

/// Say in JSON Schema what OpenAPI 3.0 says with `nullable: true`, which JSON
/// Schema doesn't know: a client that validates would refuse a null the API
/// takes. Whatever constrains the value is widened to let null through.
fn state_null(schema: &mut Value) {
    let Some(node) = schema.as_object_mut() else { return };
    // Only where a schema can be: a property may itself be called `nullable`.
    for (key, v) in node.iter_mut() {
        match (key.as_str(), v) {
            ("properties" | "patternProperties", Value::Object(props)) => props.values_mut().for_each(state_null),
            ("allOf" | "anyOf" | "oneOf", Value::Array(branches)) => branches.iter_mut().for_each(state_null),
            ("items" | "additionalProperties", v) => state_null(v),
            _ => {}
        }
    }
    let constrained = ["type", "enum", "allOf", "anyOf", "oneOf"].iter().any(|k| node.contains_key(*k));
    if node.get("nullable") != Some(&Value::Bool(true)) || !constrained || node.contains_key("$ref") {
        return; // with nothing to widen, null is let through already
    }
    node.shift_remove("nullable");
    match node.get_mut("type") {
        Some(Value::Array(types)) if !types.iter().any(|t| t == "null") => types.push(json!("null")),
        Some(ty @ Value::String(_)) if ty != "null" => *ty = json!([ty.take(), "null"]),
        _ => {}
    }
    // An enum often leaves null out. The clarified spec says that forbids it;
    // authors who also wrote `nullable` meant to allow it.
    if let Some(Value::Array(values)) = node.get_mut("enum") {
        if !values.iter().any(Value::is_null) {
            values.push(Value::Null);
        }
    }
    let null_only = json!({"type": "null"});
    if ["allOf", "oneOf"].iter().any(|k| node.contains_key(*k)) {
        // A null branch in `allOf` would forbid everything else, and a second
        // one in `oneOf` would forbid null, so they go behind an `anyOf`.
        let mut rest = serde_json::Map::new();
        for k in ["allOf", "anyOf", "oneOf"] {
            if let Some(v) = node.shift_remove(k) {
                rest.insert(k.to_string(), v);
            }
        }
        node.insert("anyOf".into(), json!([rest, null_only]));
    } else if let Some(Value::Array(branches)) = node.get_mut("anyOf") {
        if !branches.contains(&null_only) {
            branches.push(null_only);
        }
    }
}

/// The headers a spec's `apiKey` security schemes carry a credential in. Some
/// specs list the same header as a parameter too, and an agent asked for a
/// credential makes one up.
fn credential_headers(root: &Value) -> Vec<String> {
    let schemes = root.pointer("/components/securitySchemes").or_else(|| root.get("securityDefinitions"));
    schemes
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(_, s)| deref(root, s))
        .filter(|s| s.get("in").and_then(Value::as_str) == Some("header"))
        .filter_map(|s| s.get("name").and_then(Value::as_str).map(str::to_string))
        .collect()
}

/// Follow a local `$ref` (`#/a/b`) to its target. Segments are JSON Pointer
/// tokens (RFC 6901): `~1` is `/` and `~0` is `~`, which is how a reference
/// into `paths` has to be written. In a URI fragment a segment may also be
/// percent-encoded (`%7Bid%7D`).
fn lookup<'a>(root: &'a Value, reference: &str) -> Option<&'a Value> {
    let step = |node: &'a Value, key: &str| match node {
        Value::Array(a) => a.get(key.parse::<usize>().ok()?),
        _ => node.get(key),
    };
    let mut node = root;
    for raw in reference.strip_prefix("#/")?.split('/') {
        let unescape = |s: &str| s.replace("~1", "/").replace("~0", "~");
        node = step(node, &unescape(raw)).or_else(|| step(node, &unescape(&percent_decode(raw)?)))?;
    }
    Some(node)
}

/// `%XX` decoding for one pointer segment; `None` if there is nothing to decode
/// or the result isn't UTF-8.
fn percent_decode(s: &str) -> Option<String> {
    if !s.contains('%') {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%').then(|| b.get(i + 1..i + 3)).flatten();
        match hex.and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok()) {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// `node` itself, or what its `$ref` chain ends at. Shallow: nested refs stay.
/// A dangling or endless chain gives the last node reached.
fn deref<'a>(root: &'a Value, node: &'a Value) -> &'a Value {
    let mut cur = node;
    for _ in 0..MAX_REF_CHAIN {
        let next = cur.get("$ref").and_then(Value::as_str).and_then(|r| lookup(root, r));
        match next {
            Some(n) => cur = n,
            None => break,
        }
    }
    cur
}

/// An operation with its path item's `parameters` folded in. OpenAPI lets a path
/// declare them once for every method; an operation overrides one by repeating
/// its `name` and `in`.
fn with_shared_params(root: &Value, op: &Value, shared: Option<&Vec<Value>>) -> Value {
    let mut op = op.clone();
    let Some(shared) = shared.filter(|s| !s.is_empty()) else { return op };
    let key = |p: &Value| {
        let p = deref(root, p);
        (p.get("name").cloned(), p.get("in").cloned())
    };
    let own = op.get("parameters").and_then(Value::as_array).cloned().unwrap_or_default();
    let overridden: Vec<_> = own.iter().map(key).collect();
    let mut params: Vec<Value> = shared.iter().filter(|p| !overridden.contains(&key(p))).cloned().collect();
    params.extend(own);
    op["parameters"] = Value::Array(params);
    op
}

/// One rule for choosing among a request body's declared media types:
/// `application/json` if present, else the first declared. Shared by the
/// schema view and the encoding choice so the two stay consistent.
fn pick_media(content: &serde_json::Map<String, Value>) -> Option<(&String, &Value)> {
    content
        .get_key_value("application/json")
        .or_else(|| content.iter().next())
}

fn param_explode(p: &Value, default: bool) -> bool {
    p.get("explode").and_then(Value::as_bool).unwrap_or(default)
}

/// `spaceDelimited`/`pipeDelimited` join with their separator unless `explode`
/// is set, in which case they degrade to repeated keys (per the OpenAPI table).
fn delimited_or_repeated(p: &Value, sep: char) -> QueryStyle {
    if param_explode(p, false) {
        QueryStyle::Repeated
    } else {
        QueryStyle::Delimited(sep)
    }
}

/// One parameter's JSON-Schema. OpenAPI 3.0 nests the type in `schema`; Swagger 2.0
/// puts type/format/items/enum inline. Carries the `description` either way.
fn param_prop(p: &Value) -> Value {
    let mut prop = p.get("schema").cloned().unwrap_or_else(|| {
        let mut m = serde_json::Map::new();
        for k in ["type", "format", "items", "enum"] {
            if let Some(v) = p.get(k) {
                m.insert(k.to_string(), v.clone());
            }
        }
        Value::Object(m)
    });
    if let (Some(o), Some(d)) = (prop.as_object_mut(), p.get("description")) {
        o.entry("description".to_string()).or_insert_with(|| d.clone());
    }
    prop
}

/// Assemble a path_params/query_params object schema, omitting empty properties
/// (so a tool with no query params still reads cleanly).
fn param_object(props: serde_json::Map<String, Value>, required: Vec<String>, desc: &str) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("type".into(), json!("object"));
    m.insert("description".into(), json!(desc));
    if !props.is_empty() {
        m.insert("properties".into(), Value::Object(props));
    }
    if !required.is_empty() {
        m.insert("required".into(), json!(required));
    }
    Value::Object(m)
}

fn make_op_id(op: &Value, method: &str, path: &str) -> String {
    if let Some(id) = op.get("operationId").and_then(Value::as_str) {
        return id.to_string();
    }
    // match the Python: strip braces, path separators become underscores
    let slug: String = path.trim_matches('/').replace('/', "_").replace(['{', '}'], "");
    format!("{method}_{slug}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mini() -> Spec {
        Spec::from_value(json!({
            "info": {"title": "Mini", "version": "1.0"},
            "paths": {
                "/widgets": {
                    "get": {"operationId": "ListWidgets", "summary": "List widgets"},
                    "post": {
                        "operationId": "CreateWidget", "summary": "Create a widget",
                        "requestBody": {"content": {"application/json": {"schema":
                            {"$ref": "#/components/schemas/Widget"}}}}
                    }
                },
                "/widgets/{id}": {"get": {"summary": "Get one"}}
            },
            "components": {"schemas": {"Widget": {"type": "object", "properties": {
                "name": {"type": "string"},
                "parent": {"$ref": "#/components/schemas/Widget"}
            }}}}
        })).unwrap()
    }

    #[test]
    fn enumerates_and_generates_op_ids() {
        let s = mini();
        assert_eq!(s.operations.len(), 3);
        assert!(s.get("ListWidgets").is_some());
        assert!(s.get("get_widgets_id").is_some()); // generated
    }

    #[test]
    fn shallow_schema_defers_ref_expansion() {
        // Lazy resolution: the load-time (shallow) schema keeps `$ref`s unexpanded
        // (cheap — this is what lets an 11k-op spec load instantly); the on-demand
        // (full) schema expands them. Same op, two costs.
        let s = mini(); // CreateWidget body -> $ref #/components/schemas/Widget
        let op = s.get("CreateWidget").unwrap();
        let shallow = s.tool_input_schema_shallow(op);
        let full = s.tool_input_schema(op);
        assert!(shallow["properties"]["body"].get("$ref").is_some(), "shallow keeps the $ref (deferred)");
        assert_eq!(full["properties"]["body"]["properties"]["name"]["type"], json!("string"), "resolved expands it");
    }

    #[test]
    fn input_schema_surfaces_params_and_handles_swagger2_body() {
        // Swagger 2.0 shapes: params carry type inline; the body is an `in: body`
        // parameter (not requestBody), and refs are #/definitions/*.
        let s = Spec::from_value(json!({
            "info": {"title": "T", "version": "1"},
            "paths": {
                "/pet": {"post": {"operationId": "addPet", "parameters": [
                    {"name": "verbose", "in": "query", "type": "boolean", "description": "chatty"},
                    {"name": "body", "in": "body", "schema": {"$ref": "#/definitions/Pet"}}
                ]}},
                "/pet/{petId}": {"get": {"operationId": "getPet", "parameters": [
                    {"name": "petId", "in": "path", "required": true, "type": "integer", "description": "the id"}
                ]}}
            },
            "definitions": {"Pet": {"type": "object", "properties": {"name": {"type": "string"}}}}
        })).unwrap();

        let add = s.tool_input_schema(s.get("addPet").unwrap());
        let p = &add["properties"];
        // BUG 1 fixed: no internal metadata leaks to the agent
        assert!(p.get("_openapi_parameters").is_none());
        // BUG 2 fixed: Swagger 2.0 `in: body` resolves into `body`
        assert_eq!(p["body"]["properties"]["name"]["type"], json!("string"));
        // query param surfaces as a named property with its inline type + description
        assert_eq!(p["query_params"]["properties"]["verbose"]["type"], json!("boolean"));
        assert_eq!(p["query_params"]["properties"]["verbose"]["description"], json!("chatty"));

        // path param: named, typed, and marked required
        let get = s.tool_input_schema(s.get("getPet").unwrap());
        let pp = &get["properties"]["path_params"];
        assert_eq!(pp["properties"]["petId"]["type"], json!("integer"));
        assert_eq!(pp["required"], json!(["petId"]));
    }

    #[test]
    fn duplicate_op_ids_are_disambiguated() {
        // Duplicate operationIds (a real hazard in hand-written specs) must leave
        // every operation reachable, not collapse to the last one. A pre-existing
        // suffixed id must not be clobbered either.
        let s = Spec::from_value(json!({
            "info": {"title": "T", "version": "1"},
            "paths": {
                "/a": {"get": {"operationId": "dup"}},
                "/b": {"get": {"operationId": "dup"}},
                "/c": {"get": {"operationId": "dup_2"}}
            }
        })).unwrap();
        assert_eq!(s.operations.len(), 3);
        let ids: std::collections::HashSet<_> = s.operations.iter().map(|o| o.op_id.clone()).collect();
        assert_eq!(ids.len(), 3, "all three op_ids distinct");
        // b's "dup" bumps to "dup_2"; c already *is* "dup_2", so it bumps to
        // "dup_2_2" — the suffix re-checks so a bump never lands on a live id.
        assert_eq!(ids, ["dup", "dup_2", "dup_2_2"].iter().map(|s| s.to_string()).collect());
        // and each is independently resolvable through the by_id map
        for id in ["dup", "dup_2", "dup_2_2"] {
            assert!(s.get(id).is_some(), "{id} resolvable");
        }
    }

    #[test]
    fn query_styles_openapi3_defaults_and_declared() {
        // OpenAPI 3: an undeclared-style array param takes the form+explode
        // default (Repeated); deepObject -> Deep; form+explode:false -> csv.
        let s = Spec::from_value(json!({
            "openapi": "3.0.0", "info": {"title": "T", "version": "1"},
            "paths": {"/x": {"get": {"operationId": "X", "parameters": [
                {"name": "exclude", "in": "query", "schema": {"type": "array", "items": {"type": "string"}}},
                {"name": "expand", "in": "query", "style": "deepObject", "explode": true, "schema": {"type": "array"}},
                {"name": "tags", "in": "query", "style": "form", "explode": false, "schema": {"type": "array"}},
                {"name": "ids", "in": "query", "style": "pipeDelimited", "schema": {"type": "array"}}
            ]}}}
        })).unwrap();
        let m = s.query_styles(s.get("X").unwrap());
        assert_eq!(m["exclude"], QueryStyle::Repeated);
        assert_eq!(m["expand"], QueryStyle::Deep);
        assert_eq!(m["tags"], QueryStyle::Delimited(','));
        assert_eq!(m["ids"], QueryStyle::Delimited('|'));
        assert_eq!(s.default_query_style(), QueryStyle::Repeated);
    }

    #[test]
    fn query_styles_swagger2_collection_format() {
        // Swagger 2.0: collectionFormat drives it; absent -> csv default. And the
        // version default itself differs from OpenAPI 3 (csv, not repeated).
        let s = Spec::from_value(json!({
            "swagger": "2.0", "info": {"title": "T", "version": "1"},
            "paths": {"/p": {"get": {"operationId": "P", "parameters": [
                {"name": "status", "in": "query", "type": "array", "collectionFormat": "multi", "items": {"type": "string"}},
                {"name": "ids", "in": "query", "type": "array", "items": {"type": "integer"}}
            ]}}}
        })).unwrap();
        let m = s.query_styles(s.get("P").unwrap());
        assert_eq!(m["status"], QueryStyle::Repeated); // multi
        assert_eq!(m["ids"], QueryStyle::Delimited(',')); // no collectionFormat -> csv
        assert_eq!(s.default_query_style(), QueryStyle::Delimited(','));
    }

    #[test]
    fn ref_resolution_inlines_and_cuts_cycles() {
        let s = mini();
        let schema = s.body_schema(s.get("CreateWidget").unwrap(), true);
        let dumped = serde_json::to_string(&schema).unwrap();
        assert!(dumped.contains("\"name\""));
        assert!(dumped.contains("$circular")); // the self-reference is cut
    }

    #[test]
    fn body_media_type_drives_encoding_choice() {
        // JSON op (GitHub-style) vs form op (Stripe-style) — the executor picks
        // encoding from this, so mechanics stay data-driven (design law 1).
        let s = Spec::from_value(json!({
            "info": {"title": "T", "version": "1"},
            "paths": {
                "/j": {"post": {"operationId": "J",
                    "requestBody": {"content": {"application/json": {"schema": {}}}}}},
                "/f": {"post": {"operationId": "F",
                    "requestBody": {"content": {"application/x-www-form-urlencoded": {"schema": {}}}}}}
            }
        })).unwrap();
        assert!(s.body_media_type(s.get("J").unwrap()).unwrap().contains("json"));
        assert!(s.body_media_type(s.get("F").unwrap()).unwrap().contains("form-urlencoded"));
    }

    #[test]
    fn body_schema_and_media_type_pick_the_same_content_entry() {
        // form listed FIRST, json second: both views must land on json — the
        // agent fills the JSON schema, so the request must be JSON-encoded.
        let s = Spec::from_value(json!({
            "info": {"title": "T", "version": "1"},
            "paths": {"/x": {"post": {"operationId": "X", "requestBody": {"content": {
                "application/x-www-form-urlencoded": {"schema": {"type": "object", "properties": {"form_only": {}}}},
                "application/json": {"schema": {"type": "object", "properties": {"json_only": {}}}}
            }}}}}
        })).unwrap();
        let op = s.get("X").unwrap();
        assert_eq!(s.body_media_type(op).as_deref(), Some("application/json"));
        assert!(s.body_schema(op, true)["properties"].get("json_only").is_some());
        // no json declared: both fall back to the first entry
        let s2 = Spec::from_value(json!({
            "info": {"title": "T", "version": "1"},
            "paths": {"/y": {"post": {"operationId": "Y", "requestBody": {"content": {
                "multipart/form-data": {"schema": {"type": "object", "properties": {"file": {}}}},
                "text/plain": {"schema": {"type": "string"}}
            }}}}}
        })).unwrap();
        let op = s2.get("Y").unwrap();
        assert_eq!(s2.body_media_type(op).as_deref(), Some("multipart/form-data"));
        assert!(s2.body_schema(op, true)["properties"].get("file").is_some());
    }

    #[test]
    fn ref_chain_cap_terminates() {
        // 20-link non-cyclic chain must terminate, not recurse forever
        let mut schemas = serde_json::Map::new();
        for i in 0..20 {
            schemas.insert(format!("S{i}"), json!({"$ref": format!("#/components/schemas/S{}", i+1)}));
        }
        schemas.insert("S20".into(), json!({"type": "string"}));
        let s = Spec::from_value(json!({
            "info": {"title": "Chain", "version": "1"},
            "paths": {"/x": {"post": {"operationId": "Op",
                "requestBody": {"content": {"application/json": {"schema":
                    {"$ref": "#/components/schemas/S0"}}}}}}},
            "components": {"schemas": schemas}
        })).unwrap();
        let _ = s.body_schema(s.get("Op").unwrap(), true); // must return, not hang
    }

    /// Every schema refers to every other, as Graph's entity types do. Cycle cutting
    /// alone leaves N! paths through 12 schemas, so this hangs without a budget.
    fn cross_linked() -> Spec {
        let names: Vec<String> = (0..12).map(|i| format!("S{i}")).collect();
        let mut schemas = serde_json::Map::new();
        for name in &names {
            let props: serde_json::Map<String, Value> = names
                .iter()
                .map(|n| (format!("to_{n}"), json!({"$ref": format!("#/components/schemas/{n}")})))
                .collect();
            schemas.insert(name.clone(), json!({"type": "object", "properties": props}));
        }
        Spec::from_value(json!({
            "info": {"title": "Linked", "version": "1"},
            "paths": {"/x": {"post": {"operationId": "Op",
                "requestBody": {"content": {"application/json": {"schema":
                    {"$ref": "#/components/schemas/S0"}}}}}}},
            "components": {"schemas": schemas}
        }))
        .unwrap()
    }

    fn node_count(v: &Value) -> usize {
        1 + match v {
            Value::Object(m) => m.values().map(node_count).sum(),
            Value::Array(a) => a.iter().map(node_count).sum(),
            _ => 0,
        }
    }

    #[test]
    fn a_cross_linked_spec_resolves_within_the_budget() {
        let s = cross_linked();
        let schema = s.body_schema(s.get("Op").unwrap(), true);
        assert!(node_count(&schema) <= MAX_RESOLVED_NODES, "{} nodes", node_count(&schema));
        assert!(schema.to_string().contains("$omitted"), "a size cut must say what it left out");
    }

    #[test]
    fn a_size_cut_keeps_every_top_level_field() {
        let s = cross_linked();
        let schema = s.body_schema(s.get("Op").unwrap(), true);
        let fields = schema["properties"].as_object().unwrap();
        assert_eq!(fields.len(), 12, "the shallow pass must survive a deep one running out");
    }

    #[test]
    fn a_schema_within_budget_is_never_marked_omitted() {
        let s = Spec::from_value(json!({
            "info": {"title": "Small", "version": "1"},
            "paths": {"/x": {"post": {"operationId": "Op",
                "requestBody": {"content": {"application/json": {"schema":
                    {"$ref": "#/components/schemas/A"}}}}}}},
            "components": {"schemas": {
                "A": {"type": "object", "properties": {"b": {"$ref": "#/components/schemas/B"}}},
                "B": {"type": "object", "properties": {"name": {"type": "string"}}}
            }}
        }))
        .unwrap();
        let schema = s.body_schema(s.get("Op").unwrap(), true);
        assert_eq!(schema["properties"]["b"]["properties"]["name"]["type"], "string");
        assert!(!schema.to_string().contains("$omitted"));
    }

    #[test]
    fn path_item_parameters_apply_to_every_operation_unless_overridden() {
        let s = Spec::from_value(json!({
            "paths": {"/w/{id}": {
                "parameters": [
                    {"$ref": "#/components/parameters/Id"},
                    {"name": "limit", "in": "query", "schema": {"type": "string"}}
                ],
                "get": {"operationId": "Get", "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer"}}]},
                "delete": {"operationId": "Delete"}
            }},
            "components": {"parameters": {"Id": {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}}}
        })).unwrap();
        let get = s.tool_input_schema(s.get("Get").unwrap());
        assert_eq!(get["properties"]["path_params"]["required"], json!(["id"]), "{get}");
        assert_eq!(get["properties"]["query_params"]["properties"]["limit"]["type"], "integer", "the operation's own wins");
        let delete = s.tool_input_schema(s.get("Delete").unwrap());
        assert_eq!(delete["properties"]["query_params"]["properties"]["limit"]["type"], "string");
    }

    #[test]
    fn the_body_media_type_is_found_through_a_ref_and_in_swagger2() {
        let s = Spec::from_value(json!({
            "paths": {"/w": {"post": {"operationId": "P", "requestBody": {"$ref": "#/components/requestBodies/W"}}}},
            "components": {"requestBodies": {"W": {"content": {"application/json": {"schema": {"type": "object"}}}}}}
        })).unwrap();
        assert_eq!(s.body_media_type(s.get("P").unwrap()).as_deref(), Some("application/json"));

        let v2 = Spec::from_value(json!({
            "swagger": "2.0", "consumes": ["application/xml", "application/vnd.x+json"],
            "paths": {"/w": {
                "post": {"operationId": "Body", "parameters": [{"name": "b", "in": "body", "schema": {"type": "object"}}]},
                "put": {"operationId": "Form", "parameters": [
                    {"name": "file", "in": "formData", "type": "string", "required": true},
                    {"name": "note", "in": "formData", "type": "string"}]}
            }}
        })).unwrap();
        assert_eq!(v2.body_media_type(v2.get("Body").unwrap()).as_deref(), Some("application/vnd.x+json"));
        let form = v2.get("Form").unwrap();
        assert_eq!(v2.body_media_type(form), None, "form fields stay form-encoded");
        assert_eq!(v2.tool_input_schema(form)["properties"]["body"]["required"], json!(["file"]));
    }

    #[test]
    fn a_ref_with_escaped_segments_resolves() {
        let root = json!({"paths": {"/w/{id}": {"x": 1}}, "a~b": [{"y": 2}]});
        assert_eq!(lookup(&root, "#/paths/~1w~1{id}/x"), Some(&json!(1)));
        assert_eq!(lookup(&root, "#/paths/~1w~1%7Bid%7D/x"), Some(&json!(1)));
        assert_eq!(lookup(&root, "#/a~0b/0/y"), Some(&json!(2)));
        assert_eq!(lookup(&root, "#/nope"), None);
        assert_eq!(lookup(&root, "other.yaml#/a"), None);
    }

    #[test]
    fn an_operation_without_a_body_declares_none() {
        let s = mini();
        let shape = |id: &str| s.tool_input_schema(s.get(id).unwrap())["properties"].clone();
        // `"body": null` isn't a schema, and a strict client drops the tool for it
        assert!(shape("ListWidgets").get("body").is_none());
        assert!(shape("ListWidgets").get("header_params").is_none());
        assert!(shape("CreateWidget")["body"].is_object());
    }

    #[test]
    fn a_body_with_no_schema_is_still_offered() {
        let s = Spec::from_value(json!({"paths": {"/x": {
            "put": {"operationId": "Raw", "requestBody": {"content": {"application/octet-stream": {}}}},
            "post": {"operationId": "Any", "requestBody": {"content": {"application/json": {}}}},
            "get": {"operationId": "Get", "requestBody": {"content": {"application/json": {"examples": {}}}}},
        }}})).unwrap();
        let body = |id: &str| s.tool_input_schema(s.get(id).unwrap())["properties"]["body"].clone();
        assert!(body("Raw")["properties"]["base64"].is_object(), "{}", body("Raw"));
        assert!(body("Any").is_object() && body("Any").get("type").is_none(), "{}", body("Any"));
        assert!(s.tool_input_schema(s.get("Get").unwrap())["properties"].get("body").is_none());
    }

    #[test]
    fn header_params_are_offered_except_what_is_not_the_agents_to_set() {
        let header = |name: &str| json!({"name": name, "in": "header", "required": true, "schema": {"type": "string"}});
        let mut s = Spec::from_value(json!({
            "paths": {"/x": {"get": {"operationId": "Op", "parameters": [
                {"$ref": "#/components/parameters/Match"}, header("Authorization"), header("Accept"),
                header("X-Api-Key"), header("Notion-Version"),
            ]}}},
            "components": {
                "parameters": {"Match": {"name": "If-Match", "in": "header", "required": true, "description": "ETag", "schema": {"type": "string"}}},
                "securitySchemes": {"k": {"type": "apiKey", "in": "header", "name": "x-api-key"}},
            },
        })).unwrap();
        s.withhold_headers(["notion-version".to_string()]);
        let op = s.get("Op").unwrap();
        assert_eq!(s.header_params(op), ["If-Match"]);
        let schema = s.tool_input_schema(op);
        assert_eq!(schema["properties"]["header_params"]["required"], json!(["If-Match"]));
        let props = &schema["properties"]["header_params"]["properties"];
        assert_eq!(props, &json!({"If-Match": {"type": "string", "description": "ETag"}}));
        assert!(schema["description"].as_str().unwrap().contains("header_params"));
    }

    #[test]
    fn a_swagger2_file_makes_the_form_multipart() {
        let s = Spec::from_value(json!({"swagger": "2.0", "paths": {"/f": {"post": {"operationId": "Up", "parameters": [
            {"name": "file", "in": "formData", "type": "file", "required": true, "description": "The scan"},
            {"name": "note", "in": "formData", "type": "string"}]}}}})).unwrap();
        let op = s.get("Up").unwrap();
        assert_eq!(s.body_encoding(op, &s.declared_body(op)), BodyEncoding::Multipart(Value::Null));
        let body = &s.tool_input_schema(op)["properties"]["body"];
        assert_eq!(body["properties"]["file"]["type"], json!(["string", "object"]), "`file` is no JSON Schema type");
        assert!(body["properties"]["file"]["description"].as_str().unwrap().starts_with("The scan"));
        assert_eq!(body["required"], json!(["file"]));
    }

    #[test]
    fn nullable_is_restated_as_json_schema() {
        let stated = |mut v: Value| {
            state_null(&mut v);
            v
        };
        for (openapi, json_schema) in [
            (json!({"type": "string", "nullable": true, "description": "d"}), json!({"type": ["string", "null"], "description": "d"})),
            // the enum has to take null as well
            (json!({"type": "string", "enum": ["a"], "nullable": true}), json!({"type": ["string", "null"], "enum": ["a", null]})),
            (json!({"type": "string", "enum": ["a", null], "nullable": true}), json!({"type": ["string", "null"], "enum": ["a", null]})),
            (json!({"nullable": true, "anyOf": [{"type": "object"}]}), json!({"anyOf": [{"type": "object"}, {"type": "null"}]})),
            // null matching two branches of a `oneOf` would be refused
            (
                json!({"nullable": true, "oneOf": [{"type": "string", "nullable": true}, {"type": "number"}]}),
                json!({"anyOf": [{"oneOf": [{"type": ["string", "null"]}, {"type": "number"}]}, {"type": "null"}]}),
            ),
            (
                json!({"nullable": true, "allOf": [{"type": "object"}], "description": "d"}),
                json!({"description": "d", "anyOf": [{"allOf": [{"type": "object"}]}, {"type": "null"}]}),
            ),
            // nested, wherever a schema can be
            (
                json!({"type": "array", "items": {"type": "object", "additionalProperties": {"type": "number", "nullable": true}}}),
                json!({"type": "array", "items": {"type": "object", "additionalProperties": {"type": ["number", "null"]}}}),
            ),
        ] {
            assert_eq!(stated(openapi.clone()), json_schema, "{openapi}");
        }
        for same in [
            json!({"type": "string", "nullable": false}),
            json!({"nullable": true}),
            json!({"type": "object", "properties": {"nullable": {"type": "boolean"}}, "example": {"type": "x", "nullable": true}}),
        ] {
            assert_eq!(stated(same.clone()), same);
        }
    }
}
