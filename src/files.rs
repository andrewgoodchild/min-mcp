//! Files crossing the spec bridge. MCP arguments and results are JSON, HTTP
//! bodies are bytes, and an OpenAPI spec says which bodies aren't JSON. Going
//! out, a file is an argument the agent can write (text, or base64); coming
//! back, bytes that aren't text become an MCP image, audio or resource block.

use base64::alphabet::STANDARD as ALPHABET;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use base64::engine::DecodePaddingMode;
use base64::Engine;
use reqwest::multipart::{Form, Part};
use serde_json::{json, Map, Value};

/// The largest binary response passed on: 4 MiB once in base64.
pub const MAX_ATTACHMENT_BYTES: usize = 3 * 1024 * 1024;

/// Models often drop base64's padding, and nothing is ambiguous without it.
const LENIENT: GeneralPurpose =
    GeneralPurpose::new(&ALPHABET, GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent));

/// Does this schema stand for a file's bytes? `format: binary` in OpenAPI 3.0,
/// `type: file` in Swagger 2.0, a bare `contentMediaType` in 3.1.
pub fn is_file(schema: &Value) -> bool {
    let ty = schema.get("type").and_then(Value::as_str);
    match ty {
        Some("file") => true,
        Some("string") | None => {
            schema.get("format").and_then(Value::as_str) == Some("binary")
                || (schema.get("contentMediaType").is_some() && schema.get("contentEncoding").is_none())
        }
        _ => false,
    }
}

/// How the agent writes a file. A string is always text, never guessed to be
/// base64: "AAAA" is valid as both.
fn file_schema(declared: &Value) -> Value {
    let how = "Send text as a string, or binary data as {\"base64\": \"…\"}.";
    let description = match declared.get("description").and_then(Value::as_str).map(|d| d.trim_end().trim_end_matches('.')) {
        Some(d) if !d.is_empty() => format!("{d}. {how}"),
        _ => format!("A file. {how}"),
    };
    json!({
        "type": ["string", "object"],
        "description": description,
        "properties": {
            "base64": {"type": "string", "description": "The content, base64-encoded."},
            "text": {"type": "string", "description": "The content, as text."},
            "filename": {"type": "string"},
            "content_type": {"type": "string", "description": "Its media type, e.g. image/png."},
        },
    })
}

/// Rewrite the files in a body schema into something an agent can fill in.
pub fn describe_files(schema: &mut Value) {
    if is_file(schema) {
        *schema = file_schema(schema);
        return;
    }
    let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) else { return };
    for prop in props.values_mut() {
        if is_file(prop) {
            *prop = file_schema(prop);
        } else if let Some(items) = prop.get_mut("items").filter(|i| is_file(i)) {
            *items = file_schema(items);
        }
    }
}

/// A file as the agent gave it.
#[derive(Debug, PartialEq)]
pub struct FileArg {
    pub bytes: Vec<u8>,
    pub filename: Option<String>,
    pub content_type: Option<String>,
}

/// Read a file argument. `at` names it in the error, which the agent reads.
pub fn file_arg(v: &Value, at: &str) -> Result<FileArg, String> {
    let usage = || format!("{at} is a file: send text as a string, or binary data as {{\"base64\": \"…\"}}");
    let o = match v {
        Value::String(s) => return Ok(FileArg { bytes: s.clone().into_bytes(), filename: None, content_type: None }),
        Value::Object(o) => o,
        _ => return Err(usage()),
    };
    let field = |k: &str| o.get(k).and_then(Value::as_str);
    let bytes = match (field("base64"), field("text")) {
        (Some(b64), None) => {
            let compact: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
            LENIENT.decode(compact).map_err(|e| format!("{at}.base64 is not valid base64 ({e}); nothing was sent"))?
        }
        (None, Some(text)) => text.as_bytes().to_vec(),
        _ => return Err(usage()),
    };
    let named = |k: &str| match field(k) {
        // Both end up in a header line.
        Some(s) if s.chars().any(char::is_control) => Err(format!("{at}.{k} has a control character in it; nothing was sent")),
        s => Ok(s.map(str::to_string)),
    };
    Ok(FileArg { bytes, filename: named("filename")?, content_type: named("content_type")? })
}

/// Build a `multipart/form-data` body from the agent's `body`. `declared` is the
/// spec's schema for it and `encoding` the media type's `encoding` map, which
/// say what is a file and how an object is written.
pub fn multipart(body: &Map<String, Value>, declared: &Value, encoding: &Value) -> Result<Form, String> {
    // Names are escaped, not percent-encoded: servers rarely read `name*=`.
    let mut form = Form::new().percent_encode_noop();
    for (name, value) in body {
        if name.chars().any(char::is_control) {
            return Err(format!("body field {name:?} has a control character in its name; nothing was sent"));
        }
        let prop = declared.get("properties").and_then(|p| p.get(name)).unwrap_or(&Value::Null);
        let enc = encoding.get(name).unwrap_or(&Value::Null);
        // `contentType` may be a list or a range, which names no one type.
        let media = enc.get("contentType").and_then(Value::as_str).filter(|m| !m.contains([',', '*']));
        let of_files = !prop.is_null() && prop.get("items").is_some_and(is_file);
        let values: Vec<&Value> = match value {
            Value::Null => continue,
            Value::Array(items) => items.iter().collect(),
            v => vec![v],
        };
        if is_file(prop) || of_files {
            for v in values {
                let at = format!("body.{name}");
                let f = file_arg(v, &at)?;
                let mime = f.content_type.as_deref().or(media).unwrap_or("application/octet-stream");
                let part = Part::bytes(f.bytes)
                    .file_name(f.filename.unwrap_or_else(|| name.clone()))
                    .mime_str(mime)
                    .map_err(|_| format!("{at}.content_type {mime:?} is not a media type; nothing was sent"))?;
                form = form.part(name.clone(), part);
            }
        } else if enc.get("style").and_then(Value::as_str) == Some("deepObject") {
            let mut pairs = Vec::new();
            crate::exec::flatten_form(value, name, &mut pairs);
            for (k, v) in pairs {
                form = form.text(k, v);
            }
        } else {
            // OpenAPI's defaults: an array repeats its field, an object is JSON.
            for v in values {
                let (text, mime) = match crate::exec::scalar_str(v) {
                    Some(s) => (s, media),
                    None => (v.to_string(), media.or(Some("application/json"))),
                };
                let mut part = Part::text(text);
                if let Some(m) = mime {
                    part = part.mime_str(m).map_err(|_| format!("the spec gives body.{name} the media type {m:?}, which isn't one"))?;
                }
                form = form.part(name.clone(), part);
            }
        }
    }
    Ok(form)
}

/// A binary response, as the agent gets it.
pub struct Attachment {
    /// The MCP content block; `None` when it was too large to pass on.
    pub block: Option<Value>,
    /// What stands in for the body in the text envelope.
    pub note: String,
}

/// The MCP form of a response that isn't text, or `None` if it is.
pub fn attachment(op_id: &str, content_type: Option<&str>, bytes: &[u8]) -> Option<Attachment> {
    if bytes.is_empty() {
        return None;
    }
    let mime = content_type.and_then(essence);
    let kind = match mime.as_deref().and_then(|m| m.split_once('/')) {
        Some(("image", _)) => "image",
        Some(("audio", _)) => "audio",
        _ => "",
    };
    let binary = match mime.as_deref() {
        Some(m) if is_textual(m) => false,
        Some(_) if !kind.is_empty() => true,
        Some(_) => std::str::from_utf8(bytes).is_err(),
        // Untyped: text in some old charset is likelier than a file, unless a
        // NUL says otherwise.
        None => bytes.contains(&0),
    };
    if !binary {
        return None;
    }
    let mime = mime.unwrap_or_else(|| "application/octet-stream".to_string());
    let size = bytes.len();
    if size > MAX_ATTACHMENT_BYTES {
        let mib = MAX_ATTACHMENT_BYTES / (1024 * 1024);
        let note = format!("[{mime}, {size} bytes: left out, because min-mcp passes on at most {mib} MiB of binary data]");
        return Some(Attachment { block: None, note });
    }
    let data = STANDARD.encode(bytes);
    let block = if kind.is_empty() {
        let path: Vec<String> = op_id.split('/').map(crate::exec::encode_path_segment).collect();
        let uri = format!("minmcp://result/{}", path.join("/"));
        json!({"type": "resource", "resource": {"uri": uri, "mimeType": mime, "blob": data}})
    } else {
        json!({"type": kind, "data": data, "mimeType": mime})
    };
    Some(Attachment { block: Some(block), note: format!("[{mime}, {size} bytes: attached to this result]") })
}

/// `type/subtype` of a Content-Type, lowercased; `None` if it isn't one.
fn essence(content_type: &str) -> Option<String> {
    let m = content_type.split(';').next()?.trim().to_ascii_lowercase();
    let token = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "!#$&^_.+-".contains(c));
    let (a, b) = m.split_once('/')?;
    (token(a) && token(b)).then_some(m)
}

/// Media types that are text whatever their charset.
fn is_textual(mime: &str) -> bool {
    mime.starts_with("text/")
        || ["json", "xml", "yaml", "javascript", "x-www-form-urlencoded"].iter().any(|t| mime.ends_with(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_string_is_text_even_when_it_would_decode() {
        assert_eq!(file_arg(&json!("AAAA"), "f").unwrap().bytes, b"AAAA");
        assert_eq!(file_arg(&json!({"base64": "AAAA"}), "f").unwrap().bytes, [0, 0, 0]);
        assert_eq!(file_arg(&json!({"base64": "aGk"}), "f").unwrap().bytes, b"hi", "padding is optional");
        assert_eq!(file_arg(&json!({"base64": "aG\nk="}), "f").unwrap().bytes, b"hi", "wrapped lines are fine");
    }

    #[test]
    fn a_file_that_cannot_be_read_says_what_to_send() {
        for bad in [json!(7), json!({}), json!({"base64": "aGk=", "text": "hi"})] {
            let e = file_arg(&bad, "body.file").unwrap_err();
            assert!(e.contains("body.file") && e.contains("base64"), "{e}");
        }
        assert!(file_arg(&json!({"base64": "not base64!"}), "f").unwrap_err().contains("not valid base64"));
        // it would start a header line of its own
        assert!(file_arg(&json!({"text": "x", "filename": "a\r\nX-Evil: 1"}), "f").unwrap_err().contains("control character"));
    }

    #[test]
    fn what_counts_as_a_file() {
        assert!(is_file(&json!({"type": "string", "format": "binary"})));
        assert!(is_file(&json!({"type": "file"})));
        assert!(is_file(&json!({"contentMediaType": "application/octet-stream"})));
        assert!(!is_file(&json!({"type": "string", "contentMediaType": "image/png", "contentEncoding": "base64"})));
        assert!(!is_file(&json!({"type": "string"})));
        assert!(!is_file(&json!({"type": "object", "format": "binary"})));
    }

    #[test]
    fn only_bytes_that_are_not_text_are_attached() {
        let latin1 = b"caf\xe9";
        assert!(attachment("o", Some("text/plain; charset=iso-8859-1"), latin1).is_none());
        assert!(attachment("o", Some("application/problem+json"), latin1).is_none());
        assert!(attachment("o", Some("image/svg+xml"), b"<svg/>").is_none(), "a picture, but text");
        assert!(attachment("o", Some("application/octet-stream"), b"plain").is_none());
        assert!(attachment("o", None, latin1).is_none());
        assert!(attachment("o", Some("image/png"), b"").is_none());

        let png = attachment("o", Some("IMAGE/PNG; x=1"), b"\x89PNG").unwrap().block.unwrap();
        assert_eq!(png, json!({"type": "image", "data": "iVBORw==", "mimeType": "image/png"}));
        assert_eq!(attachment("o", Some("audio/mpeg"), b"ID3").unwrap().block.unwrap()["type"], "audio");
        let pdf = attachment("quotes/get pdf", Some("application/pdf"), b"%PDF\xff").unwrap().block.unwrap();
        assert_eq!(pdf["resource"]["uri"], "minmcp://result/quotes/get%20pdf");
        assert_eq!(pdf["resource"]["mimeType"], "application/pdf");
        assert!(attachment("o", None, b"\0\x01").unwrap().block.is_some());
    }

    #[test]
    fn an_oversized_file_is_left_out_and_says_so() {
        let a = attachment("o", Some("image/png"), &vec![0xff; MAX_ATTACHMENT_BYTES + 1]).unwrap();
        assert!(a.block.is_none());
        assert!(a.note.contains("left out") && a.note.contains("3 MiB"), "{}", a.note);
    }
}
