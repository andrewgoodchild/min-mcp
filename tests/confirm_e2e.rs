//! `lost_write_confirm` over the real binary: how the question reaches a client
//! and the answer comes back is the SDK's doing, and differs between clients
//! from before 2026-07-28 (the server asks, while the call waits) and since (the
//! question is the result, and the client calls again).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_minmcp");

/// An API with one write, which loses its first answer: a 504, then 200s.
/// Returns the config that fronts it, and the count of what it got.
fn api(name: &str) -> (std::path::PathBuf, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse().unwrap();
                }
            }
            let _ = reader.read_exact(&mut vec![0; length]);
            let status = if count.fetch_add(1, Ordering::SeqCst) == 0 { "504 Gateway Timeout" } else { "200 OK" };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{{\"paid\":true}}"
            );
        }
    });
    let dir = std::env::temp_dir().join(format!("minmcp_confirm_{name}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let body = json!({"content": {"application/json": {"schema": {"type": "object", "properties": {"to": {"type": "string"}}}}}});
    let spec = json!({"openapi": "3.0.0", "info": {"title": "p", "version": "1"}, "paths": {"/pay": {
        "post": {"operationId": "pay", "summary": "Pay.", "requestBody": body, "responses": {}}
    }}});
    std::fs::write(dir.join("api.json"), spec.to_string()).unwrap();
    let config = dir.join("config.yaml");
    let yaml = format!(
        "lost_write_hold_s: 3600\nlost_write_confirm: true\n\
         upstreams:\n  - {{name: api, spec: api.json, base_url: \"http://127.0.0.1:{port}\"}}\n"
    );
    std::fs::write(&config, yaml).unwrap();
    (config, hits)
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn call(id: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": "call_tool", "arguments": {"tool_id": "api.pay", "arguments": {"body": {"to": "ann\u{202e}"}}}
    }})
}

fn text(reply: &Value) -> &str {
    reply["result"]["content"][0]["text"].as_str().unwrap_or_else(|| panic!("no text in {reply}"))
}

/// A person has to be able to tell from the question what they agree to.
fn check_question(params: &Value) {
    let message = params["message"].as_str().unwrap_or_else(|| panic!("no message in {params}"));
    assert!(message.starts_with("Send this again? api.pay was already called"), "{message}");
    assert!(message.ends_with("Arguments: {\"body\":{\"to\":\"ann\u{fffd}\"}}"), "{message}");
    assert_eq!(params["requestedSchema"], json!({"type": "object", "properties": {}}));
}

/// A stdio server and a way to exchange lines with it.
fn stdio(config: &std::path::Path) -> (Server, impl FnMut(&Value), impl FnMut() -> Value) {
    let mut child = Command::new(BIN)
        .args(["serve", "--config", config.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn minmcp serve");
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let send = move |m: &Value| writeln!(stdin, "{m}").unwrap();
    let receive = move || serde_json::from_str(&lines.next().expect("a message").unwrap()).unwrap();
    (Server(child), send, receive)
}

#[test]
fn a_client_since_2026_07_28_gets_the_question_as_the_result() {
    let (config, hits) = api("modern");
    let (_server, mut send, mut receive) = stdio(&config);
    let mut exchange = |id: u64, capabilities: Value, reply: Value| {
        let mut m = call(id);
        m["params"]["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": capabilities,
            "io.modelcontextprotocol/clientInfo": {"name": "e2e", "version": "0"},
        });
        for (k, v) in reply.as_object().unwrap() {
            m["params"][k] = v.clone();
        }
        send(&m);
        receive()
    };
    let form = json!({"elicitation": {}});
    exchange(1, form.clone(), json!({}));
    // no capability, or for links only: no question
    for (id, caps) in [(2, json!({})), (3, json!({"elicitation": {"url": {}}}))] {
        assert!(text(&exchange(id, caps, json!({}))).starts_with("WRITE_IN_DOUBT"));
    }
    let asked = exchange(4, form.clone(), json!({}));
    assert_eq!(asked["result"]["resultType"], "input_required", "{asked}");
    let question = &asked["result"]["inputRequests"]["send_again"];
    assert_eq!(question["method"], "elicitation/create");
    check_question(&question["params"]);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let state = &asked["result"]["requestState"];
    let answer = |a: &str| json!({"requestState": state, "inputResponses": {"send_again": {"action": a, "content": {}}}});
    assert!(text(&exchange(5, form.clone(), answer("decline"))).starts_with("WRITE_NOT_REPEATED"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(text(&exchange(6, form.clone(), answer("accept"))).contains("paid"));
    assert!(text(&exchange(7, form, answer("accept"))).starts_with("CONFIRMATION_OUTDATED"));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

fn initialize() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {"elicitation": {}}, "clientInfo": {"name": "e2e", "version": "0"}
    }})
}

#[test]
fn an_older_client_is_asked_while_the_call_waits() {
    let (config, hits) = api("legacy");
    let (_server, mut send, mut receive) = stdio(&config);
    send(&initialize());
    receive();
    send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    send(&call(2));
    receive();
    for (id, action, expect, sent) in [(3, "cancel", "WRITE_NOT_REPEATED", 1), (4, "accept", "{\"", 2)] {
        send(&call(id));
        let question = receive();
        assert_eq!(question["method"], "elicitation/create", "{question}");
        check_question(&question["params"]);
        send(&json!({"jsonrpc": "2.0", "id": question["id"], "result": {"action": action, "content": {}}}));
        let reply = receive();
        assert!(reply["id"] == id && text(&reply).starts_with(expect), "{reply}");
        assert_eq!(hits.load(Ordering::SeqCst), sent);
    }
}

#[cfg(unix)]
#[test]
fn an_older_client_is_asked_over_http_too() {
    let (config, hits) = api("http");
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let at = format!("127.0.0.1:{port}");
    let serve = ["serve", "--config", config.to_str().unwrap(), "--http", &at];
    let _server = Server(Command::new(BIN).args(serve).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    for _ in 0..200 {
        if std::net::TcpStream::connect(&at).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    // each POST is its own curl, whose output is read as it comes
    let post = |m: &Value, session: &str| {
        let mut curl = Command::new("curl")
            .args(["-sN", "-i", "--max-time", "20", &format!("http://{at}/"), "-d", &m.to_string()])
            .args(["-H", "Content-Type: application/json", "-H", "Accept: application/json, text/event-stream"])
            .args(["-H", "MCP-Protocol-Version: 2025-06-18", "-H", &format!("Mcp-Session-Id: {session}")])
            .stdout(Stdio::piped())
            .spawn()
            .expect("curl");
        let lines = BufReader::new(curl.stdout.take().unwrap()).lines().map_while(Result::ok);
        (Server(curl), lines)
    };
    let message = |mut lines: &mut dyn Iterator<Item = String>| -> Value {
        (&mut lines).find_map(|l| serde_json::from_str(l.strip_prefix("data:")?.trim()).ok()).expect("a message")
    };
    let session = post(&initialize(), "")
        .1
        .find_map(|l| l.to_ascii_lowercase().strip_prefix("mcp-session-id:").map(|s| s.trim().to_string()))
        .expect("a session");
    post(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}), &session).1.count();
    post(&call(2), &session).1.count();
    let (_curl, mut lines) = post(&call(3), &session);
    let question = message(&mut lines);
    assert_eq!(question["method"], "elicitation/create", "{question}");
    check_question(&question["params"]);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let yes = json!({"jsonrpc": "2.0", "id": question["id"], "result": {"action": "accept", "content": {}}});
    post(&yes, &session).1.count();
    let reply = message(&mut lines);
    assert!(text(&reply).contains("paid"), "{reply}");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}
