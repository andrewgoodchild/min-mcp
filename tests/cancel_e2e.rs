//! A client that cancels a call, over the real binary: the upstream is told to
//! stop, the client gets no answer, and a write is not sent a second time. How
//! a cancel arrives is the SDK's doing, and differs by transport.

#![cfg(unix)] // the upstream is a shell script

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::{json, Value};

mod common;
use common::{HttpServer, BIN};

/// Where the upstream writes what it is sent, and the config that starts it.
struct Record(PathBuf, PathBuf);

impl Record {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("minmcp_record_{name}_{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let script = std::fs::canonicalize("tests/fixtures/recording-server.sh").unwrap();
        let config = path.with_extension("yaml");
        let yaml = format!(
            "mode: passthrough\nlost_write_hold_s: 3600\n\
             upstreams:\n  - {{name: bank, command: sh, args: [{script:?}, {path:?}]}}\n"
        );
        std::fs::write(&config, yaml).unwrap();
        Record(path, config)
    }

    fn config(&self) -> &str {
        self.1.to_str().unwrap()
    }

    /// The first `n` messages, once they are there.
    fn wait_for(&self, n: usize) -> Vec<Value> {
        for _ in 0..500 {
            let text = std::fs::read_to_string(&self.0).unwrap_or_default();
            if text.lines().count() >= n && text.ends_with('\n') {
                return text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the upstream got {:?}, not {n} messages", std::fs::read_to_string(&self.0));
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(&self.1);
    }
}

fn is_the_call_then_its_cancellation(seen: &[Value]) {
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[0]["method"], "tools/call");
    assert_eq!(seen[1]["method"], "notifications/cancelled");
    assert_eq!(seen[1]["params"]["requestId"], seen[0]["id"], "the upstream's own number for it");
}

struct Client {
    child: Child,
    stdin: ChildStdin,
    replies: mpsc::Receiver<String>,
}

impl Client {
    fn start(record: &Record) -> Self {
        let mut child = Command::new(BIN)
            .args(["serve", "--config", record.config()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (tx, replies) = mpsc::channel();
        let out = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || out.lines().map_while(Result::ok).try_for_each(|l| tx.send(l)));
        Client { stdin: child.stdin.take().unwrap(), child, replies }
    }

    fn send(&mut self, m: Value) {
        writeln!(self.stdin, "{m}").unwrap();
    }

    fn reply(&self) -> Value {
        serde_json::from_str(&self.replies.recv_timeout(Duration::from_secs(15)).expect("a reply")).unwrap()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "e2e", "version": "0"},
    })
}

fn call(id: u64, modern: bool) -> Value {
    let mut params = json!({"name": "pay", "arguments": {"to": "ann"}});
    if modern {
        params["_meta"] = meta();
    }
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params})
}

#[test]
fn a_cancelled_call_is_cancelled_upstream_and_not_sent_again() {
    for modern in [true, false] {
        let record = Record::new(if modern { "modern" } else { "legacy" });
        let mut s = Client::start(&record);
        if !modern {
            s.send(serde_json::from_str(common::INIT).unwrap());
            s.reply();
            s.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        }
        s.send(call(7, modern));
        record.wait_for(1);
        s.send(json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7, "reason": "never mind"}}));
        is_the_call_then_its_cancellation(&record.wait_for(2));

        // The same payment again: the first may have gone through.
        s.send(call(8, modern));
        let reply = s.reply();
        assert_eq!(reply["id"], 8, "the cancelled call gets no answer: {reply}");
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.starts_with("WRITE_IN_DOUBT"), "{text}");
        assert_eq!(record.wait_for(2).len(), 2, "and it was not sent");
    }
}

#[test]
fn hanging_up_over_http_cancels_the_call() {
    let record = Record::new("http");
    let server = HttpServer::start("127.0.0.1", &["--config", record.config()]);
    let mut curl = Command::new("curl")
        .args(["-sN", "--max-time", "20", &server.url(), "-d", &call(1, true).to_string()])
        .args(["-H", "Content-Type: application/json", "-H", "Accept: application/json, text/event-stream"])
        .args(["-H", "MCP-Protocol-Version: 2026-07-28", "-H", "Mcp-Method: tools/call", "-H", "Mcp-Name: pay"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    record.wait_for(1);
    curl.kill().unwrap();
    let _ = curl.wait();
    is_the_call_then_its_cancellation(&record.wait_for(2));
}
