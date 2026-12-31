//! The 2026-07-28 revision end to end, over the real binary. The served side
//! comes from rmcp, so nothing in min-mcp names it and a dependency bump could
//! change it silently; these pin it. The last test is the other direction:
//! min-mcp proxying min-mcp, where the probe finds a modern upstream.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_minmcp");
const VERSION: &str = "2026-07-28";

fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "e2e", "version": "0"},
    })
}

/// Send each `(method, params)` to one stdio server with NO handshake.
fn stdio_exchange(config: &str, requests: &[(&str, Value)]) -> Vec<Value> {
    let mut child = Command::new(BIN)
        .args(["serve", "--config", config])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn minmcp serve");
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut replies = Vec::new();
    for (i, (method, params)) in requests.iter().enumerate() {
        let mut params = params.clone();
        params["_meta"] = meta();
        let frame = json!({"jsonrpc": "2.0", "id": i + 1, "method": method, "params": params});
        writeln!(stdin, "{frame}").unwrap();
        let line = lines.next().expect("a reply").expect("readable");
        replies.push(serde_json::from_str(&line).expect("JSON reply"));
    }
    let _ = child.kill();
    let _ = child.wait();
    replies
}

#[test]
fn stdio_serves_a_client_that_never_initializes() {
    let replies = stdio_exchange(
        "bench/bigapi.yaml",
        &[
            ("server/discover", json!({})),
            ("tools/list", json!({})),
            ("tools/call", json!({"name": "search_tools", "arguments": {"query": "create a widget", "k": 1}})),
        ],
    );
    let versions = replies[0]["result"]["supportedVersions"].as_array().expect("a DiscoverResult");
    assert!(versions.contains(&json!(VERSION)), "{versions:?}");

    let list = &replies[1]["result"];
    assert_eq!(list["resultType"], "complete");
    // A zero lifetime would make a client refetch before every use; scopes
    // make the list differ per caller, so it must not be shared.
    assert!(list["ttlMs"].as_u64().is_some_and(|t| t > 0), "list results are cacheable: {list}");
    assert_eq!(list["cacheScope"], "private", "{list}");
    let names: Vec<&str> = list["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["search_tools", "get_tool_details", "call_tool"]);
    // Lookups are read-only so a host can approve them without asking; a
    // call can do anything, so it claims nothing.
    let tools = list["tools"].as_array().unwrap();
    for t in &tools[..2] {
        assert_eq!(t["annotations"]["readOnlyHint"], true, "{t}");
    }
    assert!(tools[2].get("annotations").is_none(), "{}", tools[2]);

    let text = replies[2]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("big.widgets/create"), "{text}");
}

#[cfg(unix)]
mod http {
    use super::*;
    use std::net::TcpListener;

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// POST one modern request; returns (status, JSON-RPC message).
    fn post(port: u16, method: &str, params: Value, name: Option<&str>) -> (u16, Value) {
        let mut params = params;
        params["_meta"] = meta();
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let url = format!("http://127.0.0.1:{port}/");
        let mut cmd = Command::new("curl");
        cmd.args(["-s", "-w", "\n%{http_code}", "-X", "POST", &url, "-d", &body])
            .args(["-H", "Content-Type: application/json"])
            .args(["-H", "Accept: application/json, text/event-stream"])
            .args(["-H", &format!("MCP-Protocol-Version: {VERSION}")])
            .args(["-H", &format!("Mcp-Method: {method}")]);
        if let Some(n) = name {
            cmd.args(["-H", &format!("Mcp-Name: {n}")]);
        }
        let out = String::from_utf8(cmd.output().expect("curl").stdout).unwrap();
        let (payload, status) = out.rsplit_once('\n').unwrap();
        let json_text = payload.lines().find_map(|l| l.strip_prefix("data:")).unwrap_or(payload);
        (status.trim().parse().unwrap(), serde_json::from_str(json_text.trim()).unwrap_or(Value::Null))
    }

    fn wait_for(port: u16) {
        for _ in 0..200 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        panic!("server never listened");
    }

    #[test]
    fn http_serves_a_client_that_never_initializes() {
        let port = free_port();
        let mut server = Command::new(BIN)
            .args(["serve", "--config", "bench/bigapi.yaml", "--http", &format!("127.0.0.1:{port}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        wait_for(port);

        let (status, discover) = post(port, "server/discover", json!({}), None);
        assert_eq!(status, 200, "{discover}");
        assert!(discover["result"]["supportedVersions"].as_array().unwrap().contains(&json!(VERSION)));

        let (status, list) = post(port, "tools/list", json!({}), None);
        assert_eq!(status, 200, "{list}");
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 3);

        let args = json!({"name": "search_tools", "arguments": {"query": "create a widget"}});
        let (status, call) = post(port, "tools/call", args.clone(), Some("search_tools"));
        assert_eq!(status, 200, "{call}");
        assert!(call["result"]["content"][0]["text"].as_str().unwrap().contains("big.widgets/create"));

        // a gateway routing on the header must not be able to diverge from the body
        let (status, mismatch) = post(port, "tools/call", args, Some("call_tool"));
        assert_eq!(status, 400, "{mismatch}");
        assert_eq!(mismatch["error"]["code"], -32020);

        let _ = server.kill();
        let _ = server.wait();
    }
}

#[test]
fn nothing_ever_changes_in_a_three_tool_listing_so_there_is_nothing_to_listen_to() {
    let replies = stdio_exchange(
        "bench/bigapi.yaml",
        &[("subscriptions/listen", json!({"notifications": {"toolsListChanged": true}}))],
    );
    assert_eq!(replies[0]["error"]["code"], -32601, "{}", replies[0]);
}

#[cfg(unix)]
mod listen {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    const CONFIG: &str = "tests/fixtures/e2e-changing.yaml";

    fn frame(id: u64, method: &str, mut params: Value) -> Value {
        params["_meta"] = meta();
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
    }

    /// Lines of a child's stdout, off a thread so a test can bound its wait.
    fn lines_of(out: impl std::io::Read + Send + 'static) -> mpsc::Receiver<String> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        rx
    }

    fn next(rx: &mpsc::Receiver<String>) -> Value {
        serde_json::from_str(&rx.recv_timeout(Duration::from_secs(15)).expect("a message")).expect("JSON")
    }

    fn is_the_notice(v: &Value, subscription: u64) {
        assert_eq!(v["method"], "notifications/tools/list_changed", "{v}");
        assert_eq!(v["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"], subscription, "{v}");
    }

    #[test]
    fn a_client_that_only_listens_hears_of_a_change() {
        let mut child = Command::new(BIN)
            .args(["serve", "--config", CONFIG])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let rx = lines_of(child.stdout.take().unwrap());
        let wanted = json!({"notifications": {"toolsListChanged": true, "promptsListChanged": true}});
        writeln!(stdin, "{}", frame(1, "subscriptions/listen", wanted)).unwrap();
        let ack = next(&rx);
        assert_eq!(ack["method"], "notifications/subscriptions/acknowledged", "{ack}");
        assert_eq!(ack["params"]["notifications"], json!({"toolsListChanged": true}), "only what is advertised: {ack}");

        // The client sends nothing more, so only the listener can notice.
        is_the_notice(&next(&rx), 1);
        writeln!(stdin, "{}", frame(2, "tools/list", json!({}))).unwrap();
        let list = next(&rx);
        let names: Vec<_> = list["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].clone()).collect();
        assert_eq!(names, [json!("added"), json!("first")]);
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Both transports wait for requests in flight before they leave, and this
    /// one would otherwise be in flight for ever.
    fn leaves_at_once(child: &mut std::process::Child) {
        let asked = std::time::Instant::now();
        while child.try_wait().unwrap().is_none() {
            if asked.elapsed() > Duration::from_secs(3) {
                let _ = child.kill();
                panic!("still running 3 s after it was told to go");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn an_open_subscription_does_not_hold_up_the_exit() {
        let mut child = Command::new(BIN)
            .args(["serve", "--config", CONFIG])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let rx = lines_of(child.stdout.take().unwrap());
        writeln!(stdin, "{}", frame(1, "subscriptions/listen", json!({"notifications": {"toolsListChanged": true}}))).unwrap();
        assert_eq!(next(&rx)["method"], "notifications/subscriptions/acknowledged");
        drop(stdin);
        leaves_at_once(&mut child);
    }

    #[test]
    fn a_client_that_did_not_ask_is_not_told() {
        let mut child = Command::new(BIN)
            .args(["serve", "--config", CONFIG])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let rx = lines_of(child.stdout.take().unwrap());
        writeln!(stdin, "{}", frame(1, "tools/list", json!({}))).unwrap();
        assert_eq!(next(&rx)["result"]["tools"].as_array().unwrap().len(), 1);
        std::thread::sleep(Duration::from_millis(1500));
        // This call re-indexes; every message up to the listing must be a reply.
        writeln!(stdin, "{}", frame(2, "tools/call", json!({"name": "first", "arguments": {}}))).unwrap();
        assert_eq!(next(&rx)["id"], 2);
        writeln!(stdin, "{}", frame(3, "tools/list", json!({}))).unwrap();
        let list = next(&rx);
        assert_eq!(list["id"], 3);
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 2, "the call did re-index: {list}");
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn it_works_over_http() {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut server = Command::new(BIN)
            .args(["serve", "--config", CONFIG, "--http", &format!("127.0.0.1:{port}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let body = frame(7, "subscriptions/listen", json!({"notifications": {"toolsListChanged": true}})).to_string();
        let mut curl = Command::new("curl")
            .args(["-sN", "--max-time", "15", "-X", "POST", &format!("http://127.0.0.1:{port}/"), "-d", &body])
            .args(["-H", "Content-Type: application/json", "-H", "Accept: application/json, text/event-stream"])
            .args(["-H", &format!("MCP-Protocol-Version: {VERSION}"), "-H", "Mcp-Method: subscriptions/listen"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let rx = lines_of(curl.stdout.take().unwrap());
        let message = || loop {
            let line = rx.recv_timeout(Duration::from_secs(15)).expect("an event");
            if let Some(v) = line.strip_prefix("data:").and_then(|d| serde_json::from_str::<Value>(d.trim()).ok()) {
                return v;
            }
        };
        assert_eq!(message()["method"], "notifications/subscriptions/acknowledged");
        is_the_notice(&message(), 7);
        // Still listening when the server is asked to stop.
        assert!(Command::new("kill").arg(server.id().to_string()).status().unwrap().success());
        leaves_at_once(&mut server);
        let _ = curl.kill();
        let _ = curl.wait();
    }
}

#[test]
fn a_modern_upstream_is_proxied_without_a_handshake() {
    // The inner min-mcp answers `server/discover`, so the outer one must take
    // the modern path; tools arriving at all proves the requests were accepted.
    let inner = std::fs::canonicalize("bench/bigapi.yaml").unwrap();
    let dir = std::env::temp_dir().join(format!("minmcp_modern_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("outer.yaml");
    let yaml = format!(
        "mode: passthrough\nupstreams:\n  - name: inner\n    command: {BIN:?}\n    args: [serve, --config, {inner:?}]\n"
    );
    std::fs::write(&config, yaml).unwrap();

    let out = Command::new(BIN)
        .args(["call", "--config", config.to_str().unwrap(), "inner.search_tools"])
        .args(["--args", r#"{"query":"create a widget","k":1}"#])
        .env("MINMCP_LOG", "debug")
        .output()
        .expect("run minmcp call");
    let _ = std::fs::remove_dir_all(&dir);
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("big.widgets/create"), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains("Modern"), "the probe should have found a modern upstream: {stderr}");
}
