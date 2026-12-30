//! Runs the real `tollgate` binary: config loading, listening, proxying and shutdown.
#![cfg(unix)]

use std::convert::Infallible;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use http::{Request, StatusCode};
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Client, Response, Server};

const BIN: &str = env!("CARGO_BIN_EXE_tollgate");

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn waf() -> Command {
    let mut c = Command::new(BIN);
    for (k, _) in std::env::vars().filter(|(k, _)| k.starts_with("WAF_")) {
        c.env_remove(k);
    }
    c.env_remove("RUST_LOG");
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    c
}

/// Kills the process if the test fails before stopping it.
struct Running(Option<Child>);

impl Running {
    /// Ctrl-C, then wait for a clean exit.
    fn stop(mut self) -> Output {
        let child = self.0.take().unwrap();
        let sent = Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        child.wait_with_output().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(c) = &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

async fn start(mut cmd: Command, port: u16) -> Running {
    let running = Running(Some(cmd.spawn().unwrap()));
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return running;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the WAF did not start listening on {port}");
}

async fn spawn_upstream() -> SocketAddr {
    let make_svc = make_service_fn(|_conn| async {
        Ok::<_, Infallible>(service_fn(|_req: Request<Body>| async {
            Ok::<_, Infallible>(Response::new(Body::from("upstream")))
        }))
    });
    let server = Server::bind(&"127.0.0.1:0".parse().unwrap()).serve(make_svc);
    let addr = server.local_addr();
    tokio::spawn(server);
    addr
}

async fn post(port: u16, query: &str) -> StatusCode {
    let req = Request::post(format!("http://127.0.0.1:{port}/graphql"))
        .header("content-type", "application/graphql")
        .header("connection", "close")
        .body(Body::from(query.to_string()))
        .unwrap();
    Client::new().request(req).await.unwrap().status()
}

fn config(name: &str, text: &str) -> PathBuf {
    let file = std::env::temp_dir().join(format!("tollgate-{name}-{}.toml", std::process::id()));
    std::fs::write(&file, text).unwrap();
    file
}

#[tokio::test]
async fn reads_every_setting_from_the_config_file() {
    let (port, upstream) = (free_port(), spawn_upstream().await);
    let file = config(
        "full",
        &format!(
            r#"
[waf]
listen_host = "127.0.0.1"
listen_port = {port}
upstream = "http://{upstream}"
mode = "block"
modsec_rules = []
wirefilter = 'http.user_agent contains "sqlmap"'
max_body_bytes = 100000
reject_oversized_body = true
worker_threads = 1

[graphql]
enabled = true
block_non_graphql_paths = true
block_introspection = true
allow_introspection_header = "x-allow"
allow_get = false
block_graphiql = true
block_invalid_query = true
block_batch = true
max_batch_operations = 5
max_query_bytes = 200
max_tokens = 100
max_depth = 2
max_aliases = 5
max_directives = 5
max_cost = 100
cost_scalar_cost = 1
cost_object_cost = 2
cost_depth_cost_factor = 1.5
cost_flatten_fragments = false
cost_ignore_introspection = true
cost_fragment_recursion_cost = 1000
max_variables_bytes = 1000
max_variables_depth = 5
max_variables_keys = 5
max_variables_array_len = 5
block_field_suggestions = true
max_response_bytes = 1000
"#
        ),
    );
    let mut cmd = waf();
    cmd.arg("--config").arg(&file);
    let running = start(cmd, port).await;
    assert_eq!(post(port, "{ a { b } }").await, 200);
    assert_eq!(post(port, "{ a { b { c } } }").await, 400);
    assert_eq!(post(port, "{ __schema { a } }").await, 400);
    let out = running.stop();
    std::fs::remove_file(&file).unwrap();
    assert!(out.status.success());
    let logs = String::from_utf8(out.stdout).unwrap();
    for event in ["starting_waf", "graphql_depth_exceeded", "shutdown_signal"] {
        assert!(logs.contains(event), "{event} not in {logs}");
    }
}

#[tokio::test]
async fn flags_alone_are_enough_and_logging_can_be_turned_off() {
    let port = free_port();
    let mut cmd = waf();
    let rules = config("rules", "SecRuleEngine On\n");
    cmd.arg("--modsec-rules").arg(&rules);
    cmd.args(["--disable-logging", "--upstream"])
        .arg(format!("http://127.0.0.1:{}", free_port())) // nothing listens there
        .args(["--listen-port", &port.to_string()]);
    let running = start(cmd, port).await;
    assert_eq!(post(port, "{ ping }").await, StatusCode::BAD_GATEWAY);
    assert_eq!(post(port, "{ broken").await, 400);
    let out = running.stop();
    std::fs::remove_file(&rules).unwrap();
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
}

#[test]
fn refuses_unusable_settings() {
    let run = |args: &[&str]| {
        let out = waf().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        String::from_utf8(out.stderr).unwrap()
    };
    assert!(run(&["--worker-threads", "0"]).contains("worker_threads must be >= 1"));
    assert!(run(&["--config", "/no/such.toml"]).contains("read config file: /no/such.toml"));
    assert!(run(&["--disable-logging"]).contains("missing upstream"));
}
