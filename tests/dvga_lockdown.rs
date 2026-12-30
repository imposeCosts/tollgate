//! End-to-end lockdown test against the real "DVGA-like" upstream (`dvga-like-server/`, the
//! same binary `make upstream-run` / `make waf-run` use for perf testing).
//!
//! Puts the WAF in front of the real upstream with the strictest config this WAF supports and
//! fires one attack per protection at it through `handle_request` (in-process, same as
//! `tests/proxy_integration.rs` -- no separate WAF process needed), asserting every attack is
//! blocked while a legitimate baseline query still reaches the real server and gets real data
//! back.
//!
//! Ignored by default: it builds and spawns a separate binary crate that hardcodes its listen
//! address to 127.0.0.1:4000, so it needs a free port and extra build time up front. Run it
//! explicitly with:
//!
//!   cargo test --test dvga_lockdown -- --ignored

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tollgate::graphql_security::GraphqlSecurityConfig;
use tollgate::proxy::{handle_request, AppState, WafMode};
use http::{Request, StatusCode};
use hyper::{Body, Client};
use hyper_tls::HttpsConnector;
use url::Url;

const UPSTREAM_ADDR: &str = "127.0.0.1:4000";

/// Kills the dvga-like-server child on drop so a failing/panicking test doesn't leave a
/// listener bound to :4000 for the next run.
struct DvgaGuard(Child);

impl Drop for DvgaGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Builds (if needed) and starts the real dvga-like-server upstream, waiting until it accepts
/// connections. Mirrors what `make upstream-run` does.
async fn spawn_dvga() -> DvgaGuard {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("dvga-like-server/Cargo.toml");

    let status = Command::new(env!("CARGO"))
        .args(["build", "--manifest-path"])
        .arg(&manifest)
        .status()
        .expect("failed to invoke cargo to build dvga-like-server");
    assert!(status.success(), "failed to build dvga-like-server");

    let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("dvga-like-server/target/debug/dvga-like-server");
    let child = Command::new(&bin)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", bin.display()));

    let guard = DvgaGuard(child);

    for _ in 0..200 {
        if tokio::net::TcpStream::connect(UPSTREAM_ADDR).await.is_ok() {
            return guard;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("dvga-like-server did not start listening on {UPSTREAM_ADDR} in time");
}

/// The most locked-down `[graphql]` config this WAF supports: every boolean protection is on,
/// every optional limit is set to a strict value. `cost_object_cost`/`cost_depth_cost_factor`
/// are tuned up from the README's suggested defaults (2 / 1.5) specifically so a shallow-ish
/// nested query can exceed `max_cost` without also having to exceed `max_depth` -- see the cost
/// attack below.
fn lockdown_graphql_sec() -> GraphqlSecurityConfig {
    GraphqlSecurityConfig {
        enabled: true,
        block_non_graphql_paths: true,
        block_introspection: true,
        allow_introspection_header: None,
        allow_get: false,
        block_graphiql: true,
        max_query_bytes: Some(2000),
        max_tokens: Some(200),
        max_depth: Some(4),
        max_aliases: Some(3),
        max_directives: Some(2),
        max_cost: Some(50),
        cost_scalar_cost: 1,
        cost_object_cost: 5,
        cost_depth_cost_factor: 3.0,
        cost_flatten_fragments: false,
        cost_ignore_introspection: true,
        cost_fragment_recursion_cost: 1000,
        max_variables_bytes: Some(200),
        max_variables_depth: Some(3),
        max_variables_keys: Some(3),
        max_variables_array_len: Some(3),
        block_batch: true,
        max_batch_operations: Some(10),
        block_invalid_query: true,
        block_field_suggestions: true,
        max_response_bytes: 256 * 1024,
    }
}

fn lockdown_state(upstream_addr: SocketAddr) -> AppState {
    let https = HttpsConnector::new();
    let client: Client<_> = Client::builder().build(https);
    AppState {
        mode: WafMode::Block,
        upstream: Url::parse(&format!("http://{upstream_addr}")).unwrap(),
        client,
        modsec: None,
        wirefilter_expr: None,
        max_body_bytes: 4096,
        reject_oversized_body: true,
        graphql_sec: lockdown_graphql_sec(),
    }
}

fn client_addr() -> SocketAddr {
    "127.0.0.1:23456".parse().unwrap()
}

fn json_post(path: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

fn get(path: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(path)
        .body(Body::empty())
        .unwrap()
}

async fn assert_blocked(state: &AppState, req: Request<Body>, protection: &str) {
    let resp = handle_request(state.clone(), client_addr(), req)
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "[{protection}] expected the WAF to block this request, got {}",
        resp.status()
    );
    assert_eq!(
        resp.headers()
            .get("x-waf-blocked")
            .and_then(|v| v.to_str().ok()),
        Some("true"),
        "[{protection}] expected x-waf-blocked header on the block response"
    );
}

async fn assert_allowed(state: &AppState, req: Request<Body>, why: &str) -> String {
    let resp = handle_request(state.clone(), client_addr(), req)
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "[{why}] expected this legitimate request to reach the real upstream, got {}",
        resp.status()
    );
    let body = hyper::body::to_bytes(resp.into_body()).await.unwrap();
    String::from_utf8_lossy(&body).into_owned()
}

/// Bypasses the WAF entirely to see the real upstream's raw response, used only to make the
/// field-suggestion assertion robust to the exact async-graphql wording in use.
async fn fetch_upstream_directly(body: &str) -> String {
    let client: Client<_> = Client::new();
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{UPSTREAM_ADDR}/graphql"))
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let bytes = hyper::body::to_bytes(resp.into_body()).await.unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test]
#[ignore = "spawns the real dvga-like-server subprocess on 127.0.0.1:4000 -- run with `cargo test --test dvga_lockdown -- --ignored`"]
async fn lockdown_config_blocks_every_protection_against_dvga_like_server() {
    let _dvga = spawn_dvga().await;
    let state = lockdown_state(UPSTREAM_ADDR.parse().unwrap());

    // -- Baseline: legitimate traffic must still reach the real upstream and get real data. --

    let body = assert_allowed(
        &state,
        json_post("/graphql", r#"{"query":"query { ping }"}"#),
        "baseline query",
    )
    .await;
    assert!(
        body.contains("pong"),
        "expected the real upstream's response, got: {body}"
    );

    // Exactly-at-the-limit alias count must still pass (limits are inclusive).
    assert_allowed(
        &state,
        json_post(
            "/graphql",
            r#"{"query":"query { a1: ping a2: ping a3: ping }"}"#,
        ),
        "aliases at the configured limit (3) must be allowed",
    )
    .await;

    // -- Introspection --

    assert_blocked(
        &state,
        json_post(
            "/graphql",
            r#"{"query":"query { __schema { queryType { name } } }"}"#,
        ),
        "block_introspection",
    )
    .await;

    // -- GraphiQL --

    assert_blocked(&state, get("/graphiql"), "block_graphiql").await;

    // -- Non-GraphQL paths --

    assert_blocked(&state, get("/admin"), "block_non_graphql_paths").await;

    // -- GraphQL-over-GET --

    assert_blocked(
        &state,
        get("/graphql?query=%7Bping%7D"),
        "allow_get=false",
    )
    .await;

    // -- Batching --

    assert_blocked(
        &state,
        json_post(
            "/graphql",
            r#"[{"query":"query { ping }"},{"query":"query { ping }"}]"#,
        ),
        "block_batch",
    )
    .await;

    // -- Invalid GraphQL --

    assert_blocked(
        &state,
        json_post("/graphql", r#"{"query":"this is not { valid graphql"}"#),
        "block_invalid_query",
    )
    .await;

    // -- max_query_bytes: a large-but-syntactically-fine query well over the byte budget. --

    let huge_query = format!("query {{ {} }}", "ping ".repeat(1000));
    assert_blocked(
        &state,
        json_post(
            "/graphql",
            &serde_json::json!({ "query": huge_query }).to_string(),
        ),
        "max_query_bytes",
    )
    .await;

    // -- max_tokens: many short aliases keep the byte count low but blow the token budget --
    // -- exactly the gap max_tokens closes that max_query_bytes alone cannot. --

    let mut many_aliases = String::from("query { ");
    for i in 0..80 {
        many_aliases.push_str(&format!("a{i}: ping "));
    }
    many_aliases.push('}');
    assert!(
        many_aliases.len() < 2000,
        "test query must stay under max_query_bytes to isolate max_tokens"
    );
    assert_blocked(
        &state,
        json_post(
            "/graphql",
            &serde_json::json!({ "query": many_aliases }).to_string(),
        ),
        "max_tokens",
    )
    .await;

    // -- max_depth --

    assert_blocked(
        &state,
        json_post(
            "/graphql",
            r#"{"query":"query { nestedNode(depth: 20) { id child { id child { id child { id child { id } } } } } }"}"#,
        ),
        "max_depth",
    )
    .await;

    // -- max_aliases --

    assert_blocked(
        &state,
        json_post(
            "/graphql",
            r#"{"query":"query { a1: ping a2: ping a3: ping a4: ping }"}"#,
        ),
        "max_aliases",
    )
    .await;

    // -- max_directives --

    assert_blocked(
        &state,
        json_post(
            "/graphql",
            r#"{"query":"query { ping @skip(if: false) @include(if: true) @skip(if: false) }"}"#,
        ),
        "max_directives",
    )
    .await;

    // -- max_cost: stays within max_depth (4) and well under max_aliases/max_directives, but
    // -- the nested object fan-out exceeds max_cost under this config's cost tuning. --

    assert_blocked(
        &state,
        json_post(
            "/graphql",
            r#"{"query":"query { nestedNode(depth: 10) { id name depth child { id name depth child { id name depth } } } }"}"#,
        ),
        "max_cost",
    )
    .await;

    // -- variables: bytes / depth / keys / array length --

    let padded_vars = serde_json::json!({
        "query": "query($n: Int) { fib(n: $n) }",
        "variables": { "n": 1, "padding": "x".repeat(500) }
    });
    assert_blocked(
        &state,
        json_post("/graphql", &padded_vars.to_string()),
        "max_variables_bytes",
    )
    .await;

    assert_blocked(
        &state,
        json_post(
            "/graphql",
            r#"{"query":"query { ping }","variables":{"a":{"b":{"c":{"d":1}}}}}"#,
        ),
        "max_variables_depth",
    )
    .await;

    assert_blocked(
        &state,
        json_post(
            "/graphql",
            r#"{"query":"query { ping }","variables":{"a":1,"b":2,"c":3,"d":4}}"#,
        ),
        "max_variables_keys",
    )
    .await;

    assert_blocked(
        &state,
        json_post(
            "/graphql",
            r#"{"query":"query { ping }","variables":{"a":[1,2,3,4]}}"#,
        ),
        "max_variables_array_len",
    )
    .await;

    // -- block_field_suggestions: verified against the real upstream's actual error wording,
    // -- skipped gracefully if this async-graphql version phrases unknown-field errors
    // -- differently (the exact wording is upstream's choice, not this WAF's contract).

    let typo_body = r#"{"query":"query { pingg }"}"#;
    let raw_upstream = fetch_upstream_directly(typo_body).await;
    if raw_upstream.to_lowercase().contains("did you mean") {
        let resp = handle_request(state.clone(), client_addr(), json_post("/graphql", typo_body))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a typo'd field name is a normal GraphQL error, not a WAF block"
        );
        let body = hyper::body::to_bytes(resp.into_body()).await.unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.to_lowercase().contains("did you mean"),
            "block_field_suggestions must strip the upstream's suggestion, got: {text}"
        );
    } else {
        eprintln!(
            "skipping block_field_suggestions assertion: this upstream's unknown-field error \
             didn't include a \"did you mean\" suggestion (raw response: {raw_upstream})"
        );
    }
}
