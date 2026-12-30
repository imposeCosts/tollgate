use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use tollgate::graphql_security::GraphqlSecurityConfig;
use tollgate::proxy::{handle_request, AppState, WafMode};
use http::{Request, StatusCode};
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Client, Response, Server};
use hyper_tls::HttpsConnector;
use url::Url;
use zentinel_modsec::{CompiledRuleset, ModSecurity};

fn base_graphql_sec() -> GraphqlSecurityConfig {
    GraphqlSecurityConfig {
        enabled: true,
        block_non_graphql_paths: false,
        block_introspection: true,
        allow_introspection_header: None,
        allow_get: false,
        block_graphiql: false,
        max_query_bytes: None,
        max_tokens: None,
        max_depth: None,
        max_aliases: None,
        max_directives: None,
        max_cost: None,
        cost_scalar_cost: 1,
        cost_object_cost: 2,
        cost_depth_cost_factor: 1.5,
        cost_flatten_fragments: false,
        cost_ignore_introspection: true,
        cost_fragment_recursion_cost: 1000,
        max_variables_bytes: None,
        max_variables_depth: None,
        max_variables_keys: None,
        max_variables_array_len: None,
        block_batch: false,
        max_batch_operations: None,
        block_invalid_query: false,
        block_field_suggestions: false,
        max_response_bytes: 256 * 1024,
    }
}

/// Spins up a tiny upstream server that echoes the request body back, and returns its address.
async fn spawn_echo_upstream() -> SocketAddr {
    let make_svc = make_service_fn(|_conn| async {
        Ok::<_, Infallible>(service_fn(|req: Request<Body>| async move {
            let body = hyper::body::to_bytes(req.into_body())
                .await
                .unwrap_or_default();
            Ok::<_, Infallible>(Response::new(Body::from(body)))
        }))
    });
    let server = Server::bind(&"127.0.0.1:0".parse().unwrap()).serve(make_svc);
    let addr = server.local_addr();
    tokio::spawn(server);
    addr
}

fn state_for(upstream_addr: SocketAddr, mode: WafMode, reject_oversized_body: bool) -> AppState {
    let https = HttpsConnector::new();
    let client: Client<_> = Client::builder().build(https);
    AppState {
        mode,
        upstream: Url::parse(&format!("http://{upstream_addr}")).unwrap(),
        client,
        modsec: None,
        wirefilter_expr: None,
        max_body_bytes: 64,
        reject_oversized_body,
        graphql_sec: base_graphql_sec(),
    }
}

fn client_addr() -> SocketAddr {
    "127.0.0.1:12345".parse().unwrap()
}

#[tokio::test]
async fn off_mode_forwards_without_inspection() {
    let upstream = spawn_echo_upstream().await;
    let state = state_for(upstream, WafMode::Off, true);

    let body = "x".repeat(1000); // far exceeds max_body_bytes, but Off mode never inspects
    let req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .body(Body::from(body.clone()))
        .unwrap();

    let resp = handle_request(state, client_addr(), req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let echoed = hyper::body::to_bytes(resp.into_body()).await.unwrap();
    assert_eq!(echoed.as_ref(), body.as_bytes());
}

#[tokio::test]
async fn block_mode_blocks_oversized_body_by_default() {
    let upstream = spawn_echo_upstream().await;
    let state = state_for(upstream, WafMode::Block, true);

    let oversized_body = "a".repeat(1000); // max_body_bytes is 64
    let req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .body(Body::from(oversized_body))
        .unwrap();

    let resp = handle_request(state, client_addr(), req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.headers().get("x-waf-blocked").unwrap(),
        "true",
        "oversized body must be blocked in Block mode (P0-1 regression test)"
    );
}

#[tokio::test]
async fn block_mode_forwards_oversized_body_when_opted_out() {
    let upstream = spawn_echo_upstream().await;
    let state = state_for(upstream, WafMode::Block, false);

    let oversized_body = "a".repeat(1000);
    let req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .body(Body::from(oversized_body.clone()))
        .unwrap();

    let resp = handle_request(state, client_addr(), req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "reject_oversized_body=false must restore the old permissive behavior"
    );
    let echoed = hyper::body::to_bytes(resp.into_body()).await.unwrap();
    assert_eq!(echoed.as_ref(), oversized_body.as_bytes());
}

#[tokio::test]
async fn audit_mode_never_blocks_oversized_body() {
    let upstream = spawn_echo_upstream().await;
    let state = state_for(upstream, WafMode::Audit, true);

    let oversized_body = "a".repeat(1000);
    let req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .body(Body::from(oversized_body))
        .unwrap();

    let resp = handle_request(state, client_addr(), req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "audit mode must never block, only warn"
    );
}

#[tokio::test]
async fn block_mode_blocks_introspection_query() {
    let upstream = spawn_echo_upstream().await;
    let state = state_for(upstream, WafMode::Block, true);

    let req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"query":"query { __schema { queryType { name } } }"}"#,
        ))
        .unwrap();

    let resp = handle_request(state, client_addr(), req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.headers().get("x-waf-blocked").unwrap(), "true");
}

#[tokio::test]
async fn block_mode_allows_normal_query() {
    let upstream = spawn_echo_upstream().await;
    let state = state_for(upstream, WafMode::Block, true);

    let body = r#"{"query":"query { ping }"}"#;
    let req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();

    let resp = handle_request(state, client_addr(), req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn url_query_does_not_hide_a_blocked_body() {
    let upstream = spawn_echo_upstream().await;
    let mut state = state_for(upstream, WafMode::Block, true);
    state.graphql_sec.max_depth = Some(3);

    for (body, want) in [
        (r#"{"query":"{a{b}}"}"#, StatusCode::OK),
        (r#"{"query":"{a{b{c{d{e}}}}}"}"#, StatusCode::BAD_REQUEST),
    ] {
        let req = Request::builder()
            .method("POST")
            .uri("/graphql?query=%7B__typename%7D")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        assert_eq!(status(&state, req).await, want, "{body}");
    }
}

#[tokio::test]
async fn limits_apply_to_every_operation_in_a_batch() {
    let upstream = spawn_echo_upstream().await;
    let mut state = state_for(upstream, WafMode::Block, true);
    state.graphql_sec.max_depth = Some(3);

    for (body, want) in [
        (r#"[{"query":"{a}"},{"query":"{a{b}}"}]"#, StatusCode::OK),
        (
            r#"[{"query":"{a}"},{"query":"{a{b{c{d{e}}}}}"}]"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(status(&state, post("/graphql", body)).await, want, "{body}");
    }
}

/// An upstream that always answers with this content type and body.
async fn spawn_fixed_upstream(content_type: &'static str, body: &'static str) -> SocketAddr {
    let make_svc = make_service_fn(move |_conn| async move {
        Ok::<_, Infallible>(service_fn(move |_req: Request<Body>| async move {
            Ok::<_, Infallible>(
                Response::builder()
                    .header(http::header::CONTENT_TYPE, content_type)
                    .body(Body::from(body))
                    .unwrap(),
            )
        }))
    });
    let server = Server::bind(&"127.0.0.1:0".parse().unwrap()).serve(make_svc);
    let addr = server.local_addr();
    tokio::spawn(server);
    addr
}

fn post(uri: &str, body: &'static str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap()
}

const PING: &str = r#"{"query":"{ ping }"}"#;

async fn status(state: &AppState, req: Request<Body>) -> StatusCode {
    let resp = handle_request(state.clone(), client_addr(), req)
        .await
        .unwrap();
    assert_eq!(
        resp.headers().contains_key("x-waf-blocked"),
        resp.status() == StatusCode::BAD_REQUEST
    );
    resp.status()
}

#[tokio::test]
async fn non_graphql_paths_are_blocked_only_in_block_mode() {
    let upstream = spawn_echo_upstream().await;
    let mut state = state_for(upstream, WafMode::Block, true);
    state.graphql_sec.block_non_graphql_paths = true;
    assert_eq!(status(&state, post("/admin", PING)).await, 400);
    assert_eq!(status(&state, post("/graphql", PING)).await, 200);
    assert_eq!(status(&state, post("/graphiql", PING)).await, 200);
    state.mode = WafMode::Audit;
    assert_eq!(status(&state, post("/admin", PING)).await, 200);
}

#[tokio::test]
async fn audit_mode_reports_but_forwards_matches() {
    let upstream = spawn_echo_upstream().await;
    let state = state_for(upstream, WafMode::Audit, true);
    let body = r#"{"query":"{ __schema { x } }"}"#;
    assert_eq!(status(&state, post("/graphql", body)).await, 200);
}

#[tokio::test]
async fn wirefilter_blocks_matches_and_fails_open_on_a_bad_expression() {
    let upstream = spawn_echo_upstream().await;
    let mut state = state_for(upstream, WafMode::Block, true);
    state.wirefilter_expr = Some(Arc::new(r#"http.request.uri.path == "/x""#.to_string()));
    assert_eq!(status(&state, post("/x", PING)).await, 400);
    assert_eq!(status(&state, post("/graphql", PING)).await, 200);
    state.wirefilter_expr = Some(Arc::new("((".to_string()));
    assert_eq!(status(&state, post("/x", PING)).await, 200);
}

#[tokio::test]
async fn modsec_interventions_block() {
    let upstream = spawn_echo_upstream().await;
    let mut state = state_for(upstream, WafMode::Block, true);
    let rules = "SecRuleEngine On\nSecRule REQUEST_URI \"@contains evil\" \"id:1,phase:1,deny,status:403\"\n";
    state.modsec = Some(Arc::new(ModSecurity::new(
        CompiledRuleset::from_string(rules).unwrap(),
    )));
    assert_eq!(status(&state, post("/graphql/evil", PING)).await, 400);
    assert_eq!(status(&state, post("/graphql", PING)).await, 200);
}

#[tokio::test]
async fn unreachable_upstream_is_an_error_in_every_mode() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    for mode in [WafMode::Off, WafMode::Block] {
        let state = state_for(closed, mode, true);
        let err = handle_request(state, client_addr(), post("/graphql", PING))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "upstream request failed");
    }
}

#[tokio::test]
async fn field_suggestions_are_stripped_from_small_json_responses_only() {
    const HINT: &str = r#"{"errors":[{"message":"No field. Did you mean \"name\"?"}]}"#;
    const FIXED: &str = r#"{"errors":[{"message":"No field."}]}"#;
    const OK: &str = r#"{"data":{"ping":"pong"}}"#;
    // (content type, upstream body, size limit, strip?, expected)
    for (ct, body, max, strip, want) in [
        ("application/json", HINT, 1024, true, FIXED),
        ("application/graphql-response+json", HINT, 1024, true, FIXED),
        ("application/json", OK, 1024, true, OK),
        ("application/json", HINT, 10, true, HINT),
        ("text/plain", HINT, 1024, true, HINT),
        ("application/json", HINT, 1024, false, HINT),
    ] {
        let mut state = state_for(spawn_fixed_upstream(ct, body).await, WafMode::Block, true);
        state.graphql_sec.block_field_suggestions = strip;
        state.graphql_sec.max_response_bytes = max;
        let resp = handle_request(state, client_addr(), post("/graphql", PING))
            .await
            .unwrap();
        let got = hyper::body::to_bytes(resp.into_body()).await.unwrap();
        assert_eq!(got, want, "{ct} max={max} strip={strip}");
    }
}

#[tokio::test]
async fn chunked_responses_over_the_limit_pass_through_unchanged() {
    const HINT: &str = r#"{"errors":[{"message":"No field. Did you mean \"name\"?"}]}"#;
    let make_svc = make_service_fn(|_conn| async {
        Ok::<_, Infallible>(service_fn(|_req: Request<Body>| async {
            // A streamed body has no Content-Length, so its size is only known once read.
            let (mut tx, body) = Body::channel();
            tokio::spawn(async move {
                for chunk in HINT.as_bytes().chunks(8) {
                    let _ = tx.send_data(bytes::Bytes::from_static(chunk)).await;
                }
            });
            Ok::<_, Infallible>(
                Response::builder()
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(body)
                    .unwrap(),
            )
        }))
    });
    let server = Server::bind(&"127.0.0.1:0".parse().unwrap()).serve(make_svc);
    let mut state = state_for(server.local_addr(), WafMode::Block, true);
    tokio::spawn(server);
    state.graphql_sec.block_field_suggestions = true;
    state.graphql_sec.max_response_bytes = 10;
    let resp = handle_request(state, client_addr(), post("/graphql", PING))
        .await
        .unwrap();
    let got = hyper::body::to_bytes(resp.into_body()).await.unwrap();
    assert_eq!(got, HINT);
}
