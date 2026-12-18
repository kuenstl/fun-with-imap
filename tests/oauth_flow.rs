//! Walks the whole connector handshake the way the Claude app does it:
//! 401 -> metadata -> register -> authorize -> token -> MCP call -> refresh.

mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use common::*;
use fun_with_imap::build_app;
use serde_json::json;
use sha2::{Digest, Sha256};

const VERIFIER: &str = "a-very-long-pkce-code-verifier-0123456789-abcdefghij";

fn challenge() -> String {
    B64.encode(Sha256::digest(VERIFIER.as_bytes()))
}

async fn register(router: &axum::Router, redirect: &str) -> axum::http::Response<Body> {
    send(
        router,
        Request::post("/register")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "client_name": "Claude", "redirect_uris": [redirect] }).to_string(),
            ))
            .unwrap(),
    )
    .await
}

async fn client_id(router: &axum::Router) -> String {
    let r = register(router, REDIRECT).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    body_json(r).await["client_id"]
        .as_str()
        .unwrap()
        .to_string()
}

fn authorize_uri(client_id: &str, redirect: &str) -> String {
    format!(
        "/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&state=xyz%20123",
        urlencode(client_id),
        urlencode(redirect),
        challenge()
    )
}

/// Load the consent page and return the hidden signed request token.
async fn consent_token(router: &axum::Router, client_id: &str) -> String {
    let r = send(
        router,
        Request::get(authorize_uri(client_id, REDIRECT))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let html = body_text(r).await;
    assert!(html.contains("owner@example.test"));
    let start = html.find("name=\"req\" value=\"").unwrap() + 18;
    let end = html[start..].find('"').unwrap();
    html[start..start + end].to_string()
}

/// Approve with the given password; returns the response.
async fn approve(router: &axum::Router, req: &str, password: &str) -> axum::http::Response<Body> {
    send(
        router,
        form("/authorize", &[("req", req), ("password", password)]),
    )
    .await
}

async fn authorization_code(router: &axum::Router, client_id: &str) -> String {
    let req = consent_token(router, client_id).await;
    let r = approve(router, &req, OWNER_PASSWORD).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let location = r.headers()[header::LOCATION].to_str().unwrap().to_string();
    assert!(
        location.starts_with(&format!("{REDIRECT}?code=")),
        "{location}"
    );
    assert!(location.ends_with("&state=xyz%20123"), "{location}");
    let code = location
        .split_once("code=")
        .unwrap()
        .1
        .split('&')
        .next()
        .unwrap();
    urldecode(code)
}

#[tokio::test]
async fn full_flow_grants_access_to_mcp() {
    let app = build_app(arc(config()));
    let router = &app.router;

    // Unauthenticated MCP calls point at the metadata.
    let r = send(
        router,
        rpc(None, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let challenge_header = r.headers()[header::WWW_AUTHENTICATE].to_str().unwrap();
    assert_eq!(
        challenge_header,
        "Bearer resource_metadata=\"https://mail-mcp.example.test/.well-known/oauth-protected-resource/mcp\""
    );

    let r = send(
        router,
        Request::get("/.well-known/oauth-protected-resource/mcp")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let meta = body_json(r).await;
    assert_eq!(meta["resource"], "https://mail-mcp.example.test/mcp");
    assert_eq!(
        meta["authorization_servers"][0],
        "https://mail-mcp.example.test"
    );

    let r = send(
        router,
        Request::get("/.well-known/oauth-authorization-server")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let meta = body_json(r).await;
    assert_eq!(
        meta["registration_endpoint"],
        "https://mail-mcp.example.test/register"
    );
    assert_eq!(meta["code_challenge_methods_supported"][0], "S256");

    let cid = client_id(router).await;
    let code = authorization_code(router, &cid).await;

    let r = send(
        router,
        form(
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("code_verifier", VERIFIER),
                ("client_id", &cid),
                ("redirect_uri", REDIRECT),
            ],
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let tokens = body_json(r).await;
    let access = tokens["access_token"].as_str().unwrap().to_string();
    let refresh = tokens["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(tokens["token_type"], "Bearer");

    // The code is single use.
    let r = send(
        router,
        form(
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("code_verifier", VERIFIER),
                ("client_id", &cid),
            ],
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(r).await["error"], "invalid_grant");

    // The access token opens the MCP endpoint and lists all nine tools.
    let r = send(
        router,
        rpc(
            Some(&access),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let listed = body_json(r).await;
    let mut names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "create_draft",
            "delete_messages",
            "get_attachment",
            "get_message",
            "list_folders",
            "move_messages",
            "search_messages",
            "send_message",
            "set_flags"
        ]
    );
    let tools = listed["result"]["tools"].as_array().unwrap();
    let send_tool = tools.iter().find(|t| t["name"] == "send_message").unwrap();
    assert_eq!(send_tool["annotations"]["destructiveHint"], true);
    let search_tool = tools
        .iter()
        .find(|t| t["name"] == "search_messages")
        .unwrap();
    assert_eq!(search_tool["annotations"]["readOnlyHint"], true);
    assert!(search_tool["inputSchema"]["properties"]["subject"].is_object());

    // A refresh token is not an access token.
    let r = send(
        router,
        rpc(
            Some(&refresh),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Refreshing yields a working access token.
    let r = send(
        router,
        form(
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh),
                ("client_id", &cid),
            ],
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let access2 = body_json(r).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let r = send(
        router,
        rpc(
            Some(&access2),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
async fn initialize_reports_server_info() {
    let app = build_app(arc(config()));
    let token = app.oauth.issue_access_token();
    let r = send(
        &app.router,
        rpc(
            Some(&token),
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-06-18","capabilities":{},
                "clientInfo":{"name":"test","version":"0"}}}),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v = body_json(r).await;
    assert_eq!(v["result"]["serverInfo"]["name"], "world4you-mail");
    assert!(v["result"]["capabilities"]["tools"].is_object());
    assert!(
        v["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("untrusted")
    );
}

#[tokio::test]
async fn rejects_foreign_redirect_uris() {
    let app = build_app(arc(config()));
    let r = register(&app.router, "https://evil.example/callback").await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(r).await["error"], "invalid_redirect_uri");

    // A valid client cannot be pointed at another redirect either.
    let cid = client_id(&app.router).await;
    let r = send(
        &app.router,
        Request::get(authorize_uri(&cid, "https://evil.example/callback"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(r.headers().get(header::LOCATION).is_none());
}

#[tokio::test]
async fn rejects_forged_client_and_missing_pkce() {
    let app = build_app(arc(config()));
    let r = send(
        &app.router,
        Request::get(authorize_uri("made-up-client", REDIRECT))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    let cid = client_id(&app.router).await;
    let uri = format!(
        "/authorize?response_type=code&client_id={}&redirect_uri={}",
        urlencode(&cid),
        urlencode(REDIRECT)
    );
    let r = send(&app.router, Request::get(uri).body(Body::empty()).unwrap()).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(body_text(r).await.contains("PKCE"));
}

#[tokio::test]
async fn wrong_password_is_refused_and_throttled() {
    let app = build_app(arc(config()));
    let cid = client_id(&app.router).await;
    let req = consent_token(&app.router, &cid).await;

    let r = approve(&app.router, &req, "not the password").await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(r.headers().get(header::LOCATION).is_none());

    // Even the right password is refused during the lockout.
    let r = approve(&app.router, &req, OWNER_PASSWORD).await;
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);

    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    let r = approve(&app.router, &req, OWNER_PASSWORD).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn wrong_pkce_verifier_is_refused() {
    let app = build_app(arc(config()));
    let cid = client_id(&app.router).await;
    let code = authorization_code(&app.router, &cid).await;
    let r = send(
        &app.router,
        form(
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                (
                    "code_verifier",
                    "some-other-verifier-some-other-verifier-0000",
                ),
                ("client_id", &cid),
            ],
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(r).await["error"], "invalid_grant");
}

#[tokio::test]
async fn bumping_the_generation_revokes_tokens() {
    let old = build_app(arc(config()));
    let access = old.oauth.issue_access_token();

    let mut cfg = config();
    cfg.token_generation = 2;
    let new = build_app(arc(cfg));
    let r = send(
        &new.router,
        rpc(
            Some(&access),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Tokens for another deployment (different audience) are refused too.
    let mut cfg = config();
    cfg.public_url = "https://other.example.test".into();
    let other = build_app(arc(cfg));
    let foreign = other.oauth.issue_access_token();
    let r = send(
        &old.router,
        rpc(
            Some(&foreign),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn health_check_is_public() {
    let app = build_app(arc(config()));
    let r = send(
        &app.router,
        Request::get("/healthz").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
}
