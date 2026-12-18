#![allow(dead_code)]

use std::sync::Arc;

use argon2::{Argon2, PasswordHasher, password_hash::SaltString};
use axum::{
    Router,
    body::Body,
    http::{Request, Response, header},
};
use fun_with_imap::config::{Config, ImapTls, SmtpTls};
use http_body_util::BodyExt;
use tower::ServiceExt;

pub const OWNER_PASSWORD: &str = "correct horse battery staple";
pub const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";

pub fn config() -> Config {
    let salt = SaltString::encode_b64(b"0123456789abcdef").unwrap();
    let hash = Argon2::default()
        .hash_password(OWNER_PASSWORD.as_bytes(), &salt)
        .unwrap()
        .to_string();
    Config {
        public_url: "https://mail-mcp.example.test".into(),
        port: 0,
        imap_host: "127.0.0.1".into(),
        imap_port: 3143,
        imap_tls: ImapTls::None,
        smtp_host: "127.0.0.1".into(),
        smtp_port: 3025,
        smtp_tls: SmtpTls::None,
        mail_user: "owner@example.test".into(),
        mail_password: "mailbox-secret".into(),
        mail_from: "owner@example.test".into(),
        mail_from_name: Some("Owner".into()),
        send_enabled: true,
        send_rate_per_hour: 20,
        sent_folder: Some("Sent".into()),
        drafts_folder: Some("Drafts".into()),
        trash_folder: Some("Trash".into()),
        auth_password_hash: hash,
        signing_key: b"test-signing-key-test-signing-key-0123".to_vec(),
        token_generation: 1,
        allowed_redirect_uris: vec![REDIRECT.into()],
    }
}

pub fn arc(cfg: Config) -> Arc<Config> {
    Arc::new(cfg)
}

pub async fn send(router: &Router, request: Request<Body>) -> Response<Body> {
    router.clone().oneshot(request).await.unwrap()
}

pub async fn body_text(response: Response<Body>) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

pub async fn body_json(response: Response<Body>) -> serde_json::Value {
    serde_json::from_str(&body_text(response).await).unwrap()
}

pub fn form(uri: &str, fields: &[(&str, &str)]) -> Request<Body> {
    let body = fields
        .iter()
        .map(|(k, v)| format!("{k}={}", urlencode(v)))
        .collect::<Vec<_>>()
        .join("&");
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap()
}

pub fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// JSON-RPC call against the MCP endpoint.
pub fn rpc(token: Option<&str>, body: serde_json::Value) -> Request<Body> {
    let mut b = Request::post("/mcp")
        .header(header::HOST, "mail-mcp.example.test")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-06-18");
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    b.body(Body::from(body.to_string())).unwrap()
}

/// A number that differs between test runs.
pub fn unique() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
