//! Remote MCP server that exposes one IMAP/SMTP mailbox to Claude.

pub mod config;
pub mod mail;
pub mod mcp;
pub mod oauth;
pub mod service;

use std::sync::Arc;

use axum::{Router, middleware, routing::get};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
};
use tokio_util::sync::CancellationToken;

use config::Config;
use oauth::OAuthState;
use service::MailService;

/// The rustls crypto provider used for every outbound TLS connection. `ring`
/// keeps the binary a pure static musl build (no C toolchain for aws-lc).
#[allow(deprecated)]
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub struct App {
    pub router: Router,
    pub oauth: Arc<OAuthState>,
    /// Cancel to stop the MCP transport during shutdown.
    pub shutdown: CancellationToken,
}

/// Assemble the HTTP application: public OAuth endpoints, a health check and
/// the token-protected MCP endpoint at `/mcp`.
pub fn build_app(cfg: Arc<Config>) -> App {
    let service = Arc::new(MailService::new(cfg.clone()));
    let oauth = OAuthState::new(cfg.clone());
    let shutdown = CancellationToken::new();

    // Stateless: no session ids and plain JSON responses, so any instance can
    // answer any request and the container may scale to zero between calls.
    let authority = cfg.public_authority().to_string();
    let host_only = authority
        .split(':')
        .next()
        .unwrap_or(&authority)
        .to_string();
    let transport = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_allowed_hosts([authority, host_only])
        .with_cancellation_token(shutdown.clone());

    let mcp = StreamableHttpService::new(
        move || Ok(mcp::MailServer::new(service.clone())),
        Arc::new(NeverSessionManager::default()),
        transport,
    );

    let protected = Router::new()
        .route_service("/mcp", mcp)
        .layer(middleware::from_fn_with_state(
            oauth.clone(),
            oauth::require_token,
        ));

    let router = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .merge(oauth::router(oauth.clone()))
        .merge(protected);

    App {
        router,
        oauth,
        shutdown,
    }
}
