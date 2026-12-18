//! Minimal single-user OAuth 2.1 authorization server (RFC 6749 code flow with
//! PKCE, RFC 7591 dynamic registration, RFC 8414 / RFC 9728 metadata).
//!
//! Nothing is persisted: every artifact is a signed blob (see [`signed`]). The
//! only in-memory state is the replay guard for authorization codes and the
//! login throttle, both of which are safe to lose on a restart.

pub mod signed;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use argon2::{Argon2, PasswordHash, PasswordVerifier};
use axum::{
    Form, Json, Router,
    extract::{Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rand::RngCore;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::Config;
use signed::{
    AccessClaims, AuthRequestClaims, ClientClaims, CodeClaims, RefreshClaims, now, sign, verify,
};

const AUTH_REQUEST_TTL: u64 = 10 * 60;
const CODE_TTL: u64 = 60;
const ACCESS_TTL: u64 = 60 * 60;
const REFRESH_TTL: u64 = 30 * 24 * 60 * 60;
const MAX_LOCKOUT_SECS: u64 = 30;
const SCOPE: &str = "mail";

#[derive(Default)]
struct Throttle {
    failures: u32,
    locked_until: u64,
}

pub struct OAuthState {
    cfg: Arc<Config>,
    /// jti -> expiry of authorization codes already redeemed on this instance.
    used_codes: Mutex<HashMap<String, u64>>,
    throttle: Mutex<Throttle>,
}

impl OAuthState {
    pub fn new(cfg: Arc<Config>) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            used_codes: Mutex::new(HashMap::new()),
            throttle: Mutex::new(Throttle::default()),
        })
    }

    fn key(&self) -> &[u8] {
        &self.cfg.signing_key
    }

    /// Issue an access token directly. Used by tests and local tooling.
    pub fn issue_access_token(&self) -> String {
        sign(
            self.key(),
            &AccessClaims {
                aud: self.cfg.mcp_url(),
                generation: self.cfg.token_generation,
                exp: now() + ACCESS_TTL,
            },
        )
    }
}

pub fn router(state: Arc<OAuthState>) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(server_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server/mcp",
            get(server_metadata),
        )
        .route("/register", post(register))
        .route("/authorize", get(authorize_page).post(authorize_submit))
        .route("/token", post(token))
        .with_state(state)
}

// ---------------------------------------------------------------- metadata

async fn resource_metadata(State(st): State<Arc<OAuthState>>) -> Json<serde_json::Value> {
    Json(json!({
        "resource": st.cfg.mcp_url(),
        "authorization_servers": [st.cfg.public_url],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [SCOPE],
    }))
}

async fn server_metadata(State(st): State<Arc<OAuthState>>) -> Json<serde_json::Value> {
    let base = &st.cfg.public_url;
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "registration_endpoint": format!("{base}/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": [SCOPE],
    }))
}

// ------------------------------------------------------------ registration

#[derive(Deserialize)]
struct RegisterRequest {
    #[serde(default)]
    redirect_uris: Vec<String>,
    client_name: Option<String>,
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "error": error, "error_description": description })),
    )
        .into_response()
}

async fn register(State(st): State<Arc<OAuthState>>, Json(req): Json<RegisterRequest>) -> Response {
    if req.redirect_uris.is_empty()
        || !req
            .redirect_uris
            .iter()
            .all(|u| st.cfg.allowed_redirect_uris.contains(u))
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must be on this server's allow-list",
        );
    }
    let name = req
        .client_name
        .map(|n| n.chars().take(80).collect::<String>());
    let iat = now();
    let client_id = sign(
        st.key(),
        &ClientClaims {
            redirect_uris: req.redirect_uris.clone(),
            name: name.clone(),
            iat,
        },
    );
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "client_id": client_id,
            "client_id_issued_at": iat,
            "client_name": name,
            "redirect_uris": req.redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        })),
    )
        .into_response()
}

// ----------------------------------------------------------- authorization

#[derive(Deserialize)]
struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    state: Option<String>,
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn page(status: StatusCode, body: String) -> Response {
    let html = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Mailbox access</title>
<style>
body{{font-family:system-ui,sans-serif;background:#f4f4f2;color:#1c1c1a;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}}
main{{background:#fff;border:1px solid #dcdcd6;border-radius:10px;padding:2rem;max-width:24rem;width:calc(100% - 2rem);box-sizing:border-box}}
h1{{font-size:1.25rem;margin:0 0 .75rem}}
p{{line-height:1.45;margin:.5rem 0}}
label{{display:block;margin:1.25rem 0 .35rem;font-weight:600}}
input{{width:100%;box-sizing:border-box;padding:.6rem;font-size:1rem;border:1px solid #9a9a92;border-radius:6px}}
button{{margin-top:1.25rem;width:100%;padding:.7rem;font-size:1rem;font-weight:600;border:0;border-radius:6px;background:#1c1c1a;color:#fff;cursor:pointer}}
.err{{color:#a11919;font-weight:600}}
.muted{{color:#5c5c55;font-size:.9rem}}
</style></head><body><main>{body}</main></body></html>"#
    );
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            ),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Html(html),
    )
        .into_response()
}

fn error_page(status: StatusCode, message: &str) -> Response {
    page(
        status,
        format!(
            "<h1>Cannot continue</h1><p class=\"err\">{}</p>",
            html_escape(message)
        ),
    )
}

fn login_form(
    st: &OAuthState,
    req_token: &str,
    client: &ClientClaims,
    error: Option<&str>,
) -> String {
    let name = client.name.as_deref().unwrap_or("An application");
    let error = error
        .map(|e| format!("<p class=\"err\">{}</p>", html_escape(e)))
        .unwrap_or_default();
    format!(
        r#"<h1>Allow access to your mailbox?</h1>
<p><strong>{name}</strong> wants to read, organize and send email as <strong>{user}</strong>.</p>
{error}
<form method="post" action="/authorize">
<input type="hidden" name="req" value="{req}">
<label for="password">Owner password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
<button type="submit">Allow access</button>
</form>
<p class="muted">Close this page if you did not start this.</p>"#,
        name = html_escape(name),
        user = html_escape(&st.cfg.mail_user),
        req = html_escape(req_token),
    )
}

async fn authorize_page(
    State(st): State<Arc<OAuthState>>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let bad = |m: &str| error_page(StatusCode::BAD_REQUEST, m);

    let Some(client_id) = q.client_id else {
        return bad("Missing client_id.");
    };
    let Ok(client) = verify::<ClientClaims>(st.key(), &client_id) else {
        return bad("Unknown client. Remove the connector and add it again.");
    };
    let Some(redirect_uri) = q.redirect_uri else {
        return bad("Missing redirect_uri.");
    };
    // Checked against both the registration and the current allow-list, so
    // tightening the allow-list takes effect for existing registrations.
    if !client.redirect_uris.contains(&redirect_uri)
        || !st.cfg.allowed_redirect_uris.contains(&redirect_uri)
    {
        return bad("The redirect_uri is not registered for this client.");
    }
    if q.response_type.as_deref() != Some("code") {
        return bad("Only response_type=code is supported.");
    }
    if q.code_challenge_method.as_deref() != Some("S256") {
        return bad("PKCE with code_challenge_method=S256 is required.");
    }
    let Some(code_challenge) = q.code_challenge.filter(|c| (43..=128).contains(&c.len())) else {
        return bad("Missing or invalid code_challenge.");
    };

    let req_token = sign(
        st.key(),
        &AuthRequestClaims {
            client_id,
            redirect_uri,
            code_challenge,
            state: q.state,
            exp: now() + AUTH_REQUEST_TTL,
        },
    );
    page(StatusCode::OK, login_form(&st, &req_token, &client, None))
}

#[derive(Deserialize)]
struct AuthorizeForm {
    req: String,
    password: String,
}

fn random_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    B64.encode(bytes)
}

/// Percent-encode everything outside the RFC 3986 unreserved set.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn verify_password(hash: String, password: String) -> bool {
    tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash)
            .map(|parsed| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok()
            })
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

async fn authorize_submit(
    State(st): State<Arc<OAuthState>>,
    Form(form): Form<AuthorizeForm>,
) -> Response {
    let Ok(req) = verify::<AuthRequestClaims>(st.key(), &form.req) else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "This sign-in page expired. Start again from Claude.",
        );
    };
    let Ok(client) = verify::<ClientClaims>(st.key(), &req.client_id) else {
        return error_page(StatusCode::BAD_REQUEST, "Unknown client.");
    };

    // Throttle guesses: every failure locks the form for a growing interval.
    {
        let t = st.throttle.lock().unwrap();
        if now() < t.locked_until {
            return page(
                StatusCode::TOO_MANY_REQUESTS,
                login_form(
                    &st,
                    &form.req,
                    &client,
                    Some("Too many attempts. Wait a moment and try again."),
                ),
            );
        }
    }

    if !verify_password(st.cfg.auth_password_hash.clone(), form.password).await {
        {
            let mut t = st.throttle.lock().unwrap();
            t.failures = t.failures.saturating_add(1);
            let delay = 1u64
                .checked_shl(t.failures.min(16))
                .unwrap_or(MAX_LOCKOUT_SECS)
                .min(MAX_LOCKOUT_SECS);
            t.locked_until = now() + delay;
        }
        tracing::warn!("failed owner login on consent page");
        tokio::time::sleep(Duration::from_millis(500)).await;
        return page(
            StatusCode::UNAUTHORIZED,
            login_form(&st, &form.req, &client, Some("Wrong password.")),
        );
    }
    *st.throttle.lock().unwrap() = Throttle::default();

    let code = sign(
        st.key(),
        &CodeClaims {
            jti: random_id(),
            client_id: req.client_id,
            redirect_uri: req.redirect_uri.clone(),
            code_challenge: req.code_challenge,
            exp: now() + CODE_TTL,
        },
    );
    let sep = if req.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    let mut location = format!("{}{sep}code={}", req.redirect_uri, percent_encode(&code));
    if let Some(state) = req.state {
        location.push_str(&format!("&state={}", percent_encode(&state)));
    }
    tracing::info!("owner approved a new connector authorization");
    match HeaderValue::from_str(&location) {
        Ok(loc) => (
            StatusCode::SEE_OTHER,
            [
                (header::LOCATION, loc),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            ],
        )
            .into_response(),
        Err(_) => error_page(StatusCode::BAD_REQUEST, "Invalid redirect."),
    }
}

// ------------------------------------------------------------------- token

#[derive(Deserialize)]
struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    code_verifier: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    refresh_token: Option<String>,
}

fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    let computed = B64.encode(Sha256::digest(verifier.as_bytes()));
    computed.as_bytes().ct_eq(challenge.as_bytes()).into()
}

fn token_response(st: &OAuthState, client_id: String) -> Response {
    let aud = st.cfg.mcp_url();
    let generation = st.cfg.token_generation;
    let access = st.issue_access_token();
    let refresh = sign(
        st.key(),
        &RefreshClaims {
            aud,
            generation,
            client_id,
            exp: now() + REFRESH_TTL,
        },
    );
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL,
            "refresh_token": refresh,
            "scope": SCOPE,
        })),
    )
        .into_response()
}

async fn token(State(st): State<Arc<OAuthState>>, Form(form): Form<TokenForm>) -> Response {
    let invalid_grant = |d: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", d);

    match form.grant_type.as_deref() {
        Some("authorization_code") => {
            let (Some(code), Some(verifier)) = (form.code, form.code_verifier) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code and code_verifier are required",
                );
            };
            let Ok(claims) = verify::<CodeClaims>(st.key(), &code) else {
                return invalid_grant("authorization code is invalid or expired");
            };
            if form.client_id.as_deref() != Some(claims.client_id.as_str()) {
                return invalid_grant("client_id does not match the authorization code");
            }
            if form
                .redirect_uri
                .as_deref()
                .is_some_and(|r| r != claims.redirect_uri)
            {
                return invalid_grant("redirect_uri does not match the authorization request");
            }
            if !pkce_matches(&verifier, &claims.code_challenge) {
                return invalid_grant("PKCE verification failed");
            }
            {
                // Single use (per instance; the 60 s lifetime and PKCE bound the rest).
                let mut used = st.used_codes.lock().unwrap();
                let t = now();
                used.retain(|_, exp| *exp > t);
                if used.insert(claims.jti.clone(), claims.exp).is_some() {
                    return invalid_grant("authorization code was already used");
                }
            }
            token_response(&st, claims.client_id)
        }
        Some("refresh_token") => {
            let Some(refresh) = form.refresh_token else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token is required",
                );
            };
            let Ok(claims) = verify::<RefreshClaims>(st.key(), &refresh) else {
                return invalid_grant("refresh token is invalid or expired");
            };
            if claims.aud != st.cfg.mcp_url() || claims.generation != st.cfg.token_generation {
                return invalid_grant("refresh token was revoked");
            }
            if form
                .client_id
                .as_deref()
                .is_some_and(|c| c != claims.client_id)
            {
                return invalid_grant("client_id does not match the refresh token");
            }
            token_response(&st, claims.client_id)
        }
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "use authorization_code or refresh_token",
        ),
    }
}

// -------------------------------------------------------------- middleware

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// Guards the MCP endpoint. Missing or invalid tokens get a `401` that points
/// the client at the protected-resource metadata, which starts the OAuth flow.
pub async fn require_token(
    State(st): State<Arc<OAuthState>>,
    request: Request,
    next: Next,
) -> Response {
    let valid = bearer(request.headers())
        .and_then(|t| verify::<AccessClaims>(st.key(), t).ok())
        .is_some_and(|c| c.aud == st.cfg.mcp_url() && c.generation == st.cfg.token_generation);
    if valid {
        return next.run(request).await;
    }
    let challenge = format!(
        "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"",
        st.cfg.public_url
    );
    let mut response = oauth_error(
        StatusCode::UNAUTHORIZED,
        "invalid_token",
        "missing, expired or revoked access token",
    );
    if let Ok(v) = HeaderValue::from_str(&challenge) {
        response.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_vector() {
        // RFC 7636 appendix B.
        assert!(pkce_matches(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!pkce_matches(
            "wrong",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
    }

    #[test]
    fn encodes_and_escapes() {
        assert_eq!(percent_encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
        assert_eq!(
            html_escape("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
    }
}
