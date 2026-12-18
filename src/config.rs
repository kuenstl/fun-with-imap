//! Runtime configuration, read once from environment variables.

use std::{env, fmt};

use anyhow::{Context, Result, bail};

/// Redirect URIs the Claude apps use for custom connectors.
const DEFAULT_REDIRECT_URIS: &[&str] = &[
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImapTls {
    /// Implicit TLS (port 993).
    Tls,
    /// Plain text. Only for local test servers.
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpTls {
    /// STARTTLS (port 587).
    StartTls,
    /// Implicit TLS (port 465). Blocked on Scaleway serverless.
    Tls,
    /// Plain text. Only for local test servers.
    None,
}

#[derive(Clone)]
pub struct Config {
    /// Public base URL of this server, without trailing slash.
    pub public_url: String,
    pub port: u16,

    pub imap_host: String,
    pub imap_port: u16,
    pub imap_tls: ImapTls,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_tls: SmtpTls,
    pub mail_user: String,
    pub mail_password: String,
    /// Address used in the From header. Defaults to `mail_user`.
    pub mail_from: String,
    /// Optional display name for the From header.
    pub mail_from_name: Option<String>,

    pub send_enabled: bool,
    pub send_rate_per_hour: u32,
    pub sent_folder: Option<String>,
    pub drafts_folder: Option<String>,
    pub trash_folder: Option<String>,

    /// Argon2 PHC string of the owner password asked on the consent page.
    pub auth_password_hash: String,
    /// Key for all signed OAuth artifacts.
    pub signing_key: Vec<u8>,
    /// Bump to revoke every issued token.
    pub token_generation: u64,
    pub allowed_redirect_uris: Vec<String>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print secrets.
        f.debug_struct("Config")
            .field("public_url", &self.public_url)
            .field(
                "imap",
                &format_args!("{}:{}", self.imap_host, self.imap_port),
            )
            .field(
                "smtp",
                &format_args!("{}:{}", self.smtp_host, self.smtp_port),
            )
            .field("mail_user", &self.mail_user)
            .field("send_enabled", &self.send_enabled)
            .finish_non_exhaustive()
    }
}

fn required(name: &str) -> Result<String> {
    let v = env::var(name).with_context(|| format!("missing environment variable {name}"))?;
    if v.trim().is_empty() {
        bail!("environment variable {name} is empty");
    }
    Ok(v)
}

fn optional(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn parsed<T: std::str::FromStr>(name: &str, default: T) -> Result<T>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    match optional(name) {
        Some(v) => v
            .trim()
            .parse()
            .with_context(|| format!("invalid value for {name}")),
        None => Ok(default),
    }
}

fn flag(name: &str, default: bool) -> Result<bool> {
    match optional(name).map(|v| v.trim().to_ascii_lowercase()) {
        None => Ok(default),
        Some(v) if ["1", "true", "yes", "on"].contains(&v.as_str()) => Ok(true),
        Some(v) if ["0", "false", "no", "off"].contains(&v.as_str()) => Ok(false),
        Some(_) => bail!("invalid boolean for {name}"),
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let public_url = required("PUBLIC_URL")?
            .trim()
            .trim_end_matches('/')
            .to_string();
        if !(public_url.starts_with("https://") || public_url.starts_with("http://")) {
            bail!("PUBLIC_URL must start with https:// (or http:// for local testing)");
        }

        let signing_key = required("SIGNING_KEY")?.into_bytes();
        if signing_key.len() < 32 {
            bail!("SIGNING_KEY must be at least 32 characters of random data");
        }

        let auth_password_hash = required("AUTH_PASSWORD_HASH")?;
        if !auth_password_hash.starts_with("$argon2") {
            bail!(
                "AUTH_PASSWORD_HASH must be an argon2 hash (create one with `fun-with-imap hash-password`)"
            );
        }

        let imap_tls = match optional("IMAP_TLS").as_deref().unwrap_or("tls") {
            "tls" => ImapTls::Tls,
            "none" => ImapTls::None,
            other => bail!("invalid IMAP_TLS {other:?} (tls or none)"),
        };
        let smtp_tls = match optional("SMTP_TLS").as_deref().unwrap_or("starttls") {
            "starttls" => SmtpTls::StartTls,
            "tls" => SmtpTls::Tls,
            "none" => SmtpTls::None,
            other => bail!("invalid SMTP_TLS {other:?} (starttls, tls or none)"),
        };

        let mail_user = required("MAIL_USER")?;
        let allowed_redirect_uris = match optional("ALLOWED_REDIRECT_URIS") {
            Some(v) => v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            None => DEFAULT_REDIRECT_URIS
                .iter()
                .map(|s| s.to_string())
                .collect(),
        };

        Ok(Self {
            public_url,
            port: parsed("PORT", 8080)?,
            imap_host: optional("IMAP_HOST").unwrap_or_else(|| "imap.world4you.com".into()),
            imap_port: parsed("IMAP_PORT", 993)?,
            imap_tls,
            smtp_host: optional("SMTP_HOST").unwrap_or_else(|| "smtp.world4you.com".into()),
            smtp_port: parsed("SMTP_PORT", 587)?,
            smtp_tls,
            mail_from: optional("MAIL_FROM").unwrap_or_else(|| mail_user.clone()),
            mail_from_name: optional("MAIL_FROM_NAME"),
            mail_user,
            mail_password: required("MAIL_PASSWORD")?,
            send_enabled: flag("SEND_ENABLED", true)?,
            send_rate_per_hour: parsed("SEND_RATE_PER_HOUR", 20)?,
            sent_folder: optional("SENT_FOLDER"),
            drafts_folder: optional("DRAFTS_FOLDER"),
            trash_folder: optional("TRASH_FOLDER"),
            auth_password_hash,
            signing_key,
            token_generation: parsed("TOKEN_GENERATION", 1)?,
            allowed_redirect_uris,
        })
    }

    /// Canonical URL of the MCP endpoint; also the OAuth resource identifier.
    pub fn mcp_url(&self) -> String {
        format!("{}/mcp", self.public_url)
    }

    /// Host (with optional port) of the public URL.
    pub fn public_authority(&self) -> &str {
        let rest = self
            .public_url
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or(&self.public_url);
        rest.split('/').next().unwrap_or(rest)
    }
}
