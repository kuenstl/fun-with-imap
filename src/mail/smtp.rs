//! Composing messages and sending them over SMTP.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, header::ContentType},
    transport::smtp::authentication::Credentials,
};
use rand::RngCore;

use super::MailError;
use crate::config::{Config, SmtpTls};

const MAX_RECIPIENTS: usize = 50;

#[derive(Debug, Clone, Default)]
pub struct Compose {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub body: String,
    /// Message-ID of the message being answered, without angle brackets.
    pub in_reply_to: Option<String>,
    /// Earlier Message-IDs of the thread, without angle brackets.
    pub references: Vec<String>,
}

pub struct Built {
    pub message_id: String,
    /// What goes over the wire (no Bcc header).
    pub message: Message,
    /// Copy for the Sent or Drafts folder (keeps the Bcc header).
    pub stored: Vec<u8>,
}

fn mailbox(input: &str) -> Result<Mailbox, MailError> {
    input
        .trim()
        .parse::<Mailbox>()
        .map_err(|e| MailError::Invalid(format!("invalid email address {input:?}: {e}")))
}

fn bracket(id: &str) -> String {
    format!("<{}>", id.trim().trim_matches(['<', '>']))
}

fn new_message_id(from: &str) -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let domain = from.rsplit_once('@').map(|(_, d)| d).unwrap_or("localhost");
    format!("<{hex}@{domain}>")
}

/// Build a plain-text message from the configured sender. `require_recipient`
/// is false for drafts, which may still be missing an addressee.
pub fn build(cfg: &Config, c: &Compose, require_recipient: bool) -> Result<Built, MailError> {
    let count = c.to.len() + c.cc.len() + c.bcc.len();
    if require_recipient && count == 0 {
        return Err(MailError::Invalid(
            "at least one recipient is required".into(),
        ));
    }
    if count > MAX_RECIPIENTS {
        return Err(MailError::Invalid(format!(
            "too many recipients ({count}); the limit is {MAX_RECIPIENTS}"
        )));
    }
    if c.subject.chars().any(|ch| ch == '\r' || ch == '\n') {
        return Err(MailError::Invalid("subject must be a single line".into()));
    }

    let from_address = cfg
        .mail_from
        .parse()
        .map_err(|e| MailError::Invalid(format!("invalid MAIL_FROM: {e}")))?;
    let from = Mailbox::new(cfg.mail_from_name.clone(), from_address);
    let message_id = new_message_id(&cfg.mail_from);

    let make = |keep_bcc: bool| -> Result<Message, MailError> {
        let mut b = Message::builder()
            .from(from.clone())
            .subject(c.subject.clone())
            .message_id(Some(message_id.clone()));
        if keep_bcc {
            b = b.keep_bcc();
        }
        for a in &c.to {
            b = b.to(mailbox(a)?);
        }
        for a in &c.cc {
            b = b.cc(mailbox(a)?);
        }
        for a in &c.bcc {
            b = b.bcc(mailbox(a)?);
        }
        if let Some(id) = &c.in_reply_to {
            b = b.in_reply_to(bracket(id));
        }
        if !c.references.is_empty() {
            let refs: Vec<String> = c.references.iter().map(|r| bracket(r)).collect();
            b = b.references(refs.join(" "));
        }
        b.header(ContentType::TEXT_PLAIN)
            .body(c.body.clone())
            .map_err(|e| MailError::Invalid(format!("cannot build message: {e}")))
    };

    Ok(Built {
        message: make(false)?,
        stored: make(true)?.formatted(),
        message_id,
    })
}

pub struct Smtp {
    cfg: Arc<Config>,
    recent: Mutex<VecDeque<Instant>>,
}

impl Smtp {
    pub fn new(cfg: Arc<Config>) -> Self {
        Self {
            cfg,
            recent: Mutex::new(VecDeque::new()),
        }
    }

    /// Reserve a slot in the hourly budget. Per instance; a backstop against a
    /// runaway loop, not an anti-abuse control.
    fn reserve(&self) -> Result<(), MailError> {
        let limit = self.cfg.send_rate_per_hour;
        let mut recent = self.recent.lock().unwrap();
        let now = Instant::now();
        while recent
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(3600))
        {
            recent.pop_front();
        }
        if recent.len() >= limit as usize {
            return Err(MailError::RateLimited(limit));
        }
        recent.push_back(now);
        Ok(())
    }

    pub async fn send(&self, message: Message) -> Result<(), MailError> {
        if !self.cfg.send_enabled {
            return Err(MailError::SendDisabled);
        }
        self.reserve()?;

        let host = self.cfg.smtp_host.as_str();
        let builder = match self.cfg.smtp_tls {
            SmtpTls::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host),
            SmtpTls::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(host),
            SmtpTls::None => Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
                host,
            )),
        }
        .map_err(|e| MailError::Smtp(e.to_string()))?;
        let mut builder = builder
            .port(self.cfg.smtp_port)
            .timeout(Some(Duration::from_secs(30)));
        if self.cfg.smtp_tls != SmtpTls::None || !self.cfg.mail_password.is_empty() {
            builder = builder.credentials(Credentials::new(
                self.cfg.mail_user.clone(),
                self.cfg.mail_password.clone(),
            ));
        }
        builder
            .build()
            .send(message)
            .await
            .map_err(|e| MailError::Smtp(e.to_string()))?;
        Ok(())
    }
}
