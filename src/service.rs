//! Mailbox operations shared by the MCP tools: IMAP plus SMTP plus the reply
//! and draft logic that needs both.

use std::sync::Arc;

use serde::Serialize;

use crate::{
    config::Config,
    mail::{
        MailError,
        imap::{Imap, Special},
        render::{self, ReplyContext},
        smtp::{self, Compose, Smtp},
    },
};

/// Quoted original text is capped so replies to huge mails stay reasonable.
const MAX_QUOTE_CHARS: usize = 20_000;

pub struct MailService {
    pub cfg: Arc<Config>,
    pub imap: Imap,
    pub smtp: Smtp,
}

/// A message to compose, optionally as a reply to an existing one.
#[derive(Debug, Clone, Default)]
pub struct Draft {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: Option<String>,
    pub body: String,
    /// (folder, uid) of the message being answered.
    pub reply_to: Option<(String, u32)>,
    pub quote_original: bool,
}

#[derive(Serialize, Debug)]
pub struct Composed {
    pub message_id: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    /// Folder the copy was stored in, if storing worked.
    pub stored_in: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

fn reply_subject(original: &str) -> String {
    let trimmed = original.trim();
    let lower = trimmed.to_lowercase();
    if lower.starts_with("re:") || lower.starts_with("aw:") {
        trimmed.to_string()
    } else {
        format!("Re: {trimmed}")
    }
}

fn quote(ctx: &ReplyContext) -> String {
    let mut text: String = ctx.body.chars().take(MAX_QUOTE_CHARS).collect();
    if ctx.body.chars().count() > MAX_QUOTE_CHARS {
        text.push_str("\n[...]");
    }
    let quoted: Vec<String> = text
        .lines()
        .map(|l| {
            if l.is_empty() {
                ">".into()
            } else {
                format!("> {l}")
            }
        })
        .collect();
    let intro = match &ctx.date {
        Some(date) => format!("On {date}, {} wrote:", ctx.from_display),
        None => format!("{} wrote:", ctx.from_display),
    };
    format!("{intro}\n{}", quoted.join("\n"))
}

/// Merge a draft with the message it replies to.
pub fn apply_reply(draft: &Draft, ctx: Option<&ReplyContext>) -> Result<Compose, MailError> {
    let mut compose = Compose {
        to: draft.to.clone(),
        cc: draft.cc.clone(),
        bcc: draft.bcc.clone(),
        subject: draft.subject.clone().unwrap_or_default(),
        body: draft.body.clone(),
        ..Default::default()
    };
    if let Some(ctx) = ctx {
        if compose.to.is_empty() {
            compose.to = ctx.reply_addresses.clone();
        }
        if draft.subject.as_deref().is_none_or(|s| s.trim().is_empty()) {
            compose.subject = reply_subject(&ctx.subject);
        }
        if let Some(id) = &ctx.message_id {
            compose.in_reply_to = Some(id.clone());
            compose.references = ctx.references.clone();
            compose.references.push(id.clone());
        }
        if draft.quote_original && !ctx.body.trim().is_empty() {
            compose.body = format!("{}\n\n{}", compose.body.trim_end(), quote(ctx));
        }
    }
    if compose.subject.trim().is_empty() {
        return Err(MailError::Invalid("subject is required".into()));
    }
    Ok(compose)
}

impl MailService {
    pub fn new(cfg: Arc<Config>) -> Self {
        Self {
            imap: Imap::new(cfg.clone()),
            smtp: Smtp::new(cfg.clone()),
            cfg,
        }
    }

    async fn compose(&self, draft: &Draft) -> Result<Compose, MailError> {
        let ctx = match &draft.reply_to {
            Some((folder, uid)) => {
                let original = self.imap.fetch_raw(folder, *uid).await?;
                Some(render::reply_context(&original.raw).ok_or_else(|| {
                    MailError::Invalid("the message being answered could not be parsed".into())
                })?)
            }
            None => None,
        };
        apply_reply(draft, ctx.as_ref())
    }

    pub async fn create_draft(&self, draft: &Draft) -> Result<Composed, MailError> {
        let compose = self.compose(draft).await?;
        let built = smtp::build(&self.cfg, &compose, false)?;
        let folder = self.imap.append(Special::Drafts, &built.stored).await?;
        Ok(Composed {
            message_id: built.message_id,
            to: compose.to,
            cc: compose.cc,
            bcc: compose.bcc,
            subject: compose.subject,
            stored_in: Some(folder),
            warning: None,
        })
    }

    pub async fn send(&self, draft: &Draft) -> Result<Composed, MailError> {
        if !self.cfg.send_enabled {
            return Err(MailError::SendDisabled);
        }
        let compose = self.compose(draft).await?;
        let built = smtp::build(&self.cfg, &compose, true)?;
        self.smtp.send(built.message).await?;
        tracing::info!(
            recipients = compose.to.len() + compose.cc.len() + compose.bcc.len(),
            "message sent"
        );

        // The mail is out; failures from here on are reported, not fatal.
        let mut warnings = Vec::new();
        let stored_in = match self.imap.append(Special::Sent, &built.stored).await {
            Ok(folder) => Some(folder),
            Err(e) => {
                warnings.push(format!(
                    "sent, but no copy could be saved to the Sent folder: {e}"
                ));
                None
            }
        };
        if let Some((folder, uid)) = &draft.reply_to
            && let Err(e) = self.imap.mark_answered(folder, *uid).await
        {
            warnings.push(format!(
                "sent, but the original could not be marked as answered: {e}"
            ));
        }
        Ok(Composed {
            message_id: built.message_id,
            to: compose.to,
            cc: compose.cc,
            bcc: compose.bcc,
            subject: compose.subject,
            stored_in,
            warning: (!warnings.is_empty()).then(|| warnings.join("; ")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> ReplyContext {
        ReplyContext {
            subject: "Termin".into(),
            reply_addresses: vec!["anna@example.at".into()],
            from_display: "Anna <anna@example.at>".into(),
            date: Some("2026-03-03T09:15:00+01:00".into()),
            message_id: Some("m3@example.at".into()),
            references: vec!["m1@example.at".into(), "m2@example.at".into()],
            body: "Passt Dienstag?\n\nLG Anna".into(),
        }
    }

    #[test]
    fn reply_fills_recipient_subject_and_threading() {
        let draft = Draft {
            body: "Ja, passt.".into(),
            quote_original: true,
            ..Default::default()
        };
        let c = apply_reply(&draft, Some(&ctx())).unwrap();
        assert_eq!(c.to, ["anna@example.at"]);
        assert_eq!(c.subject, "Re: Termin");
        assert_eq!(c.in_reply_to.as_deref(), Some("m3@example.at"));
        assert_eq!(
            c.references,
            ["m1@example.at", "m2@example.at", "m3@example.at"]
        );
        assert_eq!(
            c.body,
            "Ja, passt.\n\nOn 2026-03-03T09:15:00+01:00, Anna <anna@example.at> wrote:\n> Passt Dienstag?\n>\n> LG Anna"
        );
    }

    #[test]
    fn explicit_values_win_over_reply_defaults() {
        let draft = Draft {
            to: vec!["other@example.at".into()],
            subject: Some("Neues Thema".into()),
            body: "x".into(),
            ..Default::default()
        };
        let c = apply_reply(&draft, Some(&ctx())).unwrap();
        assert_eq!(c.to, ["other@example.at"]);
        assert_eq!(c.subject, "Neues Thema");
        assert_eq!(c.body, "x");
    }

    #[test]
    fn subject_prefix_is_not_doubled() {
        assert_eq!(reply_subject("Re: Termin"), "Re: Termin");
        assert_eq!(reply_subject("AW: Termin"), "AW: Termin");
        assert_eq!(reply_subject("Termin"), "Re: Termin");
    }

    #[test]
    fn new_message_needs_subject() {
        let draft = Draft {
            to: vec!["a@example.at".into()],
            body: "x".into(),
            ..Default::default()
        };
        assert!(apply_reply(&draft, None).is_err());
    }
}
