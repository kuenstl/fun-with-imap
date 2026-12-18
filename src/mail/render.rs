//! Turning raw RFC 5322 messages into compact, model-friendly structures.

use mail_parser::{AddressList, MessageParser, MessageRef};
use serde::Serialize;

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Summary {
    pub uid: u32,
    pub subject: String,
    pub from: Vec<String>,
    pub to: Vec<String>,
    /// RFC 3339 date from the Date header, falling back to the server's arrival time.
    pub date: Option<String>,
    pub flags: Vec<String>,
    pub size: Option<u32>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct AttachmentInfo {
    /// Pass this to `get_attachment`.
    pub index: usize,
    pub filename: Option<String>,
    pub content_type: String,
    pub size: usize,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Rendered {
    pub subject: String,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub reply_to: Vec<String>,
    pub date: Option<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    pub body: String,
    /// Total body length in characters, before paging.
    pub body_chars: usize,
    pub body_offset: usize,
    pub body_truncated: bool,
    pub attachments: Vec<AttachmentInfo>,
}

pub struct Attachment {
    pub filename: Option<String>,
    pub content_type: String,
    pub data: Vec<u8>,
}

fn addresses(list: Option<AddressList<'_>>) -> Vec<String> {
    let Some(list) = list else { return Vec::new() };
    list.mailboxes()
        .filter_map(|m| match (m.name(), m.address()) {
            (Some(n), Some(a)) if !n.is_empty() => Some(format!("{n} <{a}>")),
            (_, Some(a)) => Some(a.to_string()),
            (Some(n), None) => Some(n.to_string()),
            (None, None) => None,
        })
        .collect()
}

/// Bare addresses (no display names) of a list.
fn bare_addresses(list: Option<AddressList<'_>>) -> Vec<String> {
    list.map(|l| {
        l.mailboxes()
            .filter_map(|m| m.address().map(str::to_string))
            .collect()
    })
    .unwrap_or_default()
}

fn content_type_of(part: &mail_parser::MessagePart<'_>) -> String {
    match part.content_type() {
        Some(ct) => match ct.subtype() {
            Some(sub) => format!("{}/{}", ct.ctype(), sub).to_ascii_lowercase(),
            None => ct.ctype().to_ascii_lowercase(),
        },
        None => "application/octet-stream".into(),
    }
}

fn list_attachments(msg: &MessageRef<'_>) -> Vec<AttachmentInfo> {
    msg.attachments()
        .enumerate()
        .map(|(index, part)| AttachmentInfo {
            index,
            filename: part.attachment_name().map(str::to_string),
            content_type: content_type_of(&part),
            size: part.decoded_len(),
        })
        .collect()
}

/// Summary from a header block (`BODY[HEADER]`).
pub fn summarize(
    uid: u32,
    header: &[u8],
    flags: Vec<String>,
    size: Option<u32>,
    internal_date: Option<String>,
) -> Summary {
    let parsed = MessageParser::default().parse(header);
    let root = parsed.as_ref().map(|m| m.root());
    Summary {
        uid,
        subject: root
            .as_ref()
            .and_then(|m| m.subject())
            .unwrap_or_default()
            .to_string(),
        from: addresses(root.as_ref().and_then(|m| m.from())),
        to: addresses(root.as_ref().and_then(|m| m.to())),
        date: root
            .as_ref()
            .and_then(|m| m.date())
            .map(|d| d.to_rfc3339())
            .or(internal_date),
        flags,
        size,
    }
}

/// Render a full message. `offset` and `max_chars` page through long bodies.
pub fn render(raw: &[u8], offset: usize, max_chars: usize) -> Option<Rendered> {
    let parsed = MessageParser::default().parse(raw)?;
    let msg = parsed.root();

    // mail-parser converts HTML-only messages to text for us.
    let full: String = msg.text_bodies().collect::<Vec<_>>().join("\n\n");
    let body_chars = full.chars().count();
    let body: String = full.chars().skip(offset).take(max_chars).collect();
    let body_truncated = offset + body.chars().count() < body_chars;

    Some(Rendered {
        subject: msg.subject().unwrap_or_default().to_string(),
        from: addresses(msg.from()),
        to: addresses(msg.to()),
        cc: addresses(msg.cc()),
        reply_to: addresses(msg.reply_to()),
        date: msg.date().map(|d| d.to_rfc3339()),
        message_id: msg.message_id().map(str::to_string),
        in_reply_to: msg
            .in_reply_to()
            .map(|l| l.iter().map(str::to_string).collect())
            .unwrap_or_default(),
        references: msg
            .references()
            .map(|l| l.iter().map(str::to_string).collect())
            .unwrap_or_default(),
        body,
        body_chars,
        body_offset: offset,
        body_truncated,
        attachments: list_attachments(&msg),
    })
}

pub fn attachment(raw: &[u8], index: usize) -> Option<Attachment> {
    let parsed = MessageParser::default().parse(raw)?;
    let part = parsed.root().attachments().nth(index)?;
    Some(Attachment {
        filename: part.attachment_name().map(str::to_string),
        content_type: content_type_of(&part),
        data: part.decoded().into_owned(),
    })
}

/// What a reply needs to know about the message it answers.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplyContext {
    pub subject: String,
    /// Reply-To if present, otherwise From. Bare addresses.
    pub reply_addresses: Vec<String>,
    pub from_display: String,
    pub date: Option<String>,
    pub message_id: Option<String>,
    pub references: Vec<String>,
    pub body: String,
}

pub fn reply_context(raw: &[u8]) -> Option<ReplyContext> {
    let parsed = MessageParser::default().parse(raw)?;
    let msg = parsed.root();
    let mut reply_addresses = bare_addresses(msg.reply_to());
    if reply_addresses.is_empty() {
        reply_addresses = bare_addresses(msg.from());
    }
    Some(ReplyContext {
        subject: msg.subject().unwrap_or_default().to_string(),
        reply_addresses,
        from_display: addresses(msg.from()).join(", "),
        date: msg.date().map(|d| d.to_rfc3339()),
        message_id: msg.message_id().map(str::to_string),
        references: msg
            .references()
            .map(|l| l.iter().map(str::to_string).collect())
            .unwrap_or_default(),
        body: msg.text_bodies().collect::<Vec<_>>().join("\n\n"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MULTIPART: &[u8] = b"From: =?UTF-8?Q?J=C3=BCrgen_M=C3=BCller?= <juergen@example.at>\r\n\
To: me@example.at, Other <other@example.at>\r\n\
Reply-To: replies@example.at\r\n\
Subject: =?UTF-8?B?UmVjaG51bmcgZsO8ciBNw6Ryeg==?=\r\n\
Date: Tue, 03 Mar 2026 09:15:00 +0100\r\n\
Message-ID: <abc@example.at>\r\n\
References: <r1@example.at> <r2@example.at>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\
\r\n\
--b\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Hallo, anbei die Rechnung.\r\n\
--b\r\n\
Content-Type: application/pdf; name=\"rechnung.pdf\"\r\n\
Content-Disposition: attachment; filename=\"rechnung.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
JVBERi0xLjQK\r\n\
--b--\r\n";

    #[test]
    fn renders_headers_body_and_attachments() {
        let r = render(MULTIPART, 0, 10_000).unwrap();
        assert_eq!(r.subject, "Rechnung für März");
        assert_eq!(r.from, ["Jürgen Müller <juergen@example.at>"]);
        assert_eq!(r.to, ["me@example.at", "Other <other@example.at>"]);
        assert_eq!(r.message_id.as_deref(), Some("abc@example.at"));
        assert_eq!(r.references, ["r1@example.at", "r2@example.at"]);
        assert!(r.body.contains("anbei die Rechnung"));
        assert!(!r.body_truncated);
        assert_eq!(r.attachments.len(), 1);
        assert_eq!(r.attachments[0].filename.as_deref(), Some("rechnung.pdf"));
        assert_eq!(r.attachments[0].content_type, "application/pdf");
        assert_eq!(r.attachments[0].size, 9);
    }

    #[test]
    fn pages_long_bodies_by_character() {
        let raw = "Subject: x\r\n\r\näöü€abcdef".as_bytes();
        let first = render(raw, 0, 4).unwrap();
        assert_eq!(first.body, "äöü€");
        assert!(first.body_truncated);
        assert_eq!(first.body_chars, 10);
        let rest = render(raw, 4, 100).unwrap();
        assert_eq!(rest.body, "abcdef");
        assert!(!rest.body_truncated);
    }

    #[test]
    fn converts_html_only_mail_to_text() {
        let raw = b"Subject: h\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hello <b>world</b></p><script>x()</script>";
        let r = render(raw, 0, 1000).unwrap();
        assert!(r.body.contains("Hello world"), "{:?}", r.body);
        assert!(!r.body.contains("<p>"));
    }

    #[test]
    fn extracts_attachment_bytes() {
        let a = attachment(MULTIPART, 0).unwrap();
        assert_eq!(a.data, b"%PDF-1.4\n");
        assert!(attachment(MULTIPART, 1).is_none());
    }

    #[test]
    fn summary_and_reply_context() {
        let s = summarize(7, MULTIPART, vec!["\\Seen".into()], Some(123), None);
        assert_eq!(s.uid, 7);
        assert_eq!(s.subject, "Rechnung für März");
        assert_eq!(s.date.as_deref(), Some("2026-03-03T09:15:00+01:00"));

        let c = reply_context(MULTIPART).unwrap();
        assert_eq!(c.reply_addresses, ["replies@example.at"]);
        assert_eq!(c.message_id.as_deref(), Some("abc@example.at"));
    }
}
