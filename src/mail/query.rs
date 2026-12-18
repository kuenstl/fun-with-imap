//! Building IMAP SEARCH queries from structured criteria without letting
//! user-controlled text escape its quoted string.

use serde::Deserialize;

use super::MailError;

#[derive(Debug, Default, Clone, Deserialize, schemars::JsonSchema)]
pub struct Criteria {
    /// Match the sender (name or address substring).
    pub from: Option<String>,
    /// Match a recipient (To header substring).
    pub to: Option<String>,
    /// Match the subject (substring).
    pub subject: Option<String>,
    /// Match anywhere in headers or body (substring). Slower on large folders.
    pub text: Option<String>,
    /// Only messages received on or after this date (YYYY-MM-DD).
    pub since: Option<String>,
    /// Only messages received before this date (YYYY-MM-DD).
    pub before: Option<String>,
    /// true: only unread messages; false: only read messages.
    pub unread: Option<bool>,
    /// true: only flagged (starred) messages; false: only unflagged.
    pub flagged: Option<bool>,
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `2026-03-07` -> `7-Mar-2026`.
fn imap_date(input: &str) -> Result<String, MailError> {
    let bad = || MailError::Invalid(format!("invalid date {input:?}, expected YYYY-MM-DD"));
    let parts: Vec<&str> = input.trim().split('-').collect();
    let [y, m, d] = parts.as_slice() else {
        return Err(bad());
    };
    if y.len() != 4 || !y.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let month: usize = m.parse().map_err(|_| bad())?;
    let day: u32 = d.parse().map_err(|_| bad())?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(bad());
    }
    Ok(format!("{day}-{}-{y}", MONTHS[month - 1]))
}

/// IMAP quoted string. Control characters cannot be represented and are refused.
pub fn quote(value: &str) -> Result<String, MailError> {
    if value.chars().any(|c| c.is_control()) {
        return Err(MailError::Invalid(
            "search text must not contain control characters or line breaks".into(),
        ));
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// Query for `UID SEARCH`, split into the chunks that must be sent one at a
/// time. ASCII text is sent as quoted strings and yields a single chunk.
/// Non-ASCII text may not appear in a quoted string, so it is sent as a
/// literal: the chunk before it ends in `{byte count}` and the next chunk
/// starts with the raw text, to be sent once the server asks to continue.
pub fn build(c: &Criteria) -> Result<Vec<String>, MailError> {
    let mut chunks: Vec<String> = Vec::new();
    let mut current = String::new();
    fn sep(current: &mut String) {
        if !current.is_empty() {
            current.push(' ');
        }
    }

    let non_ascii = [&c.from, &c.to, &c.subject, &c.text]
        .iter()
        .any(|v| v.as_deref().is_some_and(|v| !v.is_ascii()));
    if non_ascii {
        current.push_str("CHARSET UTF-8");
    }

    for (key, value) in [
        ("FROM", &c.from),
        ("TO", &c.to),
        ("SUBJECT", &c.subject),
        ("TEXT", &c.text),
    ] {
        let Some(v) = value.as_deref().map(str::trim).filter(|v| !v.is_empty()) else {
            continue;
        };
        // Validates in both cases: literals must not smuggle line breaks either.
        let quoted = quote(v)?;
        sep(&mut current);
        if v.is_ascii() {
            current.push_str(&format!("{key} {quoted}"));
        } else {
            current.push_str(&format!("{key} {{{}}}", v.len()));
            chunks.push(std::mem::take(&mut current));
            current.push_str(v);
        }
    }

    let mut flags: Vec<String> = Vec::new();
    if let Some(d) = c.since.as_deref().filter(|d| !d.trim().is_empty()) {
        flags.push(format!("SINCE {}", imap_date(d)?));
    }
    if let Some(d) = c.before.as_deref().filter(|d| !d.trim().is_empty()) {
        flags.push(format!("BEFORE {}", imap_date(d)?));
    }
    match c.unread {
        Some(true) => flags.push("UNSEEN".into()),
        Some(false) => flags.push("SEEN".into()),
        None => {}
    }
    match c.flagged {
        Some(true) => flags.push("FLAGGED".into()),
        Some(false) => flags.push("UNFLAGGED".into()),
        None => {}
    }
    for f in flags {
        sep(&mut current);
        current.push_str(&f);
    }

    if chunks.is_empty() && current.is_empty() {
        current.push_str("ALL");
    }
    chunks.push(current);
    Ok(chunks)
}

/// Comma-separated UID set for FETCH/STORE/MOVE.
pub fn uid_set(uids: &[u32]) -> Result<String, MailError> {
    if uids.is_empty() {
        return Err(MailError::Invalid("at least one uid is required".into()));
    }
    if uids.contains(&0) {
        return Err(MailError::Invalid("uid 0 is not valid".into()));
    }
    Ok(uids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_criteria_match_everything() {
        assert_eq!(build(&Criteria::default()).unwrap(), ["ALL"]);
    }

    #[test]
    fn combines_criteria() {
        let c = Criteria {
            from: Some("billing@example.com".into()),
            subject: Some("Invoice".into()),
            since: Some("2026-03-07".into()),
            before: Some("2026-12-01".into()),
            unread: Some(true),
            flagged: Some(false),
            ..Default::default()
        };
        assert_eq!(
            build(&c).unwrap(),
            [
                "FROM \"billing@example.com\" SUBJECT \"Invoice\" SINCE 7-Mar-2026 BEFORE 1-Dec-2026 UNSEEN UNFLAGGED"
            ]
        );
    }

    #[test]
    fn quoting_cannot_be_escaped() {
        let c = Criteria {
            subject: Some(r#"a" OR ALL "\"#.into()),
            ..Default::default()
        };
        assert_eq!(build(&c).unwrap(), [r#"SUBJECT "a\" OR ALL \"\\""#]);

        let c = Criteria {
            text: Some("x\r\nA1 DELETE INBOX".into()),
            ..Default::default()
        };
        assert!(build(&c).is_err());
    }

    #[test]
    fn non_ascii_text_is_sent_as_literals() {
        let c = Criteria {
            from: Some("anna".into()),
            subject: Some("Grüße".into()),
            text: Some("Müller".into()),
            unread: Some(true),
            ..Default::default()
        };
        // Byte counts, not character counts.
        assert_eq!(
            build(&c).unwrap(),
            [
                "CHARSET UTF-8 FROM \"anna\" SUBJECT {7}",
                "Grüße TEXT {7}",
                "Müller UNSEEN"
            ]
        );

        let c = Criteria {
            subject: Some("Grüße".into()),
            ..Default::default()
        };
        assert_eq!(build(&c).unwrap(), ["CHARSET UTF-8 SUBJECT {7}", "Grüße"]);

        // A literal cannot carry a line break that would start a new command.
        let c = Criteria {
            subject: Some("Grüße\r\nA1 LOGOUT".into()),
            ..Default::default()
        };
        assert!(build(&c).is_err());
    }

    #[test]
    fn rejects_bad_dates() {
        for bad in [
            "2026-13-01",
            "26-01-01",
            "2026-01",
            "yesterday",
            "2026-01-32",
            "2026-01-01 OR ALL",
        ] {
            let c = Criteria {
                since: Some(bad.into()),
                ..Default::default()
            };
            assert!(build(&c).is_err(), "{bad}");
        }
    }

    #[test]
    fn uid_sets() {
        assert_eq!(uid_set(&[3, 1, 20]).unwrap(), "3,1,20");
        assert!(uid_set(&[]).is_err());
        assert!(uid_set(&[0]).is_err());
    }
}
