//! End-to-end test of every mail tool through the MCP endpoint, against a real
//! IMAP/SMTP server. Needs a GreenMail instance (see README, "Testing") and is
//! skipped unless TEST_MAIL=1.
//!
//! GreenMail users: owner@example.test / mailbox-secret and
//! friend@example.test / friend-secret, login by email address.

mod common;

use axum::Router;
use common::*;
use fun_with_imap::build_app;
use futures::TryStreamExt;
use serde_json::{Value, json};
use tokio::net::TcpStream;

type RawSession = async_imap::Session<TcpStream>;

async fn raw_session(user: &str, password: &str) -> RawSession {
    let tcp = TcpStream::connect(("127.0.0.1", 3143)).await.unwrap();
    let mut client = async_imap::Client::new(tcp);
    client.read_response().await.unwrap().unwrap();
    client
        .login(user, password)
        .await
        .map_err(|(e, _)| e)
        .unwrap()
}

/// Call a tool; returns (is_error, text blocks).
async fn call(router: &Router, token: &str, name: &str, args: Value) -> (bool, Vec<String>) {
    let r = send(
        router,
        rpc(
            Some(token),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}),
        ),
    )
    .await;
    assert_eq!(r.status(), 200, "{name}");
    let v = body_json(r).await;
    let result = &v["result"];
    assert!(result.is_object(), "{name}: {v}");
    let texts = result["content"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["text"].as_str().map(str::to_string))
        .collect();
    (result["isError"].as_bool().unwrap_or(false), texts)
}

async fn ok(router: &Router, token: &str, name: &str, args: Value) -> Value {
    let (is_error, texts) = call(router, token, name, args).await;
    assert!(!is_error, "{name} failed: {texts:?}");
    serde_json::from_str(&texts[0]).unwrap()
}

async fn err(router: &Router, token: &str, name: &str, args: Value) -> String {
    let (is_error, texts) = call(router, token, name, args).await;
    assert!(is_error, "{name} unexpectedly succeeded: {texts:?}");
    texts.join(" ")
}

fn uids(page: &Value) -> Vec<u64> {
    page["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["uid"].as_u64().unwrap())
        .collect()
}

#[tokio::test]
async fn mail_tools_end_to_end() {
    if std::env::var("TEST_MAIL").as_deref() != Ok("1") {
        eprintln!("skipping: set TEST_MAIL=1 with GreenMail running");
        return;
    }
    let run: String = format!("{:x}", std::process::id() as u64 * 7919 + common::unique());
    let subject = format!("Rechnung März {run}");

    // Seed the mailbox directly over IMAP.
    let mut seed = raw_session("owner@example.test", "mailbox-secret").await;
    for folder in ["Sent", "Drafts", "Trash", "Archiv &APw-ber"] {
        seed.create(folder).await.ok();
    }
    let incoming = format!(
        "From: =?UTF-8?Q?J=C3=BCrgen?= <friend@example.test>\r\n\
To: owner@example.test\r\n\
Subject: =?UTF-8?Q?Rechnung_M=C3=A4rz_{run}?=\r\n\
Date: Tue, 03 Mar 2026 09:15:00 +0100\r\n\
Message-ID: <in-{run}@example.test>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\
\r\n\
--b\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
Content-Transfer-Encoding: 8bit\r\n\
\r\n\
Hallo, anbei die Rechnung. Grüße\r\n\
--b\r\n\
Content-Type: text/csv; name=\"posten.csv\"\r\n\
Content-Disposition: attachment; filename=\"posten.csv\"\r\n\
\r\n\
a;b\r\n1;2\r\n\
--b--\r\n"
    );
    seed.append("INBOX", None, None, incoming.as_bytes())
        .await
        .unwrap();
    let other = format!("From: x@example.test\r\nSubject: Other {run}\r\n\r\nnothing\r\n");
    seed.append("INBOX", None, None, other.as_bytes())
        .await
        .unwrap();
    seed.logout().await.ok();

    let app = build_app(arc(config()));
    let router = &app.router;
    let token = app.oauth.issue_access_token();
    let t = token.as_str();

    // list_folders: UTF-7 names are decoded, INBOX comes first with counts.
    let folders = ok(router, t, "list_folders", json!({})).await;
    let folders = folders["folders"].as_array().unwrap();
    assert_eq!(folders[0]["name"], "INBOX");
    assert_eq!(folders[0]["role"], "inbox");
    assert!(folders[0]["messages"].as_u64().unwrap() >= 2);
    assert!(
        folders.iter().any(|f| f["name"] == "Archiv über"),
        "{folders:?}"
    );

    // search_messages: non-ASCII subject, decoded summary.
    let page = ok(router, t, "search_messages", json!({ "subject": subject })).await;
    assert_eq!(page["total"], 1, "{page}");
    let msg = &page["messages"][0];
    assert_eq!(msg["subject"], subject);
    assert_eq!(msg["from"][0], "Jürgen <friend@example.test>");
    let uid = msg["uid"].as_u64().unwrap();

    // Criteria combine; paging works.
    let page = ok(
        router,
        t,
        "search_messages",
        json!({ "text": run, "limit": 1 }),
    )
    .await;
    assert_eq!(page["total"], 2);
    assert_eq!(uids(&page).len(), 1);
    let page2 = ok(
        router,
        t,
        "search_messages",
        json!({ "text": run, "limit": 1, "offset": 1 }),
    )
    .await;
    assert_ne!(uids(&page), uids(&page2));
    let none = ok(
        router,
        t,
        "search_messages",
        json!({ "subject": subject, "from": "nobody" }),
    )
    .await;
    assert_eq!(none["total"], 0);

    // get_message: body and attachments, without marking as read.
    let got = ok(router, t, "get_message", json!({ "uid": uid })).await;
    assert!(
        got["message"]["body"]
            .as_str()
            .unwrap()
            .contains("anbei die Rechnung. Grüße")
    );
    assert_eq!(got["message"]["attachments"][0]["filename"], "posten.csv");
    assert_eq!(
        got["message"]["message_id"],
        format!("in-{run}@example.test")
    );
    let unread = ok(
        router,
        t,
        "search_messages",
        json!({ "subject": subject, "unread": true }),
    )
    .await;
    assert_eq!(unread["total"], 1, "reading must not mark as seen");

    // get_attachment
    let (is_error, texts) = call(
        router,
        t,
        "get_attachment",
        json!({ "uid": uid, "index": 0 }),
    )
    .await;
    assert!(!is_error);
    assert!(texts[0].contains("posten.csv"));
    assert_eq!(texts[1].replace("\r\n", "\n").trim(), "a;b\n1;2");
    let e = err(
        router,
        t,
        "get_attachment",
        json!({ "uid": uid, "index": 5 }),
    )
    .await;
    assert!(e.contains("no attachment"));

    // set_flags
    ok(
        router,
        t,
        "set_flags",
        json!({ "uids": [uid], "read": true, "flagged": true }),
    )
    .await;
    let flagged = ok(
        router,
        t,
        "search_messages",
        json!({ "subject": subject, "unread": false, "flagged": true }),
    )
    .await;
    assert_eq!(flagged["total"], 1);
    assert!(
        flagged["messages"][0]["flags"]
            .as_array()
            .unwrap()
            .contains(&json!("seen"))
    );
    ok(
        router,
        t,
        "set_flags",
        json!({ "uids": [uid], "flagged": false }),
    )
    .await;
    let flagged = ok(
        router,
        t,
        "search_messages",
        json!({ "subject": subject, "flagged": true }),
    )
    .await;
    assert_eq!(flagged["total"], 0);

    // create_draft as a reply: recipient, subject and threading are derived.
    let draft = ok(
        router,
        t,
        "create_draft",
        json!({ "body": "Danke, erhalten.", "reply_to_uid": uid }),
    )
    .await;
    assert_eq!(draft["stored_in"], "Drafts");
    assert_eq!(draft["to"][0], "friend@example.test");
    assert_eq!(draft["subject"], format!("Re: {subject}"));
    let drafts = ok(
        router,
        t,
        "search_messages",
        json!({ "folder": "Drafts", "text": run }),
    )
    .await;
    assert_eq!(drafts["total"], 1);
    let draft_uid = drafts["messages"][0]["uid"].as_u64().unwrap();
    let d = ok(
        router,
        t,
        "get_message",
        json!({ "folder": "Drafts", "uid": draft_uid }),
    )
    .await;
    assert_eq!(
        d["message"]["in_reply_to"][0],
        format!("in-{run}@example.test")
    );
    assert!(
        d["message"]["body"]
            .as_str()
            .unwrap()
            .contains("> Hallo, anbei die Rechnung.")
    );
    assert!(d["flags"].as_array().unwrap().contains(&json!("draft")));

    // send_message: delivered over SMTP, copied to Sent, original marked answered.
    let sent = ok(
        router,
        t,
        "send_message",
        json!({ "body": "Bezahlt. Grüße", "reply_to_uid": uid, "bcc": ["owner@example.test"], "quote_original": false }),
    )
    .await;
    assert_eq!(sent["stored_in"], "Sent");
    assert!(sent.get("warning").is_none(), "{sent}");
    let sent_copy = ok(
        router,
        t,
        "search_messages",
        json!({ "folder": "Sent", "text": run }),
    )
    .await;
    assert_eq!(sent_copy["total"], 1);
    // GreenMail only matches FROM against the whole address; real servers match substrings.
    let answered = ok(
        router,
        t,
        "search_messages",
        json!({ "subject": subject, "from": "friend@example.test" }),
    )
    .await;
    assert!(
        answered["messages"][0]["flags"]
            .as_array()
            .unwrap()
            .contains(&json!("answered"))
    );

    let mut friend = raw_session("friend@example.test", "friend-secret").await;
    friend.examine("INBOX").await.unwrap();
    let found = friend.search(format!("SUBJECT \"{run}\"")).await.unwrap();
    assert_eq!(found.len(), 1, "friend should have received the reply");
    let seq = found.into_iter().next().unwrap().to_string();
    let fetched: Vec<_> = friend
        .fetch(seq, "BODY.PEEK[]")
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    let raw = String::from_utf8_lossy(fetched[0].body().unwrap()).to_string();
    assert!(raw.contains("From: Owner <owner@example.test>"), "{raw}");
    assert!(
        raw.contains(&format!("In-Reply-To: <in-{run}@example.test>")),
        "{raw}"
    );
    assert!(
        !raw.to_lowercase().contains("bcc:"),
        "Bcc must not be disclosed: {raw}"
    );
    friend.logout().await.ok();

    // Validation failures surface as tool errors, not transport errors.
    let e = err(
        router,
        t,
        "send_message",
        json!({ "to": ["not an address"], "subject": "x", "body": "y" }),
    )
    .await;
    assert!(e.contains("invalid email address"), "{e}");
    let e = err(
        router,
        t,
        "send_message",
        json!({ "to": [], "subject": "x", "body": "y" }),
    )
    .await;
    assert!(e.contains("recipient"), "{e}");
    let e = err(
        router,
        t,
        "search_messages",
        json!({ "folder": "No Such Folder" }),
    )
    .await;
    assert!(e.contains("No Such Folder"), "{e}");
    let e = err(router, t, "get_message", json!({ "uid": 999_999 })).await;
    assert!(e.contains("999999"), "{e}");
    // The session survives those errors.
    ok(router, t, "list_folders", json!({})).await;

    // move_messages into a folder with a non-ASCII name.
    ok(
        router,
        t,
        "move_messages",
        json!({ "uids": [uid], "destination": "Archiv über" }),
    )
    .await;
    let inbox = ok(
        router,
        t,
        "search_messages",
        json!({ "subject": subject, "from": "friend@example.test" }),
    )
    .await;
    assert_eq!(inbox["total"], 0);
    let archived = ok(
        router,
        t,
        "search_messages",
        json!({ "folder": "Archiv über", "subject": subject }),
    )
    .await;
    assert_eq!(archived["total"], 1);
    let archived_uid = archived["messages"][0]["uid"].as_u64().unwrap();
    let e = err(
        router,
        t,
        "move_messages",
        json!({ "folder": "Archiv über", "uids": [archived_uid], "destination": "Nowhere" }),
    )
    .await;
    assert!(e.contains("Nowhere"), "{e}");

    // delete_messages moves to Trash and refuses to go further.
    let deleted = ok(
        router,
        t,
        "delete_messages",
        json!({ "folder": "Archiv über", "uids": [archived_uid] }),
    )
    .await;
    assert_eq!(deleted["trash_folder"], "Trash");
    let trashed = ok(
        router,
        t,
        "search_messages",
        json!({ "folder": "Trash", "subject": subject }),
    )
    .await;
    assert_eq!(trashed["total"], 1);
    let trash_uid = trashed["messages"][0]["uid"].as_u64().unwrap();
    let e = err(
        router,
        t,
        "delete_messages",
        json!({ "folder": "Trash", "uids": [trash_uid] }),
    )
    .await;
    assert!(e.contains("never deletes permanently"), "{e}");
}

#[tokio::test]
async fn sending_can_be_disabled_and_is_rate_limited() {
    if std::env::var("TEST_MAIL").as_deref() != Ok("1") {
        return;
    }
    let mut cfg = config();
    cfg.send_enabled = false;
    let app = build_app(arc(cfg));
    let token = app.oauth.issue_access_token();
    let args = json!({ "to": ["friend@example.test"], "subject": "limit", "body": "x" });
    let e = err(&app.router, &token, "send_message", args.clone()).await;
    assert!(e.contains("disabled"), "{e}");

    let mut cfg = config();
    cfg.send_rate_per_hour = 1;
    let app = build_app(arc(cfg));
    let token = app.oauth.issue_access_token();
    ok(&app.router, &token, "send_message", args.clone()).await;
    let e = err(&app.router, &token, "send_message", args).await;
    assert!(e.contains("limit"), "{e}");
}

#[tokio::test]
async fn wrong_mailbox_password_is_reported_cleanly() {
    if std::env::var("TEST_MAIL").as_deref() != Ok("1") {
        return;
    }
    let mut cfg = config();
    cfg.mail_password = "wrong".into();
    let app = build_app(arc(cfg));
    let token = app.oauth.issue_access_token();
    let e = err(&app.router, &token, "list_folders", json!({})).await;
    assert!(
        e.contains("rejected the configured mailbox credentials"),
        "{e}"
    );
    assert!(!e.contains("wrong"));
}
