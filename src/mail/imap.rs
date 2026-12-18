//! IMAP access. One session is kept per instance and reused across tool calls;
//! it is checked with NOOP after sitting idle and replaced when anything fails.

use std::{
    fmt::Debug,
    sync::Arc,
    time::{Duration, Instant},
};

use async_imap::{
    imap_proto::{MailboxDatum, Response, Status},
    types::{Flag, Name, NameAttribute},
};
use futures::TryStreamExt;
use rustls::pki_types::ServerName;
use serde::Serialize;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::{Mutex, MutexGuard},
};
use tokio_rustls::TlsConnector;

use super::{
    MailError,
    query::{self, Criteria},
    render::{self, Summary},
};
use crate::config::{Config, ImapTls};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(45);
/// A session idle for longer than this is probed with NOOP before reuse.
const PROBE_AFTER: Duration = Duration::from_secs(20);
/// Largest message we are willing to load into memory.
pub const MAX_MESSAGE_BYTES: u32 = 30 * 1024 * 1024;

pub trait MailStream: AsyncRead + AsyncWrite + Unpin + Send + Debug {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Debug> MailStream for T {}

type Session = async_imap::Session<Box<dyn MailStream>>;

struct Live {
    session: Session,
    last_used: Instant,
    can_move: bool,
    can_uid_expunge: bool,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Folder {
    pub name: String,
    /// sent, drafts, trash, junk, archive, all, flagged or inbox, when known.
    pub role: Option<&'static str>,
    pub selectable: bool,
    pub messages: Option<u32>,
    pub unread: Option<u32>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct SearchPage {
    pub folder: String,
    pub uidvalidity: Option<u32>,
    /// Number of messages matching the search in this folder.
    pub total: usize,
    pub offset: usize,
    pub messages: Vec<Summary>,
}

#[derive(Debug, Clone)]
pub struct RawMessage {
    pub uidvalidity: Option<u32>,
    pub flags: Vec<String>,
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Special {
    Sent,
    Drafts,
    Trash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagChange {
    Seen(bool),
    Flagged(bool),
}

pub struct Imap {
    cfg: Arc<Config>,
    live: Mutex<Option<Live>>,
}

fn encode_name(name: &str) -> String {
    utf7_imap::encode_utf7_imap(name.to_string())
}

fn decode_name(name: &str) -> String {
    utf7_imap::decode_utf7_imap(name.to_string())
}

fn role_of(name: &Name) -> Option<&'static str> {
    for attr in name.attributes() {
        let role = match attr {
            NameAttribute::Sent => "sent",
            NameAttribute::Drafts => "drafts",
            NameAttribute::Trash => "trash",
            NameAttribute::Junk => "junk",
            NameAttribute::Archive => "archive",
            NameAttribute::All => "all",
            NameAttribute::Flagged => "flagged",
            _ => continue,
        };
        return Some(role);
    }
    name.name().eq_ignore_ascii_case("INBOX").then_some("inbox")
}

/// Names commonly used when the server does not announce SPECIAL-USE.
fn fallback_names(kind: Special) -> &'static [&'static str] {
    match kind {
        Special::Sent => &[
            "Sent",
            "Sent Items",
            "Sent Messages",
            "Gesendet",
            "Gesendete Objekte",
            "Gesendete Elemente",
        ],
        Special::Drafts => &["Drafts", "Draft", "Entwürfe"],
        Special::Trash => &[
            "Trash",
            "Deleted Items",
            "Deleted Messages",
            "Papierkorb",
            "Gelöschte Elemente",
            "Gelöschte Objekte",
        ],
    }
}

fn flag_name(flag: &Flag<'_>) -> Option<String> {
    Some(match flag {
        Flag::Seen => "seen".into(),
        Flag::Answered => "answered".into(),
        Flag::Flagged => "flagged".into(),
        Flag::Deleted => "deleted".into(),
        Flag::Draft => "draft".into(),
        Flag::Custom(c) => c.to_string(),
        _ => return None,
    })
}

impl Imap {
    pub fn new(cfg: Arc<Config>) -> Self {
        Self {
            cfg,
            live: Mutex::new(None),
        }
    }

    async fn connect(&self) -> Result<Live, MailError> {
        let host = self.cfg.imap_host.as_str();
        let tcp = TcpStream::connect((host, self.cfg.imap_port)).await?;
        tcp.set_nodelay(true).ok();

        let stream: Box<dyn MailStream> = match self.cfg.imap_tls {
            ImapTls::Tls => {
                let mut roots = rustls::RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let tls =
                    rustls::ClientConfig::builder_with_provider(Arc::new(crate::crypto_provider()))
                        .with_safe_default_protocol_versions()
                        .map_err(|e| MailError::Protocol(e.to_string()))?
                        .with_root_certificates(roots)
                        .with_no_client_auth();
                let name = ServerName::try_from(host.to_string())
                    .map_err(|_| MailError::Invalid(format!("invalid IMAP host {host:?}")))?;
                Box::new(TlsConnector::from(Arc::new(tls)).connect(name, tcp).await?)
            }
            ImapTls::None => Box::new(tcp),
        };

        let mut client = async_imap::Client::new(stream);
        client.read_response().await?.ok_or_else(|| {
            MailError::Protocol("server closed the connection before greeting".into())
        })?;
        let mut session = client
            .login(&self.cfg.mail_user, &self.cfg.mail_password)
            .await
            .map_err(|(e, _)| match e {
                async_imap::error::Error::No(_) | async_imap::error::Error::Bad(_) => {
                    MailError::Login
                }
                other => other.into(),
            })?;
        let caps = session.capabilities().await?;
        tracing::info!(host, "IMAP session opened");
        Ok(Live {
            can_move: caps.has_str("MOVE"),
            can_uid_expunge: caps.has_str("UIDPLUS"),
            session,
            last_used: Instant::now(),
        })
    }

    /// Lock the shared session, (re)connecting if needed.
    async fn acquire(&self) -> Result<MutexGuard<'_, Option<Live>>, MailError> {
        let mut guard = self.live.lock().await;
        if let Some(live) = guard.as_mut()
            && live.last_used.elapsed() > PROBE_AFTER
        {
            let alive = tokio::time::timeout(Duration::from_secs(5), live.session.noop())
                .await
                .is_ok_and(|r| r.is_ok());
            if !alive {
                tracing::info!("IMAP session went stale, reconnecting");
                *guard = None;
            }
        }
        if guard.is_none() {
            let live = tokio::time::timeout(CONNECT_TIMEOUT, self.connect())
                .await
                .map_err(|_| MailError::Timeout)??;
            *guard = Some(live);
        }
        Ok(guard)
    }
}

/// Run `$body` with `$live: &mut Live` under the session lock and a timeout.
/// Any failure drops the session so the next call starts from a clean state.
macro_rules! with_session {
    ($self:ident, |$live:ident| $body:expr) => {{
        let mut guard = $self.acquire().await?;
        let result = {
            let $live = guard.as_mut().expect("acquire returns a live session");
            match tokio::time::timeout(COMMAND_TIMEOUT, async { $body }).await {
                Ok(r) => r,
                Err(_) => Err(MailError::Timeout),
            }
        };
        match &result {
            Ok(_) => {
                if let Some(live) = guard.as_mut() {
                    live.last_used = Instant::now();
                }
            }
            // A rejected command leaves the connection usable.
            Err(MailError::Invalid(_)) | Err(MailError::NotFound(_)) => {}
            Err(_) => *guard = None,
        }
        result
    }};
}

async fn list_names(session: &mut Session) -> Result<Vec<Name>, MailError> {
    let names: Vec<Name> = session
        .list(Some(""), Some("*"))
        .await?
        .try_collect()
        .await?;
    Ok(names)
}

async fn open(
    session: &mut Session,
    folder: &str,
    writable: bool,
) -> Result<Option<u32>, MailError> {
    let encoded = encode_name(folder);
    let result = if writable {
        session.select(&encoded).await
    } else {
        session.examine(&encoded).await
    };
    match result {
        Ok(mailbox) => Ok(mailbox.uid_validity),
        Err(async_imap::error::Error::No(msg)) => {
            Err(MailError::NotFound(format!("folder {folder:?}: {msg}")))
        }
        Err(e) => Err(e.into()),
    }
}

/// `UID SEARCH`, sending non-ASCII text as synchronizing literals (see
/// [`query::build`]), which every IMAP4rev1 server understands.
async fn uid_search(session: &mut Session, chunks: &[String]) -> Result<Vec<u32>, MailError> {
    if let [only] = chunks {
        return Ok(session.uid_search(only).await?.into_iter().collect());
    }
    let closed = || MailError::Protocol("connection closed during search".into());
    let id = session
        .run_command(format!("UID SEARCH {}", chunks[0]))
        .await?;
    for chunk in &chunks[1..] {
        loop {
            let response = session.read_response().await?.ok_or_else(closed)?;
            match response.parsed() {
                Response::Continue { .. } => break,
                Response::Done { tag, outcome, .. } if *tag == id => {
                    return Err(MailError::Protocol(format!(
                        "search rejected: {}",
                        outcome.information.as_deref().unwrap_or("no reason given")
                    )));
                }
                _ => {}
            }
        }
        session.run_command_untagged(chunk).await?;
    }
    let mut uids = Vec::new();
    loop {
        let response = session.read_response().await?.ok_or_else(closed)?;
        match response.parsed() {
            Response::MailboxData(MailboxDatum::Search(found)) => {
                uids.extend(found.iter().copied())
            }
            Response::Done {
                tag,
                status,
                outcome,
            } if *tag == id => {
                if !matches!(status, Status::Ok) {
                    return Err(MailError::Protocol(format!(
                        "search failed: {}",
                        outcome.information.as_deref().unwrap_or("no reason given")
                    )));
                }
                return Ok(uids);
            }
            _ => {}
        }
    }
}

async fn resolve_special(
    cfg: &Config,
    session: &mut Session,
    kind: Special,
) -> Result<String, MailError> {
    let configured = match kind {
        Special::Sent => &cfg.sent_folder,
        Special::Drafts => &cfg.drafts_folder,
        Special::Trash => &cfg.trash_folder,
    };
    if let Some(name) = configured {
        return Ok(name.clone());
    }
    let wanted = match kind {
        Special::Sent => "sent",
        Special::Drafts => "drafts",
        Special::Trash => "trash",
    };
    let names = list_names(session).await?;
    if let Some(n) = names.iter().find(|n| role_of(n) == Some(wanted)) {
        return Ok(decode_name(n.name()));
    }
    let decoded: Vec<String> = names.iter().map(|n| decode_name(n.name())).collect();
    for candidate in fallback_names(kind) {
        // Also match below a namespace prefix such as "INBOX.Sent".
        if let Some(found) = decoded.iter().find(|d| {
            d.eq_ignore_ascii_case(candidate)
                || d.rsplit(['.', '/'])
                    .next()
                    .is_some_and(|leaf| leaf.eq_ignore_ascii_case(candidate))
        }) {
            return Ok(found.clone());
        }
    }
    Err(MailError::NotFound(format!(
        "no {wanted} folder found; set the {}_FOLDER environment variable",
        wanted.to_ascii_uppercase()
    )))
}

impl Imap {
    pub async fn list_folders(&self) -> Result<Vec<Folder>, MailError> {
        with_session!(self, |live| {
            let names = list_names(&mut live.session).await?;
            let mut folders = Vec::with_capacity(names.len());
            for name in &names {
                let selectable = !name
                    .attributes()
                    .iter()
                    .any(|a| matches!(a, NameAttribute::NoSelect));
                let (messages, unread) = if selectable {
                    match live.session.status(name.name(), "(MESSAGES UNSEEN)").await {
                        Ok(m) => (Some(m.exists), m.unseen),
                        Err(async_imap::error::Error::No(_)) => (None, None),
                        Err(e) => return Err(e.into()),
                    }
                } else {
                    (None, None)
                };
                folders.push(Folder {
                    name: decode_name(name.name()),
                    role: role_of(name),
                    selectable,
                    messages,
                    unread,
                });
            }
            folders.sort_by(|a, b| {
                (a.role != Some("inbox"), a.name.to_lowercase())
                    .cmp(&(b.role != Some("inbox"), b.name.to_lowercase()))
            });
            Ok(folders)
        })
    }

    pub async fn search(
        &self,
        folder: &str,
        criteria: &Criteria,
        offset: usize,
        limit: usize,
    ) -> Result<SearchPage, MailError> {
        let search = query::build(criteria)?;
        with_session!(self, |live| {
            let uidvalidity = open(&mut live.session, folder, false).await?;
            let mut uids = uid_search(&mut live.session, &search).await?;
            // UIDs grow with arrival order, so this is newest first.
            uids.sort_unstable_by(|a, b| b.cmp(a));
            let total = uids.len();
            let page: Vec<u32> = uids.into_iter().skip(offset).take(limit).collect();

            let mut messages = Vec::with_capacity(page.len());
            if !page.is_empty() {
                let fetches: Vec<_> = live
                    .session
                    .uid_fetch(
                        query::uid_set(&page)?,
                        "(UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER])",
                    )
                    .await?
                    .try_collect()
                    .await?;
                for f in &fetches {
                    let Some(uid) = f.uid else { continue };
                    messages.push(render::summarize(
                        uid,
                        f.header().unwrap_or_default(),
                        f.flags().filter_map(|fl| flag_name(&fl)).collect(),
                        f.size,
                        f.internal_date().map(|d| d.to_rfc3339()),
                    ));
                }
                messages.sort_by_key(|m| std::cmp::Reverse(m.uid));
            }
            Ok(SearchPage {
                folder: folder.to_string(),
                uidvalidity,
                total,
                offset,
                messages,
            })
        })
    }

    /// Fetch a whole message without marking it as read.
    pub async fn fetch_raw(&self, folder: &str, uid: u32) -> Result<RawMessage, MailError> {
        let set = query::uid_set(&[uid])?;
        with_session!(self, |live| {
            let uidvalidity = open(&mut live.session, folder, false).await?;
            let not_found =
                || MailError::NotFound(format!("no message with uid {uid} in {folder:?}"));

            let sizes: Vec<_> = live
                .session
                .uid_fetch(&set, "(UID RFC822.SIZE)")
                .await?
                .try_collect()
                .await?;
            let size = sizes
                .iter()
                .find(|f| f.uid == Some(uid))
                .ok_or_else(not_found)?
                .size
                .unwrap_or(0);
            if size > MAX_MESSAGE_BYTES {
                return Err(MailError::Invalid(format!(
                    "message is {size} bytes, larger than the {MAX_MESSAGE_BYTES} byte limit"
                )));
            }

            let fetches: Vec<_> = live
                .session
                .uid_fetch(&set, "(UID FLAGS BODY.PEEK[])")
                .await?
                .try_collect()
                .await?;
            let f = fetches
                .iter()
                .find(|f| f.uid == Some(uid))
                .ok_or_else(not_found)?;
            Ok(RawMessage {
                uidvalidity,
                flags: f.flags().filter_map(|fl| flag_name(&fl)).collect(),
                raw: f.body().ok_or_else(not_found)?.to_vec(),
            })
        })
    }

    pub async fn set_flags(
        &self,
        folder: &str,
        uids: &[u32],
        changes: &[FlagChange],
    ) -> Result<(), MailError> {
        let set = query::uid_set(uids)?;
        with_session!(self, |live| {
            open(&mut live.session, folder, true).await?;
            for change in changes {
                let (on, flag) = match change {
                    FlagChange::Seen(on) => (*on, "\\Seen"),
                    FlagChange::Flagged(on) => (*on, "\\Flagged"),
                };
                let op = if on { "+" } else { "-" };
                live.session
                    .uid_store(&set, format!("{op}FLAGS.SILENT ({flag})"))
                    .await?
                    .try_collect::<Vec<_>>()
                    .await?;
            }
            Ok(())
        })
    }

    pub async fn move_messages(
        &self,
        folder: &str,
        uids: &[u32],
        destination: &str,
    ) -> Result<(), MailError> {
        let set = query::uid_set(uids)?;
        with_session!(self, |live| {
            move_in_session(live, folder, &set, destination).await
        })
    }

    /// Move messages to the trash folder. Nothing is expunged permanently.
    pub async fn trash(&self, folder: &str, uids: &[u32]) -> Result<String, MailError> {
        let set = query::uid_set(uids)?;
        let cfg = self.cfg.clone();
        with_session!(self, |live| {
            let trash = resolve_special(&cfg, &mut live.session, Special::Trash).await?;
            if trash.eq_ignore_ascii_case(folder) {
                return Err(MailError::Invalid(
                    "messages are already in the trash; this server never deletes permanently"
                        .into(),
                ));
            }
            move_in_session(live, folder, &set, &trash).await?;
            Ok(trash)
        })
    }

    /// Store a message in a special folder. Returns the folder name used.
    pub async fn append(&self, kind: Special, message: &[u8]) -> Result<String, MailError> {
        let cfg = self.cfg.clone();
        with_session!(self, |live| {
            let folder = resolve_special(&cfg, &mut live.session, kind).await?;
            let flags = match kind {
                Special::Drafts => "(\\Draft \\Seen)",
                _ => "(\\Seen)",
            };
            live.session
                .append(encode_name(&folder), Some(flags), None, message)
                .await?;
            Ok(folder)
        })
    }

    pub async fn mark_answered(&self, folder: &str, uid: u32) -> Result<(), MailError> {
        let set = query::uid_set(&[uid])?;
        with_session!(self, |live| {
            open(&mut live.session, folder, true).await?;
            live.session
                .uid_store(&set, "+FLAGS.SILENT (\\Answered)")
                .await?
                .try_collect::<Vec<_>>()
                .await?;
            Ok(())
        })
    }
}

async fn move_in_session(
    live: &mut Live,
    folder: &str,
    set: &str,
    destination: &str,
) -> Result<(), MailError> {
    open(&mut live.session, folder, true).await?;
    let dest = encode_name(destination);
    let no_dest =
        |msg: String| MailError::NotFound(format!("cannot move to {destination:?}: {msg}"));

    if live.can_move {
        return match live.session.uid_mv(set, &dest).await {
            Ok(()) => Ok(()),
            Err(async_imap::error::Error::No(msg)) => Err(no_dest(msg)),
            Err(e) => Err(e.into()),
        };
    }
    match live.session.uid_copy(set, &dest).await {
        Ok(()) => {}
        Err(async_imap::error::Error::No(msg)) => return Err(no_dest(msg)),
        Err(e) => return Err(e.into()),
    }
    live.session
        .uid_store(set, "+FLAGS.SILENT (\\Deleted)")
        .await?
        .try_collect::<Vec<_>>()
        .await?;
    if live.can_uid_expunge {
        // UID EXPUNGE only removes the copied originals, not other deleted mail.
        live.session
            .uid_expunge(set)
            .await?
            .try_collect::<Vec<_>>()
            .await?;
    }
    Ok(())
}
