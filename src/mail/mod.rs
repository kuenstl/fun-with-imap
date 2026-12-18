pub mod imap;
pub mod query;
pub mod render;
pub mod smtp;

#[derive(Debug, thiserror::Error)]
pub enum MailError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    NotFound(String),
    #[error("the mail server rejected the configured mailbox credentials")]
    Login,
    #[error("the mail server did not answer in time")]
    Timeout,
    #[error("sending is disabled on this server (SEND_ENABLED=false)")]
    SendDisabled,
    #[error("send limit of {0} messages per hour reached; try again later")]
    RateLimited(u32),
    #[error("mail protocol error: {0}")]
    Protocol(String),
    #[error("connection error: {0}")]
    Io(#[from] std::io::Error),
    #[error("IMAP error: {0}")]
    Imap(#[from] async_imap::error::Error),
    #[error("SMTP error: {0}")]
    Smtp(String),
}
