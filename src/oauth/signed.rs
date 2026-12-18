//! Stateless, HMAC-signed artifacts: client ids, authorization requests,
//! authorization codes, access tokens and refresh tokens.
//!
//! Format: `base64url(json) "." base64url(hmac_sha256(key, json))`.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SignedError {
    #[error("malformed token")]
    Malformed,
    #[error("bad signature")]
    BadSignature,
    #[error("wrong token type")]
    WrongType,
    #[error("token expired")]
    Expired,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Every signed payload names its type and expiry so one kind of artifact can
/// never be replayed as another.
pub trait Claims: Serialize + DeserializeOwned {
    const TYP: &'static str;
    /// Expiry as unix seconds; `None` means it does not expire.
    fn exp(&self) -> Option<u64>;
}

#[derive(Serialize, Deserialize)]
struct Envelope<T> {
    typ: String,
    #[serde(flatten)]
    claims: T,
}

fn mac(key: &[u8], data: &[u8]) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(data);
    m
}

pub fn sign<T: Claims>(key: &[u8], claims: &T) -> String {
    let json = serde_json::to_vec(&Envelope {
        typ: T::TYP.to_string(),
        claims,
    })
    .expect("claims serialize");
    let sig = mac(key, &json).finalize().into_bytes();
    format!("{}.{}", B64.encode(&json), B64.encode(sig))
}

pub fn verify<T: Claims>(key: &[u8], token: &str) -> Result<T, SignedError> {
    let (body, sig) = token.split_once('.').ok_or(SignedError::Malformed)?;
    let json = B64.decode(body).map_err(|_| SignedError::Malformed)?;
    let sig = B64.decode(sig).map_err(|_| SignedError::Malformed)?;
    // Constant-time comparison.
    mac(key, &json)
        .verify_slice(&sig)
        .map_err(|_| SignedError::BadSignature)?;
    let env: Envelope<T> = serde_json::from_slice(&json).map_err(|_| SignedError::Malformed)?;
    if env.typ != T::TYP {
        return Err(SignedError::WrongType);
    }
    if let Some(exp) = env.claims.exp()
        && now() >= exp
    {
        return Err(SignedError::Expired);
    }
    Ok(env.claims)
}

/// A dynamically registered client. The client id *is* this signed blob.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ClientClaims {
    pub redirect_uris: Vec<String>,
    pub name: Option<String>,
    pub iat: u64,
}
impl Claims for ClientClaims {
    const TYP: &'static str = "client";
    fn exp(&self) -> Option<u64> {
        None
    }
}

/// A validated authorization request, carried through the login form.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AuthRequestClaims {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state: Option<String>,
    pub exp: u64,
}
impl Claims for AuthRequestClaims {
    const TYP: &'static str = "authreq";
    fn exp(&self) -> Option<u64> {
        Some(self.exp)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CodeClaims {
    pub jti: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub exp: u64,
}
impl Claims for CodeClaims {
    const TYP: &'static str = "code";
    fn exp(&self) -> Option<u64> {
        Some(self.exp)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AccessClaims {
    pub aud: String,
    pub generation: u64,
    pub exp: u64,
}
impl Claims for AccessClaims {
    const TYP: &'static str = "access";
    fn exp(&self) -> Option<u64> {
        Some(self.exp)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RefreshClaims {
    pub aud: String,
    pub generation: u64,
    pub client_id: String,
    pub exp: u64,
}
impl Claims for RefreshClaims {
    const TYP: &'static str = "refresh";
    fn exp(&self) -> Option<u64> {
        Some(self.exp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn access(exp: u64) -> AccessClaims {
        AccessClaims {
            aud: "https://x/mcp".into(),
            generation: 1,
            exp,
        }
    }

    #[test]
    fn round_trip() {
        let t = sign(KEY, &access(now() + 60));
        let c: AccessClaims = verify(KEY, &t).unwrap();
        assert_eq!(c.aud, "https://x/mcp");
    }

    #[test]
    fn rejects_expired() {
        let t = sign(KEY, &access(now() - 1));
        assert_eq!(
            verify::<AccessClaims>(KEY, &t).unwrap_err(),
            SignedError::Expired
        );
    }

    #[test]
    fn rejects_wrong_key_and_tampering() {
        let t = sign(KEY, &access(now() + 60));
        assert_eq!(
            verify::<AccessClaims>(b"another-key-another-key-another-key", &t).unwrap_err(),
            SignedError::BadSignature
        );
        let (body, sig) = t.split_once('.').unwrap();
        let mut json = B64.decode(body).unwrap();
        let pos = json.iter().position(|b| *b == b'1').unwrap();
        json[pos] = b'2';
        let forged = format!("{}.{}", B64.encode(json), sig);
        assert_eq!(
            verify::<AccessClaims>(KEY, &forged).unwrap_err(),
            SignedError::BadSignature
        );
        assert_eq!(
            verify::<AccessClaims>(KEY, "nonsense").unwrap_err(),
            SignedError::Malformed
        );
    }

    #[test]
    fn rejects_type_confusion() {
        // A refresh token must not be accepted as an access token.
        let t = sign(
            KEY,
            &RefreshClaims {
                aud: "https://x/mcp".into(),
                generation: 1,
                client_id: "c".into(),
                exp: now() + 60,
            },
        );
        assert_eq!(
            verify::<AccessClaims>(KEY, &t).unwrap_err(),
            SignedError::WrongType
        );
    }
}
