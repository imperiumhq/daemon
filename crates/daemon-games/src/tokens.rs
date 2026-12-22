use std::collections::HashMap;
use std::sync::{Mutex, PoisonError, RwLock};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{Error, Result};

pub const PREFIX: &str = "imp1";
pub const MAX_TTL: u64 = 24 * 3600;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Websocket,
    Download,
    BackupDownload,
    Upload,
    Transfer,
    WingsTransfer,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Claims {
    pub kind: Kind,
    pub server: Uuid,
    pub exp: u64,
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
}

impl Claims {
    pub fn can(&self, permission: &str) -> bool {
        self.permissions.iter().any(|p| {
            p == "*"
                || p == permission
                || p.strip_suffix(".*")
                    .is_some_and(|scope| permission.starts_with(&format!("{scope}.")))
        })
    }
}

pub struct Signer {
    key: RwLock<[u8; 32]>,
    used: Mutex<HashMap<Uuid, u64>>,
}

fn key_from(api_token: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"imperium signed tokens\0");
    hash.update(api_token.as_bytes());
    hash.finalize().into()
}

impl Signer {
    pub fn new(api_token: &str) -> Self {
        Signer {
            key: RwLock::new(key_from(api_token)),
            used: Mutex::new(HashMap::new()),
        }
    }

    pub fn change(&self, api_token: &str) {
        *self.key.write().unwrap_or_else(PoisonError::into_inner) = key_from(api_token);
    }

    fn keyed(&self, body: &str) -> Hmac<Sha256> {
        let key = *self.key.read().unwrap_or_else(PoisonError::into_inner);
        let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("hmac takes any key");
        mac.update(body.as_bytes());
        mac
    }

    fn mac(&self, body: &str) -> Vec<u8> {
        self.keyed(body).finalize().into_bytes().to_vec()
    }

    pub fn sign(&self, claims: &Claims) -> Result<String> {
        let body = format!(
            "{PREFIX}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?)
        );
        Ok(format!(
            "{body}.{}",
            URL_SAFE_NO_PAD.encode(self.mac(&body))
        ))
    }

    pub fn verify(&self, token: &str, now: u64) -> Result<Claims> {
        let bad = || Error::Invalid("that token isn't valid".into());
        let (body, sig) = token.rsplit_once('.').ok_or_else(bad)?;
        let (prefix, payload) = body.split_once('.').ok_or_else(bad)?;
        if prefix != PREFIX {
            return Err(bad());
        }
        let sig = URL_SAFE_NO_PAD.decode(sig).map_err(|_| bad())?;
        self.keyed(body).verify_slice(&sig).map_err(|_| bad())?;
        let claims: Claims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).map_err(|_| bad())?)
                .map_err(|_| bad())?;
        if claims.exp < now {
            return Err(Error::Invalid("that token has expired".into()));
        }
        Ok(claims)
    }

    pub fn spend(&self, claims: &Claims, now: u64) -> Result<()> {
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        used.retain(|_, exp| *exp >= now);
        if used.insert(claims.id, claims.exp).is_some() {
            return Err(Error::Invalid("that token was already used".into()));
        }
        Ok(())
    }
}

pub fn looks_signed(token: &str) -> bool {
    token.starts_with(&format!("{PREFIX}."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(exp: u64) -> Claims {
        Claims {
            kind: Kind::Websocket,
            server: Uuid::new_v4(),
            exp,
            id: Uuid::new_v4(),
            user: Some("steve".into()),
            permissions: vec!["control.*".into(), "websocket.connect".into()],
            file: None,
            backup: None,
        }
    }

    #[test]
    fn signed_tokens_round_trip_and_resist_tampering() {
        let signer = Signer::new("an api token that is long enough");
        let c = claims(1000);
        let token = signer.sign(&c).unwrap();
        assert!(looks_signed(&token));
        assert_eq!(signer.verify(&token, 999).unwrap(), c);
        assert!(signer.verify(&token, 1001).is_err());

        let other = Signer::new("a different api token entirely");
        assert!(other.verify(&token, 999).is_err());

        let (body, sig) = token.rsplit_once('.').unwrap();
        let mut forged = claims(1000);
        forged.permissions = vec!["*".into()];
        let forged_body = format!(
            "{PREFIX}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).unwrap())
        );
        assert_ne!(forged_body, body);
        assert!(signer.verify(&format!("{forged_body}.{sig}"), 999).is_err());
    }

    #[test]
    fn a_new_key_ends_every_older_token() {
        let signer = Signer::new("an api token that is long enough");
        let old = signer.sign(&claims(1000)).unwrap();
        signer.change("a different api token entirely");
        assert!(signer.verify(&old, 1).is_err());
        let new = signer.sign(&claims(1000)).unwrap();
        assert!(signer.verify(&new, 1).is_ok());
    }

    #[test]
    fn permissions_match_exactly_or_by_scope() {
        let c = claims(1);
        assert!(c.can("control.console"));
        assert!(c.can("control.start"));
        assert!(c.can("websocket.connect"));
        assert!(!c.can("file.read"));
        assert!(!c.can("controlx.start"));
    }

    #[test]
    fn single_use_tokens_spend_once() {
        let signer = Signer::new("an api token that is long enough");
        let c = claims(100);
        signer.spend(&c, 50).unwrap();
        assert!(signer.spend(&c, 60).is_err());
    }
}
