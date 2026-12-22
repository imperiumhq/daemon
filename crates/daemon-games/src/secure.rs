pub mod cert;
pub mod door;
pub mod pair;
pub mod pin;
mod queue;
pub mod sign;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};

use axum::extract::{ConnectInfo, Query, Request, State};
use axum::http::header::CONNECTION;
use axum::http::{Extensions, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::info;

use self::cert::Identity;
use self::door::Peer;
use crate::api::{Api, Reply, Shared};
use crate::settings::write_private;
use crate::update::Phase;
use crate::{Error, Result};

pub const FEATURE: &str = "tls";
pub const IDENTITY: &str = "/api/identity";
const FROM_WINGS: &str = "/api/wings/receive";
pub const ONLY: &str = "ENCRYPTED_ONLY";
const PASSWORDS: &str = "SFTP_PASSWORDS_UNENCRYPTED";

#[derive(Debug, Clone, Default)]
pub struct Files {
    pub key: Option<PathBuf>,
    pub conf: Option<PathBuf>,
}

#[derive(Default)]
struct Inner {
    key: RwLock<String>,
    only: AtomicBool,
    passwords: AtomicBool,
    clock: AtomicI64,
    identity: OnceLock<Identity>,
    files: Files,
    changing: Mutex<()>,
}

#[derive(Clone, Default)]
pub struct Channel(Arc<Inner>);

impl From<&str> for Channel {
    fn from(key: &str) -> Self {
        Channel::with(key, Files::default(), "")
    }
}

pub fn flag(text: &str, name: &str) -> bool {
    text.lines()
        .filter_map(|line| line.trim().split_once('='))
        .filter(|(key, _)| key.trim() == name)
        .map(|(_, value)| value.trim() == "yes")
        .next_back()
        .unwrap_or(false)
}

pub fn with_flag(text: &str, name: &str, on: bool) -> String {
    let mut lines: Vec<&str> = text
        .lines()
        .filter(|line| {
            line.split_once('=')
                .is_none_or(|(key, _)| key.trim() != name)
        })
        .collect();
    let said = format!("{name}=yes");
    if on {
        lines.push(&said);
    }
    lines.join("\n") + "\n"
}

fn good_key(key: &str) -> bool {
    (32..=256).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Channel {
    fn with(key: &str, files: Files, conf: &str) -> Self {
        Channel(Arc::new(Inner {
            key: RwLock::new(key.to_string()),
            only: AtomicBool::new(flag(conf, ONLY)),
            passwords: AtomicBool::new(flag(conf, PASSWORDS)),
            files,
            ..Inner::default()
        }))
    }

    pub fn open(key: &str, files: Files) -> Result<Self> {
        let conf = match files.conf.as_deref().map(std::fs::read_to_string) {
            Some(Ok(text)) => text,
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => String::new(),
        };
        Ok(Channel::with(key, files, &conf))
    }

    pub fn key(&self) -> String {
        self.0
            .key
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn only(&self) -> bool {
        self.0.only.load(Ordering::Relaxed)
    }

    pub fn passwords_allowed(&self) -> bool {
        self.0.passwords.load(Ordering::Relaxed)
    }

    pub fn key_from(&self) -> &'static str {
        match self.0.files.key {
            Some(_) => "file",
            None => "environment",
        }
    }

    pub fn identity(&self) -> Option<&Identity> {
        self.0.identity.get()
    }

    pub fn show(&self, identity: Identity) {
        let _ = self.0.identity.set(identity);
    }

    pub fn now_ms(&self) -> i64 {
        machine_ms().saturating_add(self.0.clock.load(Ordering::Relaxed))
    }

    pub fn set_clock(&self, theirs: i64) {
        self.0
            .clock
            .store(theirs.saturating_sub(machine_ms()), Ordering::Relaxed);
    }

    fn mark(&self, name: &str, on: bool) -> Result<()> {
        let unpaired = || Error::Conflict("this node isn't paired with a panel".into());
        let conf = self.0.files.conf.as_deref().ok_or_else(unpaired)?;
        let text = match std::fs::read_to_string(conf) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(unpaired()),
            Err(e) => return Err(e.into()),
        };
        if flag(&text, name) != on {
            write_private(conf, &with_flag(&text, name, on))?;
        }
        Ok(())
    }

    pub fn close(&self, key: Option<&str>) -> Result<bool> {
        if key.is_some_and(|key| !good_key(key)) {
            return Err(Error::Invalid(
                "a node key is 32 to 256 letters, numbers, dashes or underscores".into(),
            ));
        }
        let _one = self
            .0
            .changing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.mark(ONLY, true)?;
        self.0.only.store(true, Ordering::Relaxed);
        let (Some(key), Some(file)) = (key, &self.0.files.key) else {
            return Ok(false);
        };
        write_private(file, key)?;
        *self.0.key.write().unwrap_or_else(PoisonError::into_inner) = key.to_string();
        Ok(true)
    }

    pub fn allow_passwords(&self, on: bool) -> Result<()> {
        let _one = self
            .0
            .changing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.mark(PASSWORDS, on)?;
        self.0.passwords.store(on, Ordering::Relaxed);
        Ok(())
    }
}

fn machine_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_millis()).ok())
        .unwrap_or(0)
}

fn private(extensions: &Extensions) -> bool {
    extensions
        .get::<ConnectInfo<Peer>>()
        .is_some_and(|ConnectInfo(peer)| peer.private())
}

#[derive(Clone)]
pub struct Known;

pub async fn guard(State(api): Shared, request: Request, next: Next) -> Response {
    let open = matches!(request.uri().path(), IDENTITY | FROM_WINGS);
    let mut response = match open || !api.token.only() || private(request.extensions()) {
        true => next.run(request).await,
        false => (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "this node only answers over an encrypted connection"})),
        )
            .into_response(),
    };
    if response.extensions().get::<Known>().is_none() {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

#[derive(Deserialize)]
struct Asked {
    nonce: String,
}

async fn identity(State(api): Shared, Query(asked): Query<Asked>) -> Response {
    let on_trial = api.updates.progress().state == Phase::Trial;
    let Some(identity) = api.token.identity().filter(|_| !on_trial) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "not available"})),
        )
            .into_response();
    };
    if !sign::good_nonce(&asked.nonce) {
        return Error::Invalid("nonce must be 64 hexadecimal characters".into()).into_response();
    }
    let proof = sign::identity(&api.token.key(), &asked.nonce, &identity.fingerprint);
    let mut said = json!({"certificate": identity.pem, "proof": proof});
    if let Some(vouch) = &identity.vouch {
        said["vouch"] = json!({"was": vouch.was, "signature": vouch.signature});
    }
    Json(said).into_response()
}

#[derive(Deserialize)]
struct NewKey {
    #[serde(default)]
    key: Option<String>,
}

fn only_private(extensions: &Extensions) -> Result<()> {
    if private(extensions) {
        return Ok(());
    }
    Err(Error::Conflict(
        "this can only be changed over an encrypted connection".into(),
    ))
}

async fn close(
    State(api): Shared,
    extensions: Extensions,
    Json(body): Json<NewKey>,
) -> Reply<Json<Value>> {
    only_private(&extensions)?;
    if api.transfers.running() {
        return Err(Error::Conflict(
            "a server is moving, so the key stays the same for now".into(),
        ));
    }
    let rotated = api.token.close(body.key.as_deref())?;
    if rotated {
        api.signer.change(&api.token.key());
        info!("the panel gave this node a new key");
    }
    Ok(Json(json!({"rotated": rotated})))
}

#[derive(Deserialize)]
struct Passwords {
    unencrypted: bool,
}

async fn passwords(
    State(api): Shared,
    extensions: Extensions,
    Json(body): Json<Passwords>,
) -> Reply<StatusCode> {
    only_private(&extensions)?;
    api.token.allow_passwords(body.unencrypted)?;
    info!(
        allowed = body.unencrypted,
        "sending SFTP passwords to the panel without encryption"
    );
    Ok(StatusCode::NO_CONTENT)
}

pub fn routes() -> Router<Arc<Api>> {
    Router::new()
        .route("/api/system/secure", post(close))
        .route("/api/system/sftp-passwords", put(passwords))
}

pub fn public() -> Router<Arc<Api>> {
    Router::new().route(IDENTITY, get(identity))
}

#[cfg(test)]
mod tests;
