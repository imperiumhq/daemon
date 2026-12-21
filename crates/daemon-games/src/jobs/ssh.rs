use std::sync::{Arc, Mutex};

use russh::client::{self, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh_sftp::client::SftpSession;
use serde::Serialize;
use tokio::io::AsyncReadExt;

use super::{Found, STALLED, Source, Take, What, dial, in_time};
use crate::{Error, Result};

const PIECE: usize = 128 * 1024;
const MOST_QUESTIONS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostKey {
    pub fingerprint: String,
    pub kind: String,
}

struct KnownHost {
    wanted: Option<String>,
    shown: Arc<Mutex<Option<HostKey>>>,
}

impl client::Handler for KnownHost {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let key = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.key_data().clone(),
            PublicKeyOrCertificate::Certificate(certificate) => certificate.public_key().clone(),
        };
        let fingerprint = key.fingerprint(Default::default()).to_string();
        let known = self.wanted.as_ref() == Some(&fingerprint);
        *self.shown.lock().unwrap_or_else(|e| e.into_inner()) = Some(HostKey {
            fingerprint,
            kind: key.algorithm().to_string(),
        });
        Ok(known)
    }
}

pub enum Met {
    Known(Box<Ssh>),
    Unknown(HostKey),
}

pub struct Ssh {
    _connection: Handle<KnownHost>,
    files: SftpSession,
}

fn trouble(e: impl std::fmt::Display) -> Error {
    Error::Runtime(format!("the other host stopped: {e}"))
}

fn wrong() -> Error {
    Error::Invalid("the other host doesn't accept this username, password or key".into())
}

async fn with_key(connection: &mut Handle<KnownHost>, name: &str, text: &str) -> Result<bool> {
    let key = decode_secret_key(text, None).map_err(|_| {
        Error::Invalid("the private key can't be read. Keys with a password don't work here".into())
    })?;
    let hash = connection
        .best_supported_rsa_hash()
        .await
        .map_err(trouble)?
        .flatten();
    let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
    let answer = connection
        .authenticate_publickey(name, key)
        .await
        .map_err(trouble)?;
    Ok(answer.success())
}

async fn with_password(
    connection: &mut Handle<KnownHost>,
    name: &str,
    password: &str,
) -> Result<bool> {
    let answer = connection
        .authenticate_password(name, password)
        .await
        .map_err(trouble)?;
    if answer.success() {
        return Ok(true);
    }
    let mut asked = connection
        .authenticate_keyboard_interactive_start(name, None)
        .await
        .map_err(trouble)?;
    for _ in 0..MOST_QUESTIONS {
        let answers = match asked {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                vec![password.to_string(); prompts.len()]
            }
        };
        asked = connection
            .authenticate_keyboard_interactive_respond(answers)
            .await
            .map_err(trouble)?;
    }
    Ok(false)
}

impl Ssh {
    pub async fn open(source: &Source, private: bool) -> Result<Self> {
        match Self::meet(source, private).await? {
            Met::Known(ssh) => Ok(*ssh),
            Met::Unknown(key) if source.host_key.is_some() => Err(Error::Conflict(format!(
                "{} shows another key than before ({}), so nothing was sent to it",
                source.host, key.fingerprint
            ))),
            Met::Unknown(_) => Err(Error::Invalid(format!(
                "check the key of {} first",
                source.host
            ))),
        }
    }

    pub async fn meet(source: &Source, private: bool) -> Result<Met> {
        let stream = dial(&source.host, source.port, private).await?;
        let config = Arc::new(client::Config {
            inactivity_timeout: Some(STALLED * 2),
            ..Default::default()
        });
        in_time(async {
            let shown = Arc::new(Mutex::new(None));
            let host = KnownHost {
                wanted: source.host_key.clone(),
                shown: Arc::clone(&shown),
            };
            let mut connection = match client::connect_stream(config, stream, host).await {
                Ok(connection) => connection,
                Err(russh::Error::UnknownKey) => {
                    let key = shown.lock().unwrap_or_else(|e| e.into_inner()).take();
                    return key
                        .map(Met::Unknown)
                        .ok_or_else(|| trouble("it showed no key"));
                }
                Err(e) => return Err(trouble(e)),
            };
            let name = source.username.as_str();
            let known = match (&source.private_key, &source.password) {
                (Some(key), _) => with_key(&mut connection, name, key).await?,
                (None, Some(password)) => with_password(&mut connection, name, password).await?,
                (None, None) => false,
            };
            if !known {
                return Err(wrong());
            }
            let channel = connection.channel_open_session().await.map_err(trouble)?;
            channel
                .request_subsystem(true, "sftp")
                .await
                .map_err(trouble)?;
            let files = SftpSession::new(channel.into_stream())
                .await
                .map_err(|_| Error::Runtime("the other host has no SFTP".into()))?;
            Ok(Met::Known(Box::new(Ssh {
                _connection: connection,
                files,
            })))
        })
        .await
    }

    pub async fn list(&mut self, folder: &str) -> Result<Vec<Found>> {
        in_time(async {
            let entries = self
                .files
                .read_dir(folder)
                .await
                .map_err(|e| Error::Invalid(format!("{folder} can't be opened: {e}")))?;
            Ok(entries
                .filter_map(|entry| {
                    let kind = entry.file_type();
                    let kind = match (kind.is_dir(), kind.is_file()) {
                        (true, _) => What::Directory,
                        (_, true) => What::File,
                        _ => return None,
                    };
                    Some(Found {
                        name: entry.file_name(),
                        size: entry.metadata().len(),
                        kind,
                    })
                })
                .collect())
        })
        .await
    }

    pub async fn read(&mut self, file: &str, take: &mut Take<'_>) -> Result<()> {
        let mut open = in_time(async {
            self.files
                .open(file)
                .await
                .map_err(|e| trouble(format!("{file}: {e}")))
        })
        .await?;
        let mut piece = vec![0; PIECE];
        loop {
            let n = in_time(async { open.read(&mut piece).await.map_err(trouble) }).await?;
            if n == 0 {
                return Ok(());
            }
            take(&piece[..n])?;
        }
    }
}
