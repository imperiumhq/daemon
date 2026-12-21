use std::sync::Arc;

use russh::client::{self, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh_sftp::client::SftpSession;
use tokio::io::AsyncReadExt;

use super::{Found, STALLED, Source, Take, What, dial, in_time};
use crate::{Error, Result};

const PIECE: usize = 128 * 1024;
const MOST_QUESTIONS: usize = 5;

struct AnyHost;

impl client::Handler for AnyHost {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(true)
    }
}

pub struct Ssh {
    _connection: Handle<AnyHost>,
    files: SftpSession,
}

fn trouble(e: impl std::fmt::Display) -> Error {
    Error::Runtime(format!("the other host stopped: {e}"))
}

fn wrong() -> Error {
    Error::Invalid("the other host doesn't accept this username, password or key".into())
}

async fn with_key(connection: &mut Handle<AnyHost>, name: &str, text: &str) -> Result<bool> {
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
    connection: &mut Handle<AnyHost>,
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
        let stream = dial(&source.host, source.port, private).await?;
        let config = Arc::new(client::Config {
            inactivity_timeout: Some(STALLED * 2),
            ..Default::default()
        });
        in_time(async {
            let mut connection = client::connect_stream(config, stream, AnyHost)
                .await
                .map_err(trouble)?;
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
            Ok(Ssh {
                _connection: connection,
                files,
            })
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
