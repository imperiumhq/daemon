use std::collections::HashMap;
use std::io::Read;
use std::sync::{Arc, LazyLock, Mutex};

use axum::body::Bytes;
use axum::extract::multipart::Field;
use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::http::{HeaderMap, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::api::{Api, Reply, Shared};
use crate::model::ServerSpec;
use crate::tokens::{Claims, Kind};
use crate::{Error, Result};

const TOKEN_SECS: u64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Stage {
    Waiting,
    Receiving,
    Done,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
struct Incoming {
    stage: Stage,
    bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip)]
    spec: ServerSpec,
}

static INCOMING: LazyLock<Mutex<HashMap<Uuid, Incoming>>> = LazyLock::new(Default::default);

fn incoming<T>(work: impl FnOnce(&mut HashMap<Uuid, Incoming>) -> T) -> T {
    work(&mut INCOMING.lock().unwrap_or_else(|e| e.into_inner()))
}

pub fn receiving() -> bool {
    incoming(|all| all.values().any(|i| i.stage == Stage::Receiving))
}

pub fn routes() -> Router<Arc<Api>> {
    Router::new()
        .route("/api/wings/receive/token", post(mint))
        .route("/api/wings/receive/{uuid}", get(status))
}

pub fn public() -> Router<Arc<Api>> {
    Router::new().route(
        "/api/wings/receive",
        post(receive).layer(DefaultBodyLimit::disable()),
    )
}

#[derive(Deserialize)]
struct Mint {
    spec: ServerSpec,
}

async fn mint(State(api): Shared, Json(body): Json<Mint>) -> Reply<Json<Value>> {
    let spec = body.spec;
    spec.validate().map_err(Error::Invalid)?;
    if api.manager.get(spec.uuid).is_ok() {
        return Err(Error::Conflict(format!(
            "server {} is already on this node",
            spec.uuid
        )));
    }
    free_volume(&api, spec.uuid)?;
    let now = crate::crash::now();
    let claims = Claims {
        kind: Kind::WingsTransfer,
        server: spec.uuid,
        exp: now + TOKEN_SECS,
        id: Uuid::new_v4(),
        user: None,
        permissions: Vec::new(),
        file: None,
        backup: None,
    };
    let token = api.signer.sign(&claims)?;
    incoming(|all| {
        if all
            .get(&spec.uuid)
            .is_some_and(|i| i.stage == Stage::Receiving)
        {
            return Err(Error::Conflict(
                "this server is being received already".into(),
            ));
        }
        all.insert(
            spec.uuid,
            Incoming {
                stage: Stage::Waiting,
                bytes: 0,
                error: None,
                spec,
            },
        );
        Ok(())
    })?;
    Ok(Json(json!({"token": token, "expires_at": claims.exp})))
}

fn free_volume(api: &Api, uuid: Uuid) -> Result<()> {
    let volume = api.manager.store.volume(uuid);
    let used = std::fs::read_dir(&volume).is_ok_and(|mut entries| entries.next().is_some());
    if used {
        return Err(Error::Conflict(format!(
            "{} holds files already. Move them away first",
            volume.display()
        )));
    }
    Ok(())
}

async fn status(State(api): Shared, Path(uuid): Path<Uuid>) -> Json<Value> {
    let known = incoming(|all| all.get(&uuid).cloned());
    Json(match known {
        Some(i) => json!(i),
        None if api.manager.get(uuid).is_ok() => json!({"stage": "done"}),
        None => {
            json!({"stage": "failed", "error": "The new node restarted while the server was on its way."})
        }
    })
}

struct Chunks {
    from: mpsc::Receiver<Bytes>,
    now: Bytes,
}

impl Read for Chunks {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.now.is_empty() {
            match self.from.blocking_recv() {
                Some(next) => self.now = next,
                None => return Ok(0),
            }
        }
        let n = out.len().min(self.now.len());
        out[..n].copy_from_slice(&self.now.split_to(n));
        Ok(n)
    }
}

async fn unpack_field(
    mut field: Field<'_>,
    uuid: Uuid,
    volume: std::path::PathBuf,
) -> Result<String> {
    let (tx, from) = mpsc::channel::<Bytes>(32);
    let work = tokio::task::spawn_blocking(move || {
        let mut chunks = Chunks {
            from,
            now: Bytes::new(),
        };
        let done = crate::pack::unpack_from(MultiGzDecoder::new(&mut chunks), &volume);
        if done.is_ok() {
            std::io::copy(&mut chunks, &mut std::io::sink())?;
            crate::within::settle_on_disk(&volume)?;
        }
        done
    });
    let mut hash = Sha256::new();
    let mut cut = None;
    loop {
        match field.chunk().await {
            Ok(Some(bytes)) => {
                hash.update(&bytes);
                let n = bytes.len() as u64;
                incoming(|all| {
                    if let Some(i) = all.get_mut(&uuid) {
                        i.bytes += n;
                    }
                });
                if tx.send(bytes).await.is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                cut = Some(e.to_string());
                break;
            }
        }
    }
    drop(tx);
    let done = work.await.map_err(|e| Error::Runtime(e.to_string()))?;
    if let Some(why) = cut {
        return Err(Error::Runtime(format!(
            "the old machine stopped sending: {why}"
        )));
    }
    done?;
    Ok(hex::encode(hash.finalize()))
}

async fn take(api: &Arc<Api>, uuid: Uuid, mut form: Multipart) -> Result<()> {
    let volume = api.manager.store.volume(uuid);
    let mut have = None;
    let mut fits = false;
    loop {
        let field = form
            .next_field()
            .await
            .map_err(|e| Error::Runtime(format!("the old machine stopped sending: {e}")))?;
        let Some(field) = field else { break };
        match field.name() {
            Some("archive") if have.is_none() => {
                have = Some(unpack_field(field, uuid, volume.clone()).await?);
            }
            Some("checksum") => {
                let want = field
                    .text()
                    .await
                    .map_err(|e| Error::Runtime(e.to_string()))?;
                fits = have
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(want.trim()));
                if !fits {
                    return Err(Error::Invalid(
                        "the files arrived damaged (sha256 mismatch)".into(),
                    ));
                }
            }
            _ => {}
        }
    }
    if !fits {
        return Err(Error::Invalid(
            "the old machine sent no files or no checksum".into(),
        ));
    }
    Ok(())
}

async fn receive(State(api): Shared, headers: HeaderMap, form: Multipart) -> Reply<Json<Value>> {
    let now = crate::crash::now();
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| Error::Invalid("the token is missing".into()))?;
    let claims = api.signer.verify(token, now)?;
    if claims.kind != Kind::WingsTransfer {
        return Err(Error::Invalid("that token is for something else".into()));
    }
    let uuid = claims.server;
    if api.manager.get(uuid).is_ok() {
        return Err(Error::Conflict(format!(
            "server {uuid} is already on this node"
        )));
    }
    api.signer.spend(&claims, now)?;
    let spec = incoming(|all| match all.get_mut(&uuid) {
        Some(i) if i.stage == Stage::Waiting => {
            i.stage = Stage::Receiving;
            Ok(i.spec.clone())
        }
        _ => Err(Error::Invalid("this server is not expected here".into())),
    })?;
    tokio::spawn(finish(Arc::clone(&api), uuid, spec, form))
        .await
        .map_err(|e| Error::Runtime(e.to_string()))
        .and_then(|r| r)?;
    Ok(Json(json!({"uuid": uuid})))
}

async fn finish(api: Arc<Api>, uuid: Uuid, spec: ServerSpec, form: Multipart) -> Result<()> {
    let ended = match take(&api, uuid, form).await {
        Ok(()) => api.manager.adopt(spec).map(|_| ()),
        Err(e) => Err(e),
    };
    if ended.is_err() && api.manager.get(uuid).is_err() {
        let _ = crate::within::remove_folder(&api.manager.store.volume(uuid));
    }
    incoming(|all| {
        if let Some(i) = all.get_mut(&uuid) {
            i.stage = if ended.is_ok() {
                Stage::Done
            } else {
                Stage::Failed
            };
            i.error = ended.as_ref().err().map(|e| e.to_string());
        }
    });
    ended
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_read_as_one_stream() {
        let (tx, from) = mpsc::channel(4);
        for part in ["hel", "", "lo ", "there"] {
            tx.blocking_send(Bytes::from(part)).unwrap();
        }
        drop(tx);
        let mut text = String::new();
        Chunks {
            from,
            now: Bytes::new(),
        }
        .read_to_string(&mut text)
        .unwrap();
        assert_eq!(text, "hello there");
    }
}
