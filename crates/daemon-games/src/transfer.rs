use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use futures_util::{StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::warn;
use uuid::Uuid;

use crate::api::{Api, Reply, Shared};
use crate::model::{PowerAction, ServerSpec};
use crate::tokens::{Claims, Kind, MAX_TTL};
use crate::{Error, Result};

pub const MAX_SPEC: u32 = 4 * 1024 * 1024;
pub const MAX_ARCHIVE: u64 = 50 * 1024 * 1024 * 1024;
pub const SHA_HEADER: &str = "x-imperium-sha256";

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Stopping,
    Packing,
    Sending,
    Done,
    Failed,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Status {
    pub stage: Stage,
    pub target: String,
    pub bytes: u64,
    pub started_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Default)]
pub struct Transfers {
    status: Mutex<HashMap<Uuid, Status>>,
}

impl Transfers {
    pub fn get(&self, uuid: Uuid) -> Option<Status> {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&uuid)
            .cloned()
    }

    fn set(&self, uuid: Uuid, change: impl FnOnce(&mut Status)) {
        if let Some(s) = self
            .status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&uuid)
        {
            change(s);
        }
    }

    pub fn running(&self) -> bool {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|s| !matches!(s.stage, Stage::Done | Stage::Failed))
    }

    fn begin(&self, uuid: Uuid, target: &str) -> Result<()> {
        let mut all = self.status.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = all.get(&uuid)
            && !matches!(s.stage, Stage::Done | Stage::Failed)
        {
            return Err(Error::Conflict("a transfer is already running".into()));
        }
        all.insert(
            uuid,
            Status {
                stage: Stage::Stopping,
                target: target.to_string(),
                bytes: 0,
                started_at: crate::crash::now(),
                finished_at: None,
                error: None,
            },
        );
        Ok(())
    }
}

pub fn frame(spec: &ServerSpec) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(spec)?;
    if json.len() as u64 > MAX_SPEC as u64 {
        return Err(Error::Invalid("the server spec is too big to send".into()));
    }
    let mut out = (json.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&json);
    Ok(out)
}

#[derive(Deserialize)]
pub struct TokenBody {
    server: Uuid,
    #[serde(default)]
    ttl: Option<u64>,
}

pub async fn mint(State(api): Shared, Json(body): Json<TokenBody>) -> Reply<Json<Value>> {
    if api.manager.get(body.server).is_ok() {
        return Err(Error::Conflict(format!(
            "server {} is already on this node",
            body.server
        )));
    }
    let ttl = body.ttl.unwrap_or(3600);
    if ttl == 0 || ttl > MAX_TTL {
        return Err(Error::Invalid(format!(
            "ttl must be 1 to {MAX_TTL} seconds"
        )));
    }
    let claims = Claims {
        kind: Kind::Transfer,
        server: body.server,
        exp: crate::crash::now() + ttl,
        id: Uuid::new_v4(),
        user: None,
        permissions: Vec::new(),
        file: None,
        backup: None,
    };
    let token = api.signer.sign(&claims)?;
    Ok(Json(json!({"token": token, "expires_at": claims.exp})))
}

#[derive(Deserialize)]
pub struct SendBody {
    url: String,
    token: String,
    #[serde(default = "yes")]
    delete_after: bool,
}

fn yes() -> bool {
    true
}

pub async fn start(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<SendBody>,
) -> Reply<(StatusCode, Json<Value>)> {
    api.manager.get(uuid)?;
    let url = reqwest::Url::parse(&body.url)
        .map_err(|_| Error::Invalid(format!("{} isn't a url", body.url)))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Error::Invalid("the target must be http or https".into()));
    }
    api.transfers.begin(uuid, url.as_str())?;
    let shared = Arc::clone(&api);
    tokio::spawn(async move {
        let result = send(&shared, uuid, url, &body.token, body.delete_after).await;
        let now = crate::crash::now();
        shared.transfers.set(uuid, |s| {
            s.finished_at = Some(now);
            match result {
                Ok(()) => s.stage = Stage::Done,
                Err(e) => {
                    warn!(server = %uuid, error = %e, "transfer failed");
                    s.stage = Stage::Failed;
                    s.error = Some(e.to_string());
                }
            }
        });
    });
    Ok((StatusCode::ACCEPTED, Json(json!(api.transfers.get(uuid)))))
}

pub async fn status(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<Json<Value>> {
    match api.transfers.get(uuid) {
        Some(s) => Ok(Json(json!(s))),
        None => Err(Error::Invalid(format!("no transfer for {uuid}"))),
    }
}

fn work(api: &Api) -> PathBuf {
    api.manager.store.root().join("transfers")
}

async fn send(
    api: &Arc<Api>,
    uuid: Uuid,
    mut url: reqwest::Url,
    token: &str,
    delete_after: bool,
) -> Result<()> {
    let server = api.manager.get(uuid)?;
    let _held = api.manager.hold(uuid, crate::server::Hold::Moving)?;
    if server.state().is_up() {
        api.manager.power(uuid, PowerAction::Stop).await?;
    }
    api.transfers.set(uuid, |s| s.stage = Stage::Packing);
    let spec = server.spec();
    let volume = api.manager.store.volume(uuid);
    std::fs::create_dir_all(&volume)?;
    let dir = work(api);
    std::fs::create_dir_all(&dir)?;
    let out = dir.join(format!("{uuid}.out.tar.zst"));
    let packed = {
        let (volume, out) = (volume.clone(), out.clone());
        tokio::task::spawn_blocking(move || crate::pack::pack_everything(&volume, &out))
            .await
            .map_err(|e| Error::Runtime(e.to_string()))??
    };
    api.transfers.set(uuid, |s| {
        s.stage = Stage::Sending;
        s.bytes = packed.bytes;
    });
    let head = frame(&spec)?;
    let file = tokio::fs::File::open(&out).await?;
    let stream = futures_util::stream::once(async move {
        Ok::<_, std::io::Error>(axum::body::Bytes::from(head))
    })
    .chain(tokio_util::io::ReaderStream::new(file));
    url.set_path("/api/transfers");
    url.query_pairs_mut().clear().append_pair("token", token);
    let reply = reqwest::Client::new()
        .post(url)
        .header(SHA_HEADER, &packed.sha256)
        .header("content-type", "application/octet-stream")
        .body(reqwest::Body::wrap_stream(stream))
        .send()
        .await;
    let _ = std::fs::remove_file(&out);
    let reply = reply.map_err(|e| Error::Runtime(format!("couldn't reach the target: {e}")))?;
    if !reply.status().is_success() {
        let code = reply.status();
        let text = reply.text().await.unwrap_or_default();
        return Err(Error::Runtime(format!("the target said {code}: {text}")));
    }
    if delete_after {
        api.manager.delete(uuid).await?;
        let _ = api.sftp_users.remove_server(uuid);
        api.schedules.schedules.forget_server(uuid);
        api.activity.forget_server(uuid);
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct ReceiveQuery {
    token: String,
}

pub async fn receive(
    State(api): Shared,
    Query(query): Query<ReceiveQuery>,
    headers: HeaderMap,
    body: Body,
) -> Reply<(StatusCode, Json<Value>)> {
    let now = crate::crash::now();
    let claims = api.signer.verify(&query.token, now)?;
    if claims.kind != Kind::Transfer {
        return Err(Error::Invalid("that token is for something else".into()));
    }
    if api.manager.get(claims.server).is_ok() {
        return Err(Error::Conflict(format!(
            "server {} is already on this node",
            claims.server
        )));
    }
    let want = headers
        .get(SHA_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase())
        .ok_or_else(|| Error::Invalid(format!("the {SHA_HEADER} header is missing")))?;
    api.signer.spend(&claims, now)?;

    let stream = body.into_data_stream().map_err(std::io::Error::other);
    let mut reader = tokio_util::io::StreamReader::new(stream);
    let len = reader.read_u32().await?;
    if len == 0 || len > MAX_SPEC {
        return Err(Error::Invalid(
            "the transfer's spec is the wrong size".into(),
        ));
    }
    let mut json = vec![0u8; len as usize];
    reader.read_exact(&mut json).await?;
    let spec: ServerSpec = serde_json::from_slice(&json)
        .map_err(|e| Error::Invalid(format!("the transfer's spec doesn't parse: {e}")))?;
    if spec.uuid != claims.server {
        return Err(Error::Invalid("the token is for a different server".into()));
    }
    spec.validate().map_err(Error::Invalid)?;

    let dir = work(&api);
    std::fs::create_dir_all(&dir)?;
    let incoming = dir.join(format!("{}.in.tar.zst", spec.uuid));
    let mut file = tokio::fs::File::create(&incoming).await?;
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    let copied: Result<()> = async {
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_ARCHIVE {
                return Err(Error::Invalid("the transfer is over 50 GiB".into()));
            }
            hash.update(&buf[..n]);
            file.write_all(&buf[..n]).await?;
        }
        file.flush().await?;
        Ok(())
    }
    .await;
    if let Err(e) = copied {
        let _ = std::fs::remove_file(&incoming);
        return Err(e);
    }
    if hex::encode(hash.finalize()) != want {
        let _ = std::fs::remove_file(&incoming);
        return Err(Error::Invalid(
            "the transfer arrived damaged (sha256 mismatch)".into(),
        ));
    }
    let volume = api.manager.store.volume(spec.uuid);
    let files = {
        let (incoming, volume) = (incoming.clone(), volume.clone());
        tokio::task::spawn_blocking(move || crate::pack::unpack(&incoming, &volume))
            .await
            .map_err(|e| Error::Runtime(e.to_string()))?
    };
    let _ = std::fs::remove_file(&incoming);
    let files = match files {
        Ok(n) => n,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&volume);
            return Err(e);
        }
    };
    let uuid = spec.uuid;
    api.manager.adopt(spec)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"uuid": uuid, "files": files, "bytes": total})),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_start_with_the_spec_length() {
        let spec: ServerSpec = serde_json::from_value(json!({
            "uuid": Uuid::new_v4(),
            "image": "alpine:3",
            "startup": "true"
        }))
        .unwrap();
        let framed = frame(&spec).unwrap();
        let len = u32::from_be_bytes(framed[..4].try_into().unwrap()) as usize;
        assert_eq!(framed.len(), 4 + len);
        let back: ServerSpec = serde_json::from_slice(&framed[4..]).unwrap();
        assert_eq!(back.uuid, spec.uuid);
    }

    #[test]
    fn one_transfer_at_a_time() {
        let transfers = Transfers::default();
        let uuid = Uuid::new_v4();
        transfers.begin(uuid, "https://b.example").unwrap();
        assert!(transfers.begin(uuid, "https://c.example").is_err());
        transfers.set(uuid, |s| s.stage = Stage::Failed);
        transfers.begin(uuid, "https://c.example").unwrap();
        assert_eq!(transfers.get(uuid).unwrap().target, "https://c.example");
    }
}
