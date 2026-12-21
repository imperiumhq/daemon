use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use futures_util::{StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{info, warn};
use uuid::Uuid;

use crate::api::{Api, Reply, Shared};
use crate::model::{PowerAction, ServerSpec};
use crate::schedule::Schedule;
use crate::server::{Held, Hold};
use crate::settings::write_private;
use crate::tokens::{Claims, Kind, MAX_TTL};
use crate::{Error, Result};

pub const MAX_SPEC: u32 = 4 * 1024 * 1024;
pub const MAX_ARCHIVE: u64 = 1024 * 1024 * 1024 * 1024;
pub const SHA_HEADER: &str = "x-imperium-sha256";
pub const ASK_HEADER: &str = "x-imperium-arrived";
const ROOM_CHECK: u64 = 64 * 1024 * 1024;
const ASK_TIMEOUT: Duration = Duration::from_secs(20);
const ASK_AGAIN: Duration = Duration::from_secs(15);
const UNSURE_TRIES: u32 = 20;
const COMING_TRIES: u32 = 480;
const CLEAN_AGAIN: Duration = Duration::from_secs(60);
const KEEP_NOTES_SECS: u64 = 7 * 24 * 60 * 60;
const CUT_OFF: &str = "the node restarted while the server was being moved";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Stopping,
    Packing,
    Sending,
    Done,
    Failed,
}

impl Stage {
    fn ended(self) -> bool {
        matches!(self, Stage::Done | Stage::Failed)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub stage: Stage,
    pub target: String,
    pub bytes: u64,
    pub started_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Note {
    status: Status,
    token: String,
    #[serde(default)]
    sha256: String,
    delete_after: bool,
}

#[derive(Default)]
pub struct Transfers {
    status: Mutex<HashMap<Uuid, Status>>,
    receiving: Mutex<HashSet<Uuid>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Transfers {
    pub fn get(&self, uuid: Uuid) -> Option<Status> {
        lock(&self.status).get(&uuid).cloned()
    }

    fn set(&self, uuid: Uuid, change: impl FnOnce(&mut Status)) {
        if let Some(s) = lock(&self.status).get_mut(&uuid) {
            change(s);
        }
    }

    pub fn running(&self) -> bool {
        !lock(&self.receiving).is_empty() || lock(&self.status).values().any(|s| !s.stage.ended())
    }

    fn begin(&self, uuid: Uuid, target: &str) -> Result<()> {
        let mut all = lock(&self.status);
        if all.get(&uuid).is_some_and(|s| !s.stage.ended()) {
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

pub fn frame(spec: &ServerSpec, schedules: &[Schedule]) -> Result<Vec<u8>> {
    let mut whole = serde_json::to_value(spec)?;
    if !schedules.is_empty() {
        whole["schedules"] = json!(schedules);
    }
    let json = serde_json::to_vec(&whole)?;
    if json.len() as u64 > MAX_SPEC as u64 {
        return Err(Error::Invalid("the server spec is too big to send".into()));
    }
    let mut out = (json.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&json);
    Ok(out)
}

fn read_frame(json: &[u8]) -> Result<(ServerSpec, Vec<Schedule>)> {
    let bad = |e| Error::Invalid(format!("the transfer's spec doesn't parse: {e}"));
    let mut whole: Value = serde_json::from_slice(json).map_err(bad)?;
    let schedules = whole
        .as_object_mut()
        .and_then(|fields| fields.remove("schedules"))
        .and_then(|list| serde_json::from_value(list).ok())
        .unwrap_or_default();
    Ok((serde_json::from_value(whole).map_err(bad)?, schedules))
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
    free_volume(&api, body.server)?;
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
    tokio::spawn(async move { go(&shared, uuid, body).await });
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

fn note_file(api: &Api, uuid: Uuid) -> PathBuf {
    work(api).join(format!("{uuid}.note.json"))
}

fn arrived_file(api: &Api, uuid: Uuid) -> PathBuf {
    work(api).join(format!("{uuid}.arrived"))
}

fn unpacking_file(api: &Api, uuid: Uuid) -> PathBuf {
    work(api).join(format!("{uuid}.unpacking"))
}

fn keep(api: &Api, uuid: Uuid, note: &mut Note) -> Result<()> {
    if let Some(status) = api.transfers.get(uuid) {
        note.status = status;
    }
    write_private(&note_file(api, uuid), &serde_json::to_string(note)?)
}

fn end(api: &Api, uuid: Uuid, note: &mut Note, error: Option<&Error>) {
    let error = error.map(|e| e.to_string());
    api.transfers.set(uuid, |s| {
        s.finished_at = Some(crate::crash::now());
        s.stage = match error {
            None => Stage::Done,
            Some(_) => Stage::Failed,
        };
        s.error = error.clone();
    });
    if error.is_some() {
        note.token.clear();
    }
    if let Err(e) = keep(api, uuid, note) {
        warn!(server = %uuid, error = %e, "couldn't note how the move ended");
    }
    if let Some(error) = error {
        warn!(server = %uuid, %error, "transfer failed");
        api.reporter.moved(uuid, Some(&error));
    }
}

async fn go(api: &Arc<Api>, uuid: Uuid, body: SendBody) {
    let Some(status) = api.transfers.get(uuid) else {
        return;
    };
    let mut note = Note {
        status,
        token: body.token,
        sha256: String::new(),
        delete_after: body.delete_after,
    };
    let held = match api.manager.hold(uuid, Hold::Moving) {
        Ok(held) => held,
        Err(e) => return end(api, uuid, &mut note, Some(&e)),
    };
    let sent = send(api, uuid, &mut note).await;
    let _ = std::fs::remove_file(work(api).join(format!("{uuid}.out.tar.zst")));
    end(api, uuid, &mut note, sent.as_ref().err());
    if sent.is_ok() && note.delete_after {
        leave(api, uuid, held).await;
    }
}

async fn leave(api: &Arc<Api>, uuid: Uuid, held: Held) {
    api.schedules.schedules.forget_server(uuid);
    loop {
        match api.manager.delete(uuid).await {
            Ok(()) | Err(Error::NotFound(_)) => break,
            Err(e) => {
                warn!(server = %uuid, error = %e, "the moved server can't be removed here yet, trying again");
            }
        }
        tokio::time::sleep(CLEAN_AGAIN).await;
    }
    drop(held);
    let _ = api.sftp_users.remove_server(uuid);
    api.activity.forget_server(uuid);
    let _ = std::fs::remove_file(note_file(api, uuid));
    info!(server = %uuid, "the moved server was removed from this node");
}

fn target(note: &Note) -> Result<reqwest::Url> {
    let mut url = reqwest::Url::parse(&note.status.target)
        .map_err(|_| Error::Invalid("the target isn't a url".into()))?;
    url.set_path("/api/transfers");
    url.query_pairs_mut()
        .clear()
        .append_pair("token", &note.token);
    Ok(url)
}

async fn send(api: &Arc<Api>, uuid: Uuid, note: &mut Note) -> Result<()> {
    keep(api, uuid, note)?;
    let server = api.manager.get(uuid)?;
    if server.state().is_up() {
        api.manager.power(uuid, PowerAction::Stop).await?;
    }
    api.transfers.set(uuid, |s| s.stage = Stage::Packing);
    let spec = server.spec();
    let volume = api.manager.store.volume(uuid);
    std::fs::create_dir_all(&volume)?;
    let out = work(api).join(format!("{uuid}.out.tar.zst"));
    let packed = {
        let out = out.clone();
        tokio::task::spawn_blocking(move || crate::pack::pack_everything(&volume, &out, &Default::default()))
            .await
            .map_err(|e| Error::Runtime(e.to_string()))??
    };
    api.transfers.set(uuid, |s| {
        s.stage = Stage::Sending;
        s.bytes = packed.bytes;
    });
    note.sha256 = packed.sha256;
    keep(api, uuid, note)?;
    let head = frame(&spec, &api.schedules.schedules.list(uuid))?;
    let file = tokio::fs::File::open(&out).await?;
    let stream = futures_util::stream::once(async move {
        Ok::<_, std::io::Error>(axum::body::Bytes::from(head))
    })
    .chain(tokio_util::io::ReaderStream::new(file));
    let reply = reqwest::Client::new()
        .post(target(note)?)
        .header(SHA_HEADER, &note.sha256)
        .header("content-type", "application/octet-stream")
        .body(reqwest::Body::wrap_stream(stream))
        .send()
        .await;
    let trouble = match reply {
        Ok(reply) if reply.status().is_success() => {
            let text = reply.text().await.unwrap_or_default();
            if confirms(&text, uuid) {
                return Ok(());
            }
            Error::Runtime("the target didn't confirm that the server arrived".into())
        }
        Ok(reply) => {
            let code = reply.status();
            let text = reply.text().await.unwrap_or_default();
            Error::Runtime(format!("the target said {code}: {text}"))
        }
        Err(e) => Error::Runtime(format!("couldn't reach the target: {}", e.without_url())),
    };
    settle(note, trouble).await
}

fn confirms(answer: &str, uuid: Uuid) -> bool {
    serde_json::from_str::<Value>(answer).is_ok_and(|v| v["uuid"] == json!(uuid))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arrival {
    Here,
    Coming,
    Missing,
    Unsure,
}

fn arrival(status: u16, answer: &str) -> Arrival {
    let Ok(answer) = serde_json::from_str::<Value>(answer) else {
        return Arrival::Unsure;
    };
    let said = |key: &str| answer.get(key).and_then(Value::as_bool);
    match (status, said("arrived"), said("receiving")) {
        (200, Some(true), _) => Arrival::Here,
        (200, Some(false), Some(true)) => Arrival::Coming,
        (200, Some(false), _) => Arrival::Missing,
        _ => Arrival::Unsure,
    }
}

async fn ask(note: &Note) -> Arrival {
    let Ok(url) = target(note) else {
        return Arrival::Unsure;
    };
    let asked = reqwest::Client::new()
        .post(url)
        .header(ASK_HEADER, &note.sha256)
        .timeout(ASK_TIMEOUT)
        .send()
        .await;
    match asked {
        Ok(reply) => {
            let status = reply.status().as_u16();
            arrival(status, &reply.text().await.unwrap_or_default())
        }
        Err(_) => Arrival::Unsure,
    }
}

async fn settle(note: &Note, trouble: Error) -> Result<()> {
    let (mut unsure, mut coming) = (0, 0);
    loop {
        match ask(note).await {
            Arrival::Here => return Ok(()),
            Arrival::Missing => return Err(trouble),
            Arrival::Unsure if unsure >= UNSURE_TRIES => return Err(trouble),
            Arrival::Coming if coming >= COMING_TRIES => return Err(trouble),
            Arrival::Unsure => unsure += 1,
            Arrival::Coming => coming += 1,
        }
        tokio::time::sleep(ASK_AGAIN).await;
    }
}

pub fn resume(api: &Arc<Api>) {
    let Ok(entries) = std::fs::read_dir(work(api)) else {
        return;
    };
    let now = crate::crash::now();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".in.tar.zst") || name.ends_with(".out.tar.zst") {
            let _ = std::fs::remove_file(entry.path());
            continue;
        }
        let Some((uuid, what)) = name
            .split_once('.')
            .and_then(|(id, what)| Some((Uuid::parse_str(id).ok()?, what)))
        else {
            continue;
        };
        match what {
            "unpacking" => drop_half(api, uuid),
            "arrived" => {
                let old = std::fs::read_to_string(entry.path())
                    .ok()
                    .and_then(|text| text.split_whitespace().nth(1)?.parse::<u64>().ok())
                    .is_none_or(|at| now.saturating_sub(at) > KEEP_NOTES_SECS);
                if old {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
            "note.json" => {
                let read = std::fs::read(entry.path())
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Note>(&bytes).ok());
                match read {
                    Some(note) => resume_one(api, uuid, note, now),
                    None => warn!(server = %uuid, "the note about a move can't be read"),
                }
            }
            _ => {}
        }
    }
}

fn drop_half(api: &Api, uuid: Uuid) {
    if api.manager.get(uuid).is_err() {
        let _ = std::fs::remove_dir_all(api.manager.store.volume(uuid));
        api.reporter.moved(uuid, Some(CUT_OFF));
        info!(server = %uuid, "removed the files of a move that was cut off");
    }
    let _ = std::fs::remove_file(unpacking_file(api, uuid));
}

fn resume_one(api: &Arc<Api>, uuid: Uuid, mut note: Note, now: u64) {
    lock(&api.transfers.status).insert(uuid, note.status.clone());
    let stage = note.status.stage;
    let old = now.saturating_sub(note.status.started_at) > KEEP_NOTES_SECS;
    let gone = api.manager.get(uuid).is_err();
    if stage == Stage::Failed || (stage == Stage::Done && (gone || !note.delete_after)) {
        if old || gone {
            let _ = std::fs::remove_file(note_file(api, uuid));
        }
        return;
    }
    let cut_off = Error::Runtime(CUT_OFF.into());
    let held = match api.manager.hold(uuid, Hold::Moving) {
        Ok(held) => held,
        Err(e) => return end(api, uuid, &mut note, Some(&e)),
    };
    if !matches!(stage, Stage::Sending | Stage::Done) {
        return end(api, uuid, &mut note, Some(&cut_off));
    }
    let api = Arc::clone(api);
    tokio::spawn(async move {
        if stage == Stage::Sending {
            let settled = settle(&note, cut_off).await;
            end(&api, uuid, &mut note, settled.as_ref().err());
            if settled.is_err() || !note.delete_after {
                return;
            }
        }
        leave(&api, uuid, held).await;
    });
}

#[derive(Deserialize)]
pub struct ReceiveQuery {
    token: String,
}

fn free_volume(api: &Api, uuid: Uuid) -> Result<()> {
    let volume = api.manager.store.volume(uuid);
    let used = std::fs::read_dir(volume).is_ok_and(|mut entries| entries.next().is_some());
    if used {
        return Err(Error::Conflict(
            "this node still holds files of that server. Move them away first".into(),
        ));
    }
    Ok(())
}

struct Incoming {
    api: Arc<Api>,
    uuid: Uuid,
    file: PathBuf,
}

impl Incoming {
    fn begin(api: &Arc<Api>, uuid: Uuid) -> Result<Self> {
        let dir = work(api);
        std::fs::create_dir_all(&dir)?;
        if !lock(&api.transfers.receiving).insert(uuid) {
            return Err(Error::Conflict(
                "this server is being received already".into(),
            ));
        }
        Ok(Incoming {
            api: Arc::clone(api),
            uuid,
            file: dir.join(format!("{uuid}.in.tar.zst")),
        })
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
        lock(&self.api.transfers.receiving).remove(&self.uuid);
    }
}

fn has_arrived(api: &Api, uuid: Uuid, sha256: &str) -> bool {
    !sha256.is_empty()
        && api.manager.get(uuid).is_ok()
        && std::fs::read_to_string(arrived_file(api, uuid))
            .is_ok_and(|text| text.split_whitespace().next() == Some(sha256))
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
    let uuid = claims.server;
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_ascii_lowercase())
    };
    if let Some(sha256) = header(ASK_HEADER) {
        let receiving = lock(&api.transfers.receiving).contains(&uuid);
        let arrived = has_arrived(&api, uuid, &sha256);
        let answer = json!({"arrived": arrived, "receiving": receiving && !arrived});
        return Ok((StatusCode::OK, Json(answer)));
    }
    if api.manager.get(uuid).is_ok() {
        return Err(Error::Conflict(format!(
            "server {uuid} is already on this node"
        )));
    }
    let want = header(SHA_HEADER)
        .ok_or_else(|| Error::Invalid(format!("the {SHA_HEADER} header is missing")))?;
    free_volume(&api, uuid)?;
    let incoming = Incoming::begin(&api, uuid)?;
    api.signer.spend(&claims, now)?;
    let taken = tokio::spawn(async move {
        let api = Arc::clone(&incoming.api);
        let taken = take(&incoming, body, &want).await;
        drop(incoming);
        match &taken {
            Ok(_) => api.reporter.moved(uuid, None),
            Err(e) => api.reporter.moved(uuid, Some(&e.to_string())),
        }
        taken
    });
    let answer = taken.await.map_err(|e| Error::Runtime(e.to_string()))??;
    Ok((StatusCode::CREATED, Json(answer)))
}

async fn take(incoming: &Incoming, body: Body, want: &str) -> Result<Value> {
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
    let (spec, schedules) = read_frame(&json)?;
    if spec.uuid != incoming.uuid {
        return Err(Error::Invalid("the token is for a different server".into()));
    }
    spec.validate().map_err(Error::Invalid)?;

    let mut file = tokio::fs::File::create(&incoming.file).await?;
    let mut hash = Sha256::new();
    let (mut total, mut looked) = (0u64, None);
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_ARCHIVE {
            return Err(Error::Invalid("the transfer is over 1 TiB".into()));
        }
        if looked != Some(total / ROOM_CHECK) {
            looked = Some(total / ROOM_CHECK);
            let free = crate::quota::free(&incoming.file).unwrap_or(u64::MAX);
            if free < crate::quota::KEEP_FREE + ROOM_CHECK {
                return Err(Error::Full(
                    "this node's disk has no room for that server".into(),
                ));
            }
        }
        hash.update(&buf[..n]);
        file.write_all(&buf[..n]).await?;
    }
    file.flush().await?;
    drop(file);
    let sha256 = hex::encode(hash.finalize());
    if sha256 != want {
        return Err(Error::Invalid(
            "the transfer arrived damaged (sha256 mismatch)".into(),
        ));
    }
    let files = move_in(incoming, spec, schedules, &sha256).await?;
    Ok(json!({"uuid": incoming.uuid, "files": files, "bytes": total}))
}

async fn move_in(
    incoming: &Incoming,
    spec: ServerSpec,
    schedules: Vec<Schedule>,
    sha256: &str,
) -> Result<usize> {
    let (api, uuid) = (&incoming.api, incoming.uuid);
    free_volume(api, uuid)?;
    let half = unpacking_file(api, uuid);
    std::fs::write(&half, b"")?;
    let volume = api.manager.store.volume(uuid);
    let unpacked = {
        let (file, volume) = (incoming.file.clone(), volume.clone());
        tokio::task::spawn_blocking(move || crate::pack::unpack(&file, &volume))
            .await
            .map_err(|e| Error::Runtime(e.to_string()))
            .flatten()
    };
    let arrived = format!("{sha256} {}\n", crate::crash::now());
    let moved = unpacked.and_then(|files| {
        write_private(&arrived_file(api, uuid), &arrived)?;
        api.manager.adopt(spec)?;
        Ok(files)
    });
    if moved.is_err() && api.manager.get(uuid).is_err() {
        let _ = std::fs::remove_dir_all(&volume);
        let _ = std::fs::remove_file(arrived_file(api, uuid));
    }
    let _ = std::fs::remove_file(half);
    let files = moved?;
    if api.reporter.panel().is_none() {
        for schedule in schedules {
            if let Err(e) = api.schedules.schedules.put(uuid, schedule) {
                warn!(server = %uuid, error = %e, "a schedule couldn't come along");
            }
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Reporter;
    use crate::report::testing::FakePanel;
    use crate::runtime::Runtime;
    use crate::{Manager, Store};
    use std::net::SocketAddr;

    struct Node {
        dir: tempfile::TempDir,
        api: Arc<Api>,
        address: SocketAddr,
    }

    fn api(dir: &std::path::Path, panel: Option<&FakePanel>) -> Arc<Api> {
        let store = Store::open(dir.join("games")).unwrap();
        let root = store.root().to_path_buf();
        let runtime = Runtime::connect("/nowhere/docker.sock").unwrap();
        let manager = Manager::new(store, runtime, None);
        let backups = crate::backup::Backups::new(root.join("backups"), 1).unwrap();
        let reporter = Reporter::open(root.join("reports"), panel.map(FakePanel::client));
        let updates = crate::update::Updates::boot(dir.join("bin"), dir.into(), "1.0.0", false);
        Arc::new(Api {
            manager: Arc::clone(&manager),
            signer: Arc::new(crate::tokens::Signer::new("a token for tests")),
            backups: backups.clone(),
            sftp_users: Arc::new(crate::sftp_users::Users::new(dir.join("users.json"))),
            schedules: Arc::new(crate::schedule::Runner {
                schedules: Arc::new(crate::schedule::Schedules::new(root.join("schedules"))),
                manager,
                backups,
                activity: None,
            }),
            transfers: Default::default(),
            activity: Arc::new(crate::activity::Activity::new(root.join("activity"))),
            ws: Default::default(),
            tasks: Default::default(),
            uploads: Default::default(),
            updates: Arc::new(updates.unwrap()),
            reporter: Arc::new(reporter.unwrap()),
            sftp: Default::default(),
            logs: Default::default(),
            jobs: Default::default(),
            token: "a token for tests".into(),
            version: "1.0.0".into(),
        })
    }

    impl Node {
        async fn new(panel: Option<&FakePanel>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let api = api(dir.path(), panel);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let router = crate::api::router(Arc::clone(&api));
            tokio::spawn(async move { axum::serve(listener, router).await });
            Node { dir, api, address }
        }

        async fn server(&self) -> Uuid {
            let server = self.api.manager.create(spec()).await.unwrap();
            let files = self.api.manager.store.files(&server.spec()).unwrap();
            files.write("world/level.dat", b"blocks").unwrap();
            let schedule = serde_json::from_value(json!({
                "name": "nightly", "cron": "0 4 * * *",
                "tasks": [{"action": "power", "power": "restart"}]
            }))
            .unwrap();
            self.api
                .schedules
                .schedules
                .put(server.uuid, schedule)
                .unwrap();
            server.uuid
        }

        fn has_files(&self, uuid: Uuid) -> bool {
            let volume = self.api.manager.store.volume(uuid);
            volume.join("world/level.dat").exists()
        }

        fn token(&self, uuid: Uuid) -> String {
            let claims = Claims {
                kind: Kind::Transfer,
                server: uuid,
                exp: crate::crash::now() + 3600,
                id: Uuid::new_v4(),
                user: None,
                permissions: Vec::new(),
                file: None,
                backup: None,
            };
            self.api.signer.sign(&claims).unwrap()
        }

        fn note(&self, uuid: Uuid, sha256: &str, stage: Stage) -> Note {
            Note {
                status: Status {
                    stage,
                    target: format!("http://{}", self.address),
                    bytes: 1,
                    started_at: crate::crash::now(),
                    finished_at: None,
                    error: None,
                },
                token: self.token(uuid),
                sha256: sha256.into(),
                delete_after: true,
            }
        }

        async fn send(&self, uuid: Uuid, to: &Node) -> (Note, Result<()>) {
            let mut note = to.note(uuid, "", Stage::Stopping);
            self.api.transfers.begin(uuid, &note.status.target).unwrap();
            let sent = send(&self.api, uuid, &mut note).await;
            (note, sent)
        }
    }

    fn spec() -> ServerSpec {
        serde_json::from_value(json!({
            "uuid": Uuid::new_v4(), "image": "alpine:3", "startup": "true"
        }))
        .unwrap()
    }

    #[test]
    fn frames_start_with_the_spec_length_and_carry_schedules() {
        let spec = spec();
        let schedule: Schedule = serde_json::from_value(json!({
            "name": "x", "cron": "@daily", "tasks": []
        }))
        .unwrap();
        let framed = frame(&spec, std::slice::from_ref(&schedule)).unwrap();
        let len = u32::from_be_bytes(framed[..4].try_into().unwrap()) as usize;
        assert_eq!(framed.len(), 4 + len);
        let older: ServerSpec = serde_json::from_slice(&framed[4..]).unwrap();
        assert_eq!(older.uuid, spec.uuid);
        let (back, schedules) = read_frame(&framed[4..]).unwrap();
        assert_eq!((back, schedules), (spec.clone(), vec![schedule]));
        let plain = frame(&spec, &[]).unwrap();
        assert!(read_frame(&plain[4..]).unwrap().1.is_empty());
    }

    #[test]
    fn one_transfer_at_a_time() {
        let transfers = Transfers::default();
        let uuid = Uuid::new_v4();
        transfers.begin(uuid, "https://b.example").unwrap();
        assert!(transfers.running());
        assert!(transfers.begin(uuid, "https://c.example").is_err());
        transfers.set(uuid, |s| s.stage = Stage::Failed);
        assert!(!transfers.running());
        transfers.begin(uuid, "https://c.example").unwrap();
        assert_eq!(transfers.get(uuid).unwrap().target, "https://c.example");
    }

    #[test]
    fn only_a_clear_answer_counts_as_arrived() {
        let uuid = Uuid::new_v4();
        assert!(confirms(&json!({"uuid": uuid}).to_string(), uuid));
        assert!(!confirms("<html>all good</html>", uuid));
        assert!(!confirms(
            &json!({"uuid": Uuid::new_v4()}).to_string(),
            uuid
        ));
        let said = |status, body: Value| arrival(status, &body.to_string());
        assert_eq!(said(200, json!({"arrived": true})), Arrival::Here);
        assert_eq!(
            said(200, json!({"arrived": false, "receiving": true})),
            Arrival::Coming
        );
        assert_eq!(said(200, json!({"arrived": false})), Arrival::Missing);
        assert_eq!(said(200, json!({})), Arrival::Unsure);
        assert_eq!(said(409, json!({"arrived": true})), Arrival::Unsure);
        assert_eq!(arrival(200, "nope"), Arrival::Unsure);
    }

    #[tokio::test]
    async fn a_server_moves_with_its_files_and_the_new_node_tells_the_panel() {
        let panel = FakePanel::start().await;
        let (old, new) = (Node::new(None).await, Node::new(Some(&panel)).await);
        let uuid = old.server().await;
        let (note, sent) = old.send(uuid, &new).await;
        sent.unwrap();
        assert!(new.has_files(uuid) && old.has_files(uuid));
        assert!(new.api.manager.get(uuid).is_ok());
        assert_eq!(ask(&note).await, Arrival::Here);
        assert!(new.api.schedules.schedules.list(uuid).is_empty());
        let left: Vec<String> = std::fs::read_dir(work(&new.api))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, [format!("{uuid}.arrived")]);
        new.api.reporter.close().await;
        let told = panel.taken(&format!("/api/daemon/servers/{uuid}/transfer"));
        assert_eq!(told, [json!({"ok": true})]);
    }

    #[tokio::test]
    async fn without_a_panel_the_schedules_come_along() {
        let (old, new) = (Node::new(None).await, Node::new(None).await);
        let uuid = old.server().await;
        let (_, sent) = old.send(uuid, &new).await;
        sent.unwrap();
        let moved = new.api.schedules.schedules.list(uuid);
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].name, "nightly");
    }

    #[tokio::test]
    async fn a_target_with_files_in_the_way_changes_nothing() {
        let panel = FakePanel::start().await;
        let (old, new) = (Node::new(Some(&panel)).await, Node::new(None).await);
        let uuid = old.server().await;
        let theirs = new.api.manager.store.volume(uuid);
        std::fs::create_dir_all(&theirs).unwrap();
        std::fs::write(theirs.join("precious"), b"x").unwrap();
        let note = new.note(uuid, "", Stage::Stopping);
        old.api.transfers.begin(uuid, &note.status.target).unwrap();
        let body = SendBody {
            url: note.status.target,
            token: note.token,
            delete_after: true,
        };
        go(&old.api, uuid, body).await;
        let status = old.api.transfers.get(uuid).unwrap();
        assert_eq!(status.stage, Stage::Failed);
        assert!(status.error.is_some());
        assert!(old.has_files(uuid));
        assert_eq!(old.api.schedules.schedules.list(uuid).len(), 1);
        assert_eq!(old.api.manager.get(uuid).unwrap().held(), None);
        assert!(theirs.join("precious").exists());
        assert!(!new.api.transfers.running());
        old.api.reporter.close().await;
        let told = panel.taken(&format!("/api/daemon/servers/{uuid}/transfer"));
        assert_eq!(told[0]["ok"], false);
    }

    #[tokio::test]
    async fn damaged_files_are_refused_and_cleaned_up() {
        let new = Node::new(None).await;
        let spec = spec();
        let mut body = frame(&spec, &[]).unwrap();
        body.extend(b"not what was promised");
        let note = new.note(spec.uuid, "00", Stage::Sending);
        let reply = reqwest::Client::new()
            .post(target(&note).unwrap())
            .header(SHA_HEADER, "00")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status().as_u16(), 400);
        assert!(new.api.manager.get(spec.uuid).is_err());
        assert_eq!(ask(&note).await, Arrival::Missing);
        assert_eq!(std::fs::read_dir(work(&new.api)).unwrap().count(), 0);
        assert!(new.dir.path().join("games").exists());
    }

    #[tokio::test]
    async fn a_restart_half_way_keeps_the_server_here() {
        let (old, new) = (Node::new(None).await, Node::new(None).await);
        let uuid = old.server().await;
        let note = new.note(uuid, "", Stage::Packing);
        let text = serde_json::to_string(&note).unwrap();
        write_private(&note_file(&old.api, uuid), &text).unwrap();
        let rest = work(&old.api).join(format!("{uuid}.out.tar.zst"));
        std::fs::write(&rest, b"half").unwrap();
        resume(&old.api);
        assert!(!rest.exists());
        let status = old.api.transfers.get(uuid).unwrap();
        assert_eq!(status.stage, Stage::Failed);
        assert_eq!(status.error.as_deref(), Some(CUT_OFF));
        assert!(old.has_files(uuid));
        assert_eq!(old.api.manager.get(uuid).unwrap().held(), None);
        let kept = std::fs::read_to_string(note_file(&old.api, uuid)).unwrap();
        assert!(!kept.contains(&note.token));
    }

    #[tokio::test]
    async fn a_confirmed_move_stays_closed_here_until_it_is_removed() {
        let old = Node::new(None).await;
        let uuid = old.server().await;
        let note = old.note(uuid, "aa", Stage::Done);
        let text = serde_json::to_string(&note).unwrap();
        write_private(&note_file(&old.api, uuid), &text).unwrap();
        resume(&old.api);
        assert_eq!(
            old.api.manager.get(uuid).unwrap().held(),
            Some(Hold::Moving)
        );
        assert_eq!(old.api.transfers.get(uuid).unwrap().stage, Stage::Done);
    }

    #[tokio::test]
    async fn half_unpacked_files_are_removed_but_real_servers_are_not() {
        let node = Node::new(None).await;
        let real = node.server().await;
        let half = Uuid::new_v4();
        let volume = node.api.manager.store.volume(half);
        std::fs::create_dir_all(volume.join("world")).unwrap();
        std::fs::create_dir_all(work(&node.api)).unwrap();
        for uuid in [real, half] {
            std::fs::write(unpacking_file(&node.api, uuid), b"").unwrap();
        }
        resume(&node.api);
        assert!(!volume.exists());
        assert!(node.has_files(real));
        assert!(!unpacking_file(&node.api, real).exists());
    }
}
