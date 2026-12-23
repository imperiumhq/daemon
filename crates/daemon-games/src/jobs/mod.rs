mod copy;
mod ftp;
mod ssh;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use self::ftp::Ftp;
use self::ssh::{HostKey, Met, Ssh};
use crate::api::{Api, Reply, Shared, volume};
use crate::{Error, Result};

pub const FEATURES: &[&str] = &[
    "schedule-delete-files",
    "remote-import",
    "keep-files",
    "upload-parts",
];
const KIND: &str = "remote";
const CONNECT: Duration = Duration::from_secs(15);
const STALLED: Duration = Duration::from_secs(60);
const LIST: Duration = Duration::from_secs(40);
const SHOWN: usize = 1000;
const MOST_NAMES: usize = 100_000;
const MOST_IMPORTS: usize = 4;

#[derive(Default)]
pub struct Jobs {
    pub uploads: crate::parts::Busy,
    pub packing: Turns<4>,
    pub unpacking: Turns<4>,
    pub looking: Turns<16>,
    imports: Arc<Mutex<HashSet<Uuid>>>,
}

pub struct Turns<const AT_ONCE: usize> {
    node: Arc<Semaphore>,
    servers: Mutex<HashMap<Uuid, Arc<Semaphore>>>,
}

pub struct Turn {
    _server: OwnedSemaphorePermit,
    _node: OwnedSemaphorePermit,
}

impl<const AT_ONCE: usize> Default for Turns<AT_ONCE> {
    fn default() -> Self {
        Turns {
            node: Arc::new(Semaphore::new(AT_ONCE)),
            servers: Mutex::default(),
        }
    }
}

impl<const AT_ONCE: usize> Turns<AT_ONCE> {
    pub async fn turn(&self, server: Uuid) -> Result<Turn> {
        let closed = |_| Error::Runtime("the node is stopping".into());
        let own = {
            let mut all = self.servers.lock().unwrap_or_else(|e| e.into_inner());
            all.retain(|_, own| Arc::strong_count(own) > 1);
            let own = all.entry(server);
            Arc::clone(own.or_insert_with(|| Arc::new(Semaphore::new(1))))
        };
        let _server = own.acquire_owned().await.map_err(closed)?;
        let node = Arc::clone(&self.node);
        let _node = node.acquire_owned().await.map_err(closed)?;
        Ok(Turn { _server, _node })
    }
}

struct Importing(Arc<Mutex<HashSet<Uuid>>>, Uuid);

impl Drop for Importing {
    fn drop(&mut self) {
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        all.remove(&self.1);
    }
}

impl Jobs {
    fn import(&self, server: Uuid) -> Result<Importing> {
        let mut all = self.imports.lock().unwrap_or_else(|e| e.into_inner());
        if all.contains(&server) {
            return Err(Error::Conflict(
                "this server is already copying files from another host".into(),
            ));
        }
        if all.len() >= MOST_IMPORTS {
            return Err(Error::Conflict(
                "this node is busy copying files from other hosts, try again later".into(),
            ));
        }
        all.insert(server);
        Ok(Importing(Arc::clone(&self.imports), server))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Sftp,
    Ftp,
    Ftps,
}

#[derive(Clone, Deserialize)]
pub struct Source {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub host_key: Option<String>,
    #[serde(default)]
    pub path: String,
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Source")
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Source {
    fn check(&self) -> Result<()> {
        let plain = |text: &str| !text.chars().any(char::is_control);
        let password = self.password.as_deref().unwrap_or_default();
        if self.host.is_empty() || !plain(&self.host) || self.port == 0 {
            return Err(Error::Invalid("that host can't be used".into()));
        }
        if !plain(&self.username) || !plain(&self.path) || !plain(password) {
            return Err(Error::Invalid(
                "the username, password and folder can't have line breaks".into(),
            ));
        }
        Ok(())
    }

    fn folder(&self) -> String {
        match self.path.trim() {
            "" => "/".into(),
            path => path.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum What {
    File,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Found {
    pub name: String,
    pub size: u64,
    pub kind: What,
}

fn good_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 255
        && !name.contains('/')
        && !name.chars().any(char::is_control)
}

fn keep(found: &mut Vec<Found>, one: Found) -> Result<()> {
    if found.len() >= MOST_NAMES {
        return Err(Error::Invalid(format!(
            "a folder on the other host has more than {MOST_NAMES} files"
        )));
    }
    if good_name(&one.name) {
        found.push(one);
    }
    Ok(())
}

fn inside(folder: &str, name: &str) -> String {
    format!("{}/{name}", folder.trim_end_matches('/'))
}

type Take<'a> = dyn FnMut(&[u8]) -> Result<()> + Send + 'a;

enum Remote {
    Ssh(Box<Ssh>),
    Ftp(Box<Ftp>),
}

impl Remote {
    async fn open(source: &Source, private: bool) -> Result<Self> {
        source.check()?;
        Ok(match source.protocol {
            Protocol::Sftp => Remote::Ssh(Box::new(Ssh::open(source, private).await?)),
            Protocol::Ftp | Protocol::Ftps => {
                Remote::Ftp(Box::new(Ftp::open(source, private).await?))
            }
        })
    }

    async fn list(&mut self, folder: &str) -> Result<Vec<Found>> {
        let mut found = match self {
            Remote::Ssh(ssh) => ssh.list(folder).await?,
            Remote::Ftp(ftp) => ftp.list(folder).await?,
        };
        found.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(found)
    }

    async fn read(&mut self, file: &str, take: &mut Take<'_>) -> Result<()> {
        match self {
            Remote::Ssh(ssh) => ssh.read(file, take).await,
            Remote::Ftp(ftp) => ftp.read(file, take).await,
        }
    }
}

async fn in_time<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(STALLED, work)
        .await
        .map_err(|_| Error::Runtime("the other host went quiet".into()))?
}

async fn dial(host: &str, port: u16, private: bool) -> Result<TcpStream> {
    let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| Error::Invalid(format!("{host} can't be found")))?
        .collect();
    let open: Vec<SocketAddr> = found
        .into_iter()
        .filter(|address| private || !crate::pull::blocked(address.ip()))
        .collect();
    if open.is_empty() {
        return Err(Error::Invalid(format!("{host} is a private address")));
    }
    let mut last = None;
    for address in open {
        match tokio::time::timeout(CONNECT, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last = Some(e.to_string()),
            Err(_) => last = Some("it took too long to answer".into()),
        }
    }
    Err(Error::Runtime(format!(
        "couldn't connect to {host}: {}",
        last.unwrap_or_default()
    )))
}

#[derive(Debug, Default)]
pub struct Progress {
    pub(crate) done: AtomicU64,
    pub(crate) total: AtomicU64,
    pub(crate) files: AtomicU64,
}

impl Progress {
    pub fn view(&self) -> Value {
        let total = self.total.load(Ordering::Relaxed);
        json!({
            "bytes_done": self.done.load(Ordering::Relaxed),
            "bytes_total": (total > 0).then_some(total),
            "files_done": self.files.load(Ordering::Relaxed),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Files(Vec<Found>),
    Stranger(HostKey),
}

async fn look(source: &Source, private: bool) -> Result<Seen> {
    source.check()?;
    let mut remote = match source.protocol {
        Protocol::Sftp => match Ssh::meet(source, private).await? {
            Met::Known(ssh) => Remote::Ssh(ssh),
            Met::Unknown(key) => return Ok(Seen::Stranger(key)),
        },
        Protocol::Ftp | Protocol::Ftps => Remote::open(source, private).await?,
    };
    let mut files = remote.list(&source.folder()).await?;
    files.truncate(SHOWN);
    Ok(Seen::Files(files))
}

#[derive(Deserialize)]
struct ListBody {
    source: Source,
}

async fn list(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<ListBody>,
) -> Reply<Json<Value>> {
    api.manager.get(uuid)?;
    let seen = tokio::time::timeout(LIST, look(&body.source, false))
        .await
        .map_err(|_| Error::Runtime("the other host takes too long to answer".into()))??;
    Ok(Json(match seen {
        Seen::Files(files) => json!({"files": files}),
        Seen::Stranger(key) => json!({"files": [], "stranger": key}),
    }))
}

#[derive(Deserialize)]
struct ImportBody {
    source: Source,
    #[serde(default)]
    root: String,
    #[serde(default)]
    overwrite: bool,
}

async fn import(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<ImportBody>,
) -> Reply<(StatusCode, Json<Value>)> {
    body.source.check()?;
    if body.source.protocol == Protocol::Sftp && body.source.host_key.is_none() {
        return Err(Error::Invalid(format!(
            "check the key of {} first",
            body.source.host
        )));
    }
    let files = volume(&api, uuid)?;
    files.writable()?;
    if files.suspended() {
        return Err(Error::Conflict("this server is suspended".into()));
    }
    let progress = Arc::new(Progress::default());
    let told = Arc::clone(&progress);
    let turn = api.jobs.import(uuid)?;
    let work = async move {
        let _turn = turn;
        let copied = copy::copy(
            &files,
            &body.source,
            &body.root,
            body.overwrite,
            &told,
            false,
        );
        copied.await.map(|copied| json!(copied))
    };
    let task = api
        .tasks
        .start_with(uuid, KIND, Some(Box::new(move || progress.view())), work)?;
    Ok((StatusCode::ACCEPTED, Json(task)))
}

pub async fn stop(State(api): Shared, Path((uuid, id)): Path<(Uuid, Uuid)>) -> Reply<StatusCode> {
    match api.tasks.stop(uuid, id, KIND) {
        Some(true) => Ok(StatusCode::NO_CONTENT),
        Some(false) => Err(Error::Conflict("this job can't be stopped".into())),
        None => Ok(StatusCode::NOT_FOUND),
    }
}

pub fn routes() -> Router<Arc<Api>> {
    Router::new()
        .route("/api/servers/{uuid}/remote/list", post(list))
        .route("/api/servers/{uuid}/remote/import", post(import))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(host: &str) -> Source {
        serde_json::from_value(json!({
            "protocol": "sftp", "host": host, "port": 22, "username": "me",
            "password": "hunter2", "private_key": null, "path": ""
        }))
        .unwrap()
    }

    #[test]
    fn a_source_never_shows_its_secrets() {
        let shown = format!("{:?}", source("old.example"));
        assert!(shown.contains("old.example"));
        assert!(!shown.contains("hunter2") && !shown.contains("me\""));
        assert_eq!(source("a").folder(), "/");
    }

    #[test]
    fn line_breaks_can_not_smuggle_in_commands() {
        assert!(source("a").check().is_ok());
        let mut bad = source("a");
        bad.path = "/x\r\nDELE y".into();
        assert!(bad.check().is_err());
        let mut bad = source("a");
        bad.password = Some("x\ny".into());
        assert!(bad.check().is_err());
        for name in ["", ".", "..", "a/b", "a\nb"] {
            assert!(!good_name(name), "{name:?}");
        }
        assert!(good_name("server.properties"));
    }

    #[tokio::test]
    async fn private_addresses_are_refused_when_connecting() {
        for host in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"] {
            let e = dial(host, 22, false).await.unwrap_err();
            assert!(e.to_string().contains("private"), "{e}");
        }
    }

    #[test]
    fn a_node_copies_from_a_few_hosts_at_once_and_a_server_from_one() {
        let jobs = Jobs::default();
        let mut turns: Vec<_> = (0..MOST_IMPORTS)
            .map(|n| jobs.import(Uuid::from_u128(n as u128)).unwrap())
            .collect();
        assert!(jobs.import(Uuid::from_u128(0)).is_err());
        assert!(jobs.import(Uuid::from_u128(99)).is_err());
        turns.pop();
        assert!(jobs.import(Uuid::from_u128(0)).is_err());
        assert!(jobs.import(Uuid::from_u128(99)).is_ok());
    }

    #[tokio::test]
    async fn one_server_never_takes_every_turn() {
        let turns = Turns::<2>::default();
        let (one, two, three) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let now = async |server| {
            tokio::select! {
                biased;
                turn = turns.turn(server) => turn.ok(),
                _ = tokio::task::yield_now() => None,
            }
        };
        let first = now(one).await.unwrap();
        assert!(now(one).await.is_none());
        let second = now(two).await.unwrap();
        assert!(now(three).await.is_none());
        drop(first);
        assert!(now(two).await.is_none());
        assert!(now(three).await.is_some());
        drop(second);
        assert!(now(one).await.is_some());
        assert!(turns.servers.lock().unwrap().len() <= 1);
    }

    #[test]
    fn progress_without_a_total_is_unknown() {
        let progress = Progress::default();
        assert_eq!(progress.view()["bytes_total"], Value::Null);
        progress.total.store(5, Ordering::Relaxed);
        assert_eq!(progress.view()["bytes_total"], 5);
    }
}
