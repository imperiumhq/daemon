mod ask;
pub mod sessions;

use std::collections::HashMap;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode as HttpCode;
use axum::routing::post;
use axum::{Json, Router};
use daemon_core::safefs::Dir;
use nix::fcntl::OFlag;
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{Auth, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode, Version,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};
use uuid::Uuid;

use self::ask::{Answer, Asker, Proof};
use self::sessions::{Entrance, Guest, Revoked, Rights, Seat, Sessions, Ticket};
use crate::api::{Api, Reply, Shared};
use crate::files::VolumeFiles;
use crate::report::{Event, Reporter};
use crate::sftp_limit::{Held, Limiter};
use crate::sftp_users::{User, Users};
use crate::steady::keep_going;
use crate::store::Store;
use crate::within::{self, Last, Spot};

const SWEEP: Duration = Duration::from_secs(1);
const LOOK_AT_FILES_EVERY: u32 = 5;
const ASK_AGAIN: Duration = Duration::from_secs(10);
const LISTEN_AGAIN: Duration = Duration::from_secs(5);
const ACCEPT_AGAIN: Duration = Duration::from_millis(500);
const NAMES_AT_ONCE: usize = 200;
const MOST_LISTINGS: usize = 16;

pub fn host_key(path: &Path) -> crate::Result<PrivateKey> {
    match std::fs::read_to_string(path) {
        Ok(text) if !text.trim().is_empty() => {
            return PrivateKey::from_openssh(&text)
                .map_err(|e| crate::Error::Invalid(format!("{}: {e}", path.display())));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let seed: [u8; 32] = rand::random();
    let pair = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let key = PrivateKey::from(pair);
    let text = key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .map_err(|e| crate::Error::Runtime(e.to_string()))?;
    crate::settings::write_private(path, &text)?;
    info!(fingerprint = %key.fingerprint(Default::default()), "made a new sftp host key");
    Ok(key)
}

pub fn config(key: PrivateKey) -> russh::server::Config {
    let mut methods = MethodSet::empty();
    methods.push(MethodKind::Password);
    methods.push(MethodKind::PublicKey);
    russh::server::Config {
        server_id: russh::SshId::Standard(
            format!("SSH-2.0-imperiumd_{}", env!("CARGO_PKG_VERSION")).into(),
        ),
        methods,
        auth_rejection_time: std::time::Duration::from_secs(1),
        auth_rejection_time_initial: Some(std::time::Duration::from_millis(0)),
        max_auth_attempts: 6,
        keys: vec![key],
        inactivity_timeout: Some(std::time::Duration::from_secs(3600)),
        keepalive_interval: Some(std::time::Duration::from_secs(60)),
        nodelay: true,
        ..Default::default()
    }
}

#[derive(Default)]
pub struct Desk {
    pub sessions: Arc<Sessions>,
    listening: AtomicBool,
    shown: OnceLock<(u16, String)>,
}

impl Desk {
    pub fn facts(&self) -> Value {
        match self.shown.get() {
            Some((port, fingerprint)) => json!({
                "enabled": self.listening.load(Ordering::Relaxed),
                "port": port,
                "fingerprint": fingerprint,
            }),
            None => json!({"enabled": false}),
        }
    }
}

#[derive(Clone)]
pub struct Server {
    pub users: Arc<Users>,
    pub store: Store,
    pub limiter: Arc<crate::sftp_limit::Limiter>,
    pub activity: Arc<crate::activity::Activity>,
    pub desk: Arc<Desk>,
    pub reporter: Arc<Reporter>,
    asker: Option<Arc<Asker>>,
}

impl Server {
    pub fn new(
        users: Arc<Users>,
        store: Store,
        activity: Arc<crate::activity::Activity>,
        desk: Arc<Desk>,
        reporter: Arc<Reporter>,
    ) -> Self {
        Server {
            users,
            store,
            limiter: crate::sftp_limit::Limiter::new(Default::default()),
            activity,
            desk,
            asker: reporter.panel().map(|panel| Arc::new(Asker::new(panel))),
            reporter,
        }
    }

    pub async fn run(self, key: PrivateKey, listen: SocketAddr) {
        let fingerprint = key.fingerprint(Default::default()).to_string();
        let _ = self.desk.shown.set((listen.port(), fingerprint));
        let config = Arc::new(config(key));
        let watching = self.clone();
        tokio::spawn(keep_going("the look at SFTP sessions", move || {
            watching.clone().watch()
        }));
        keep_going("SFTP", move || {
            self.clone().listen(listen, Arc::clone(&config))
        })
        .await;
    }

    async fn listen(self, listen: SocketAddr, config: Arc<russh::server::Config>) {
        let mut server = self;
        let mut told = false;
        loop {
            match TcpListener::bind(listen).await {
                Ok(listener) => {
                    info!(%listen, "sftp listening");
                    told = false;
                    server.desk.listening.store(true, Ordering::Relaxed);
                    server.welcome(&listener, &config).await;
                }
                Err(e) if !told => {
                    told = true;
                    warn!(%listen, error = %e, "sftp can't listen yet, trying again");
                }
                Err(_) => {}
            }
            tokio::time::sleep(LISTEN_AGAIN).await;
        }
    }

    async fn welcome(&mut self, listener: &TcpListener, config: &Arc<russh::server::Config>) {
        let mut told = false;
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    told = false;
                    let connection = russh::server::Server::new_client(self, Some(peer));
                    let _ = stream.set_nodelay(true);
                    let caller = Caller {
                        stream,
                        too_long: Some(Box::pin(connection.link.too_long())),
                    };
                    let config = Arc::clone(config);
                    tokio::spawn(async move {
                        match russh::server::run_stream(config, caller, connection).await {
                            Ok(session) => {
                                if let Err(e) = session.await {
                                    debug!(%peer, error = %e, "an sftp connection ended");
                                }
                            }
                            Err(e) => debug!(%peer, error = %e, "no sftp connection was made"),
                        }
                    });
                }
                Err(e) => {
                    if !told {
                        told = true;
                        warn!(error = %e, "sftp can't take a connection right now");
                    }
                    tokio::time::sleep(ACCEPT_AGAIN).await;
                }
            }
        }
    }

    async fn watch(self) {
        let mut turn = 0u32;
        let mut asked: Option<Instant> = None;
        loop {
            tokio::time::sleep(SWEEP).await;
            turn = turn.wrapping_add(1);
            self.sweep(turn.is_multiple_of(LOOK_AT_FILES_EVERY));
            let sessions = &self.desk.sessions;
            let closed = sessions.close_silent(Instant::now());
            if closed > 0 {
                warn!(
                    closed,
                    "closed SFTP sessions, the panel has been silent for too long"
                );
            }
            if let Some(asker) = &self.asker
                && sessions.due(Instant::now())
                && asked.is_none_or(|at| at.elapsed() >= ASK_AGAIN)
            {
                asked = Some(Instant::now());
                let (asker, sessions) = (Arc::clone(asker), Arc::clone(sessions));
                tokio::spawn(async move { asker.check(&sessions).await });
            }
        }
    }

    fn sweep(&self, files_too: bool) {
        let guests = self.desk.sessions.guests();
        for guest in &guests {
            let server = guest.entrance.server;
            if self.store.gate(server).suspended()
                || (files_too && self.store.load(server).is_err())
            {
                guest.close();
            }
        }
        if files_too && guests.iter().any(|guest| guest.entrance.local.is_some()) {
            let all = self.users.all();
            self.desk
                .sessions
                .follow_local(|name| all.iter().find(|u| u.username == name).cloned());
        }
    }
}

pub fn routes() -> Router<Arc<Api>> {
    Router::new().route("/api/sftp/revoke", post(revoke))
}

#[derive(Deserialize)]
struct RevokeBody {
    sessions: Vec<Revoked>,
}

async fn revoke(State(api): Shared, Json(body): Json<RevokeBody>) -> Reply<HttpCode> {
    let closed = api.sftp.sessions.revoke(&body.sessions);
    if closed > 0 {
        info!(closed, "closed SFTP sessions because access changed");
    }
    Ok(HttpCode::NO_CONTENT)
}

struct Caller {
    stream: TcpStream,
    too_long: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl Caller {
    fn check(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        let over = match &mut self.too_long {
            Some(too_long) => too_long.as_mut().poll(cx).is_ready(),
            None => true,
        };
        if over {
            self.too_long = None;
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

impl AsyncRead for Caller {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        me.check(cx)?;
        Pin::new(&mut me.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Caller {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        me.check(cx)?;
        Pin::new(&mut me.stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

impl russh::server::Server for Server {
    type Handler = Connection;

    fn new_client(&mut self, peer: Option<SocketAddr>) -> Connection {
        Connection {
            link: self.limiter.connect(peer.map(|p| p.ip())),
            server: self.clone(),
            session: None,
            peer,
            seat: None,
            channels: HashMap::new(),
        }
    }
}

pub struct Connection {
    server: Server,
    link: crate::sftp_limit::Link,
    session: Option<crate::sftp_limit::Session>,
    peer: Option<SocketAddr>,
    seat: Option<Seat>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(seat) = self.seat.take() {
            self.server.reporter.session_ended(seat.guest.id);
        }
    }
}

impl Connection {
    fn ip(&self) -> Option<std::net::IpAddr> {
        self.peer.map(|p| p.ip().to_canonical())
    }

    fn address(&self) -> Option<String> {
        self.ip().map(|ip| ip.to_string())
    }

    fn refused(&self) -> bool {
        self.link.sent_away() || self.server.limiter.blocked(self.ip())
    }

    fn wrong(&self) -> Auth {
        self.server.limiter.failed(self.ip());
        Auth::reject()
    }

    async fn ask(&mut self, asker: &Asker, name: &str, proof: Proof<'_>) -> Auth {
        let ticket = self.server.desk.sessions.ticket();
        match asker.login(name, self.address().as_deref(), proof).await {
            Answer::No => self.wrong(),
            Answer::NotNow => Auth::reject(),
            Answer::Yes(grant) => {
                let entrance = Entrance {
                    name: grant.name,
                    server: grant.server,
                    user: Some(grant.user),
                    ip: self.address(),
                    rights: grant.rights,
                    recheck: Some(grant.recheck),
                    local: None,
                };
                self.enter(ticket, entrance)
            }
        }
    }

    async fn key_offered(&self, user: &str, key: &PublicKey) -> Auth {
        if self.refused() || !self.server.limiter.may_offer(self.ip()) {
            return Auth::reject();
        }
        let known = match &self.server.asker {
            Some(asker) => {
                let Ok(text) = key.to_openssh() else {
                    return Auth::reject();
                };
                let address = self.address();
                let answer = asker
                    .login(user, address.as_deref(), Proof::Offered(&text))
                    .await;
                matches!(answer, Answer::Yes(_))
            }
            None => self.server.users.check_key(user, key).is_some(),
        };
        match known {
            true => Auth::Accept,
            false => Auth::reject(),
        }
    }

    async fn key_proven(&mut self, user: &str, key: &PublicKey) -> Auth {
        if self.refused() {
            return Auth::reject();
        }
        if let Some(asker) = self.server.asker.clone() {
            let Ok(text) = key.to_openssh() else {
                return Auth::reject();
            };
            return self.ask(&asker, user, Proof::Signed(&text)).await;
        }
        let ticket = self.server.desk.sessions.ticket();
        let found = self.server.users.check_key(user, key);
        self.enter_local(ticket, found)
    }

    fn enter_local(&mut self, ticket: Ticket, user: Option<User>) -> Auth {
        let Some(user) = user else {
            return self.wrong();
        };
        let entrance = Entrance {
            name: user.username.clone(),
            server: user.server,
            user: None,
            ip: self.address(),
            rights: Rights::local(user.read_only),
            recheck: None,
            local: Some(user),
        };
        self.enter(ticket, entrance)
    }

    fn enter(&mut self, ticket: Ticket, entrance: Entrance) -> Auth {
        let store = &self.server.store;
        let Ok(spec) = store.load(entrance.server) else {
            return self.wrong();
        };
        if spec.suspended || store.gate(entrance.server).held() {
            return Auth::reject();
        }
        let who = match entrance.user {
            Some(user) => format!("{user}.{}", entrance.server),
            None => entrance.name.clone(),
        };
        let Some(session) = self.server.limiter.session(self.ip(), &who) else {
            debug!(user = %entrance.name, "sftp session limit reached");
            return Auth::reject();
        };
        let sessions = &self.server.desk.sessions;
        let Some(seat) = sessions.enter(ticket, entrance, Instant::now()) else {
            return Auth::reject();
        };
        let entrance = &seat.guest.entrance;
        debug!(user = %entrance.name, peer = ?self.peer, "sftp login");
        self.server
            .activity
            .record(
                entrance.server,
                crate::activity::Entry {
                    at: crate::crash::now(),
                    event: "server:sftp.login".into(),
                    user: Some(entrance.name.clone()),
                    ip: entrance.ip.clone(),
                    metadata: Value::Null,
                },
            )
            .ok();
        self.link.signed_in();
        self.session = Some(session);
        self.seat = Some(seat);
        Auth::Accept
    }
}

impl russh::server::Handler for Connection {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.refused() {
            return Ok(Auth::reject());
        }
        if let Some(asker) = self.server.asker.clone() {
            return Ok(self.ask(&asker, user, Proof::Password(password)).await);
        }
        let ticket = self.server.desk.sessions.ticket();
        let (users, name, pass) = (
            Arc::clone(&self.server.users),
            user.to_string(),
            password.to_string(),
        );
        let found = tokio::task::spawn_blocking(move || users.check_password(&name, &pass))
            .await
            .ok()
            .flatten();
        Ok(self.enter_local(ticket, found))
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(self.key_offered(user, offer.public_key).await)
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(self.key_proven(user, key.public_key).await)
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        if let Some(seat) = &self.seat {
            let guest = Arc::clone(&seat.guest);
            let handle = session.handle();
            tokio::spawn(async move {
                if guest.told_to_go().await {
                    let _ = handle
                        .disconnect(
                            russh::Disconnect::ByApplication,
                            "your access to this server changed, sign in again".into(),
                            "en".into(),
                        )
                        .await;
                }
            });
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.seat.is_none() || self.channels.len() >= 8 {
            reply
                .reject(russh::ChannelOpenFailure::ResourceShortage)
                .await;
            return Ok(());
        }
        reply.accept().await;
        self.channels.insert(channel.id(), channel);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(guest) = self.seat.as_ref().map(|seat| Arc::clone(&seat.guest)) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if name != "sftp" {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let Some(open) = self.channels.remove(&channel) else {
            return Err(russh::Error::WrongChannel);
        };
        let store = &self.server.store;
        let files = store
            .load(guest.entrance.server)
            .and_then(|spec| store.files(&spec));
        let Ok(files) = files else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        session.channel_success(channel)?;
        let sftp = Sftp {
            files,
            guest,
            limiter: Arc::clone(&self.server.limiter),
            handles: HashMap::new(),
            next: 0,
            notes: Some(Notes {
                activity: Arc::clone(&self.server.activity),
                reporter: Arc::clone(&self.server.reporter),
            }),
        };
        russh_sftp::server::run(open.into_stream(), sftp).await;
        Ok(())
    }
}

enum Open {
    File(std::fs::File),
    Dir(Listing),
}

struct Listing {
    dir: Dir,
    itself: bool,
    names: std::vec::IntoIter<OsString>,
}

impl Listing {
    fn read(dir: Dir) -> std::io::Result<Self> {
        Ok(Listing {
            names: dir.names()?.into_iter(),
            itself: true,
            dir,
        })
    }

    fn more(&mut self) -> std::io::Result<Vec<File>> {
        let mut out = Vec::new();
        if std::mem::take(&mut self.itself)
            && let Ok(meta) = within::about(&self.dir)
        {
            out.push(File::new(".", attrs(&meta)));
        }
        while out.len() < NAMES_AT_ONCE
            && let Some(name) = self.names.next()
        {
            let spot = Spot {
                dir: self.dir.try_clone()?,
                name,
            };
            if let Ok(meta) = spot.about() {
                out.push(File::new(spot.name.to_string_lossy(), attrs(&meta)));
            }
        }
        Ok(out)
    }
}

struct Notes {
    activity: Arc<crate::activity::Activity>,
    reporter: Arc<Reporter>,
}

pub struct Sftp {
    files: VolumeFiles,
    guest: Arc<Guest>,
    limiter: Arc<Limiter>,
    handles: HashMap<String, (Open, Held)>,
    next: u64,
    notes: Option<Notes>,
}

fn status(id: u32, code: StatusCode) -> Status {
    Status {
        id,
        status_code: code,
        error_message: code.to_string(),
        language_tag: "en-US".into(),
    }
}

fn io_code(e: &std::io::Error) -> StatusCode {
    match e.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

pub fn clean(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

fn attrs(meta: &std::fs::Metadata) -> FileAttributes {
    let mut attrs = FileAttributes::from(meta);
    attrs.uid = Some(988);
    attrs.gid = Some(988);
    attrs.user = Some("container".into());
    attrs.group = Some("container".into());
    attrs
}

fn from_here(link: &Path, target: &Path) -> PathBuf {
    let here: Vec<_> = link
        .parent()
        .into_iter()
        .flat_map(Path::components)
        .collect();
    let there: Vec<_> = target.components().collect();
    let same = here.iter().zip(&there).take_while(|(a, b)| a == b).count();
    let mut out: PathBuf = here[same..].iter().map(|_| "..").collect();
    out.extend(&there[same..]);
    match out.as_os_str().is_empty() {
        true => ".".into(),
        false => out,
    }
}

impl Sftp {
    pub fn new(root: PathBuf, rights: Rights, server: Uuid) -> Self {
        Sftp {
            files: VolumeFiles::new(root),
            guest: Guest::alone(server, rights),
            limiter: Limiter::new(Default::default()),
            handles: HashMap::new(),
            next: 0,
            notes: None,
        }
    }

    fn note(&self, event: &'static str, subject: String, properties: Value) {
        let Some(notes) = &self.notes else {
            return;
        };
        let guest = &self.guest.entrance;
        let (name, key) = match event {
            "sftp.mkdir" => ("server:sftp.create_directory", "directory"),
            "sftp.write" => ("server:sftp.write", "file"),
            "sftp.rename" => ("server:sftp.rename", "from"),
            _ => ("server:sftp.delete", "file"),
        };
        let mut metadata = properties.as_object().cloned().unwrap_or_default();
        let properties = metadata.clone();
        metadata.insert(key.into(), json!(subject));
        notes.activity.note(
            guest.server,
            name,
            Some(guest.name.clone()),
            Value::Object(metadata),
        );
        notes.reporter.did(
            self.guest.id,
            Event {
                server: guest.server,
                event,
                user: guest.user,
                ip: guest.ip.clone(),
                subject,
                properties,
            },
        );
    }

    fn may(&self, which: impl Fn(Rights) -> bool) -> Result<(), StatusCode> {
        match which(self.guest.rights()) {
            true => Ok(()),
            false => Err(StatusCode::PermissionDenied),
        }
    }

    fn readable(&self) -> Result<(), StatusCode> {
        self.may(|r| r.read)
    }

    fn visible(&self) -> Result<(), StatusCode> {
        self.may(|r| r.read || r.write || r.delete)
    }

    fn deletable(&self) -> Result<(), StatusCode> {
        self.may(|r| r.delete)?;
        self.changeable()
    }

    fn writable(&self) -> Result<(), StatusCode> {
        self.may(|r| r.write)?;
        self.changeable()
    }

    fn resize(&self, file: &std::fs::File, size: u64) -> Result<(), StatusCode> {
        let before = file.metadata().map_err(|e| io_code(&e))?.len();
        self.files
            .grow(size.saturating_sub(before))
            .map_err(|_| StatusCode::Failure)?;
        file.set_len(size).map_err(|e| io_code(&e))?;
        self.files.shrink(before.saturating_sub(size));
        Ok(())
    }

    fn find(&self, path: &str, last: Last) -> Result<PathBuf, StatusCode> {
        if path.len() > within::LONGEST_PATH {
            return Err(StatusCode::Failure);
        }
        let path = self
            .files
            .path(&clean(path))
            .map_err(|_| StatusCode::NoSuchFile)?;
        let root = self.files.root();
        let asked = path.strip_prefix(root).unwrap_or(Path::new(""));
        let inside = within::resolve(root, asked, last).map_err(|e| io_code(&e))?;
        let real = match inside.as_os_str().is_empty() {
            true => root.to_path_buf(),
            false => root.join(inside),
        };
        match self.files.denied(&real) {
            true => Err(StatusCode::NoSuchFile),
            false => Ok(real),
        }
    }

    fn spot(&self, path: &str, last: Last) -> Result<(PathBuf, Spot), StatusCode> {
        let real = self.find(path, last)?;
        let spot = self.files.at(&real).map_err(|e| io_code(&e))?;
        Ok((real, spot))
    }

    fn about(&self, path: &str, last: Last) -> Result<FileAttributes, StatusCode> {
        let real = self.find(path, last)?;
        let meta = match real == self.files.root() {
            true => self.files.folder(&real).and_then(|dir| within::about(&dir)),
            false => self.files.at(&real).and_then(|spot| spot.about()),
        };
        Ok(attrs(&meta.map_err(|e| io_code(&e))?))
    }

    fn changeable(&self) -> Result<(), StatusCode> {
        if self.files.suspended() || self.files.writable().is_err() {
            Err(StatusCode::PermissionDenied)
        } else {
            Ok(())
        }
    }

    fn hold(&self) -> Result<Held, StatusCode> {
        self.limiter
            .hold(self.guest.id, self.guest.entrance.server)
            .ok_or(StatusCode::Failure)
    }

    fn handle(&mut self, open: Open, held: Held) -> String {
        self.next += 1;
        let id = format!("{}-{}", self.guest.entrance.server.simple(), self.next);
        self.handles.insert(id.clone(), (open, held));
        id
    }

    fn file(&self, handle: &str) -> Result<&std::fs::File, StatusCode> {
        match self.handles.get(handle) {
            Some((Open::File(file), _)) => Ok(file),
            _ => Err(StatusCode::Failure),
        }
    }
}

impl russh_sftp::server::Handler for Sftp {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _ext: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        flags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let writing = flags.intersects(
            OpenFlags::WRITE | OpenFlags::APPEND | OpenFlags::CREATE | OpenFlags::TRUNCATE,
        );
        if writing {
            self.writable()?;
        }
        if !writing || flags.contains(OpenFlags::READ) {
            self.readable()?;
        }
        let held = self.hold()?;
        let (path, spot) = self.spot(&filename, Last::Follow)?;
        let mut how = match (
            flags.contains(OpenFlags::READ) || !writing,
            flags.intersects(OpenFlags::WRITE | OpenFlags::APPEND),
        ) {
            (true, true) => OFlag::O_RDWR,
            (false, true) => OFlag::O_WRONLY,
            (true, false) if !flags.contains(OpenFlags::TRUNCATE) => OFlag::O_RDONLY,
            _ => return Err(StatusCode::Failure),
        };
        for (flag, means) in [
            (OpenFlags::APPEND, OFlag::O_APPEND),
            (OpenFlags::TRUNCATE, OFlag::O_TRUNC),
            (OpenFlags::CREATE, OFlag::O_CREAT),
        ] {
            how.set(means, flags.contains(flag));
        }
        if flags.contains(OpenFlags::CREATE | OpenFlags::EXCLUDE) {
            how |= OFlag::O_EXCL;
        }
        let before = spot.bytes();
        let file = spot.open(how, 0o644).map_err(|e| io_code(&e))?;
        if flags.contains(OpenFlags::TRUNCATE) {
            self.files.shrink(before);
        }
        if writing {
            self.files.hand_over(&path);
            self.note("sftp.write", self.files.inside(&path), json!({}));
        }
        let handle = self.handle(Open::File(file), held);
        Ok(Handle { id, handle })
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        self.handles.remove(&handle);
        Ok(status(id, StatusCode::Ok))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        self.readable()?;
        let file = self.file(&handle)?;
        let mut buf = vec![0u8; len.min(256 * 1024) as usize];
        let n = file.read_at(&mut buf, offset).map_err(|e| io_code(&e))?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        self.writable()?;
        let file = self.file(&handle)?;
        let size = file.metadata().map_err(|e| io_code(&e))?.len();
        let end = offset.saturating_add(data.len() as u64);
        self.files
            .grow(end.saturating_sub(size))
            .map_err(|_| StatusCode::Failure)?;
        file.write_all_at(&data, offset).map_err(|e| io_code(&e))?;
        Ok(status(id, StatusCode::Ok))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.visible()?;
        let attrs = self.about(&path, Last::Keep)?;
        Ok(Attrs { id, attrs })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.visible()?;
        let attrs = self.about(&path, Last::Follow)?;
        Ok(Attrs { id, attrs })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        self.visible()?;
        let file = self.file(&handle)?;
        let meta = file.metadata().map_err(|e| io_code(&e))?;
        Ok(Attrs {
            id,
            attrs: attrs(&meta),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.writable()?;
        let real = self.find(&path, Last::Follow)?;
        if real == self.files.root() {
            if let Some(mode) = attrs.permissions {
                self.files
                    .folder(&real)
                    .and_then(|dir| dir.set_mode(mode & 0o777))
                    .map_err(|e| io_code(&e))?;
            }
            return Ok(status(id, StatusCode::Ok));
        }
        let spot = self.files.at(&real).map_err(|e| io_code(&e))?;
        if let Some(mode) = attrs.permissions {
            spot.chmod(mode & 0o777).map_err(|e| io_code(&e))?;
        }
        if let Some(size) = attrs.size {
            let file = spot.open(OFlag::O_WRONLY, 0).map_err(|e| io_code(&e))?;
            self.resize(&file, size)?;
        }
        Ok(status(id, StatusCode::Ok))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.writable()?;
        let file = self.file(&handle)?;
        if let Some(mode) = attrs.permissions {
            file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))
                .map_err(|e| io_code(&e))?;
        }
        if let Some(size) = attrs.size {
            self.resize(file, size)?;
        }
        Ok(status(id, StatusCode::Ok))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        self.readable()?;
        let real = self.find(&path, Last::Follow)?;
        let listings = self.handles.values();
        if listings
            .filter(|(open, _)| matches!(open, Open::Dir(_)))
            .count()
            >= MOST_LISTINGS
        {
            return Err(StatusCode::Failure);
        }
        let held = self.hold()?;
        let dir = self.files.folder(&real).map_err(|e| io_code(&e))?;
        let listing = tokio::task::spawn_blocking(move || Listing::read(dir))
            .await
            .map_err(|_| StatusCode::Failure)?
            .map_err(|e| io_code(&e))?;
        let handle = self.handle(Open::Dir(listing), held);
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        self.readable()?;
        let Some((Open::Dir(listing), _)) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::Failure);
        };
        let files = listing.more().map_err(|e| io_code(&e))?;
        match files.is_empty() {
            true => Err(StatusCode::Eof),
            false => Ok(Name { id, files }),
        }
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        self.deletable()?;
        let (_, spot) = self.spot(&filename, Last::Keep)?;
        let stat = spot.stat().map_err(|e| io_code(&e))?;
        if stat.is_dir() {
            return Err(StatusCode::Failure);
        }
        spot.remove_file().map_err(|e| io_code(&e))?;
        self.files.shrink(crate::quota::given_back(&stat));
        self.note("sftp.delete", clean(&filename), json!({}));
        Ok(status(id, StatusCode::Ok))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.writable()?;
        let (real, spot) = self.spot(&path, Last::Keep)?;
        spot.make_dir(0o755).map_err(|e| io_code(&e))?;
        self.files.hand_over(&real);
        self.note("sftp.mkdir", clean(&path), json!({}));
        Ok(status(id, StatusCode::Ok))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        self.deletable()?;
        let clean_path = clean(&path);
        if clean_path == "/" {
            return Err(StatusCode::PermissionDenied);
        }
        let (_, spot) = self.spot(&clean_path, Last::Keep)?;
        spot.remove_dir().map_err(|e| io_code(&e))?;
        self.note("sftp.delete", clean_path, json!({}));
        Ok(status(id, StatusCode::Ok))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        if path.len() > within::LONGEST_PATH {
            return Err(StatusCode::Failure);
        }
        Ok(Name {
            id,
            files: vec![File::dummy(clean(&path))],
        })
    }

    async fn rename(&mut self, id: u32, from: String, to: String) -> Result<Status, Self::Error> {
        self.writable()?;
        let (_, source) = self.spot(&from, Last::Keep)?;
        let (_, target) = self.spot(&to, Last::Keep)?;
        if target.exists() {
            return Err(StatusCode::Failure);
        }
        source.rename(&target).map_err(|e| io_code(&e))?;
        self.note("sftp.rename", clean(&from), json!({"to": clean(&to)}));
        Ok(status(id, StatusCode::Ok))
    }

    async fn readlink(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        self.visible()?;
        let (real, spot) = self.spot(&path, Last::Keep)?;
        let target = spot.read_link().map_err(|e| io_code(&e))?;
        let root = self.files.root();
        let inside = match target.strip_prefix(within::HOME) {
            Ok(rest) => clean(&rest.to_string_lossy()),
            Err(_) => real
                .parent()
                .unwrap_or(root)
                .join(target)
                .strip_prefix(root)
                .map(|p| clean(&p.to_string_lossy()))
                .unwrap_or_else(|_| "/".into()),
        };
        Ok(Name {
            id,
            files: vec![File::dummy(inside)],
        })
    }

    async fn symlink(
        &mut self,
        id: u32,
        link: String,
        target: String,
    ) -> Result<Status, Self::Error> {
        self.writable()?;
        let (link, spot) = self.spot(&link, Last::Keep)?;
        let target = self.find(&target, Last::Follow)?;
        spot.link_to(&from_here(&link, &target))
            .map_err(|e| io_code(&e))?;
        self.files.hand_over(&link);
        Ok(status(id, StatusCode::Ok))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::testing::FakePanel;
    use russh::server::{Handler as _, Server as _};
    use russh_sftp::server::Handler as _;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGsEuxc1+n4XeJSYg0kdn10ssuEF10L8qdwkUPn8FtHy";

    fn lone(users: Arc<Users>, store: Store, dir: &Path, reporter: Reporter) -> Server {
        let activity = crate::activity::Activity::new(dir.join("activity"));
        Server::new(
            users,
            store,
            Arc::new(activity),
            Arc::default(),
            Arc::new(reporter),
        )
    }

    fn game(store: &Store, suspended: bool) -> Uuid {
        let spec: crate::ServerSpec = serde_json::from_value(json!({
            "uuid": Uuid::new_v4(), "image": "a", "startup": "x", "suspended": suspended
        }))
        .unwrap();
        store.save(&spec).unwrap();
        store.gate(spec.uuid).set_suspended(suspended);
        spec.uuid
    }

    struct Paired {
        dir: tempfile::TempDir,
        panel: FakePanel,
        store: Store,
        server: Server,
    }

    impl Paired {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let panel = FakePanel::start().await;
            let store = Store::open(dir.path().join("games")).unwrap();
            let users = Arc::new(Users::new(dir.path().join("users.json")));
            let reporter = Reporter::open(dir.path().join("reports"), Some(panel.client()));
            let server = lone(users, store.clone(), dir.path(), reporter.unwrap());
            Paired {
                dir,
                panel,
                store,
                server,
            }
        }

        fn lets_in(&self, server: Uuid, write: bool) {
            self.panel.reply(
                "/api/daemon/sftp/auth",
                json!({
                    "server": server, "user": Uuid::from_u128(1), "username": "lucky",
                    "permissions": [], "read": true, "write": write, "delete": false,
                    "recheckSecs": 60
                }),
            );
        }

        fn connect(&mut self) -> Connection {
            self.server
                .new_client(Some("203.0.113.4:4000".parse().unwrap()))
        }
    }

    async fn signs_in(connection: &mut Connection) -> bool {
        let answer = connection.auth_password("lucky.a1b2", "secret").await;
        matches!(answer.unwrap(), Auth::Accept)
    }

    #[tokio::test]
    async fn with_a_panel_only_the_panel_decides() {
        let mut lab = Paired::new().await;
        let game = game(&lab.store, false);
        let name = format!("steve.{}", &game.simple().to_string()[..8]);
        lab.server
            .users
            .set(
                game,
                &name,
                crate::sftp_users::Change {
                    password: Some("a long password".into()),
                    keys: None,
                    read_only: None,
                },
            )
            .unwrap();
        lab.panel.answer(403);
        let mut own = lab.connect();
        let answer = own.auth_password(&name, "a long password").await.unwrap();
        assert!(!matches!(answer, Auth::Accept));

        lab.panel.answer(200);
        lab.lets_in(game, true);
        let mut connection = lab.connect();
        assert!(signs_in(&mut connection).await);
        let seat = connection.seat.as_ref().unwrap();
        assert_eq!(seat.guest.entrance.server, game);
        assert_eq!(seat.guest.entrance.ip.as_deref(), Some("203.0.113.4"));
        assert!(!seat.guest.rights().delete);
        assert_eq!(lab.server.activity.list(game, 5, None).len(), 1);

        lab.panel.answer(500);
        assert!(!signs_in(&mut lab.connect()).await);
        assert!(lab.dir.path().join("users.json").exists());
    }

    #[tokio::test]
    async fn a_key_is_only_accepted_with_a_yes_for_the_proof() {
        let mut lab = Paired::new().await;
        let game = game(&lab.store, false);
        lab.lets_in(game, true);
        let key = PublicKey::from_openssh(KEY).unwrap();
        let mut connection = lab.connect();
        let offered = connection.key_offered("lucky.a1b2", &key).await;
        assert!(matches!(offered, Auth::Accept));
        assert!(connection.seat.is_none());
        lab.panel.answer(403);
        let proven = connection.key_proven("lucky.a1b2", &key).await;
        assert!(!matches!(proven, Auth::Accept));
        assert!(connection.seat.is_none());
        lab.panel.answer(200);
        let proven = connection.key_proven("lucky.a1b2", &key).await;
        assert!(matches!(proven, Auth::Accept));
        let asked = lab.panel.taken("/api/daemon/sftp/auth");
        assert_eq!(asked[0]["probe"], true);
        assert_eq!(asked[0]["publicKey"], KEY);
        assert_eq!(asked[1].get("probe"), None);
    }

    #[tokio::test]
    async fn suspended_and_missing_servers_let_nobody_in() {
        let mut lab = Paired::new().await;
        let off = game(&lab.store, true);
        lab.lets_in(off, true);
        assert!(!signs_in(&mut lab.connect()).await);
        lab.lets_in(Uuid::new_v4(), true);
        assert!(!signs_in(&mut lab.connect()).await);
    }

    #[tokio::test]
    async fn sessions_end_when_their_server_is_suspended_or_gone() {
        let mut lab = Paired::new().await;
        let (one, two) = (game(&lab.store, false), game(&lab.store, false));
        lab.lets_in(one, true);
        let mut first = lab.connect();
        assert!(signs_in(&mut first).await);
        lab.lets_in(two, true);
        let mut second = lab.connect();
        assert!(signs_in(&mut second).await);
        let closed = |c: &Connection| c.seat.as_ref().unwrap().guest.is_closed();
        lab.server.sweep(true);
        assert!(!closed(&first) && !closed(&second));
        lab.store.gate(one).set_suspended(true);
        lab.server.sweep(false);
        assert!(closed(&first) && !closed(&second));
        lab.store.remove(two, true).unwrap();
        lab.server.sweep(true);
        assert!(closed(&second));
    }

    #[tokio::test]
    async fn a_revoked_session_can_not_touch_what_it_had_open() {
        let mut lab = Paired::new().await;
        let game = game(&lab.store, false);
        lab.lets_in(game, true);
        let mut connection = lab.connect();
        assert!(signs_in(&mut connection).await);
        let guest = Arc::clone(&connection.seat.as_ref().unwrap().guest);
        let files = lab.store.files(&lab.store.load(game).unwrap()).unwrap();
        files.write("a.txt", b"hello").unwrap();
        let mut sftp = Sftp {
            files,
            guest,
            limiter: Arc::clone(&lab.server.limiter),
            handles: HashMap::new(),
            next: 0,
            notes: None,
        };
        let flags = OpenFlags::READ | OpenFlags::WRITE;
        let handle = sftp
            .open(1, "/a.txt".into(), flags, FileAttributes::default())
            .await
            .unwrap()
            .handle;
        assert!(sftp.read(2, handle.clone(), 0, 5).await.is_ok());
        let everyone = Revoked {
            user: None,
            server: Some(game),
        };
        lab.server.desk.sessions.revoke(&[everyone]);
        let denied = StatusCode::PermissionDenied;
        assert_eq!(
            sftp.read(3, handle.clone(), 0, 5).await.unwrap_err(),
            denied
        );
        assert_eq!(
            sftp.write(4, handle, 0, b"x".to_vec()).await.unwrap_err(),
            denied
        );
        assert_eq!(sftp.stat(5, "/".into()).await.unwrap_err(), denied);
    }

    #[tokio::test]
    async fn each_right_opens_its_own_doors() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::write(root.join("a.txt"), b"hello").unwrap();
        let with = |read, write, delete| {
            let rights = Rights {
                read,
                write,
                delete,
            };
            Sftp::new(root.clone(), rights, Uuid::new_v4())
        };
        let a = || "/a.txt".to_string();
        let plain = FileAttributes::default;
        let mut reads = with(true, false, false);
        assert!(reads.open(1, a(), OpenFlags::READ, plain()).await.is_ok());
        assert!(reads.open(1, a(), OpenFlags::WRITE, plain()).await.is_err());
        assert!(reads.remove(1, a()).await.is_err());
        assert!(reads.opendir(1, "/".into()).await.is_ok());

        let mut writes = with(false, true, false);
        assert!(writes.open(1, a(), OpenFlags::READ, plain()).await.is_err());
        let both = OpenFlags::READ | OpenFlags::WRITE;
        assert!(writes.open(1, a(), both, plain()).await.is_err());
        assert!(writes.open(1, a(), OpenFlags::WRITE, plain()).await.is_ok());
        assert!(writes.stat(1, a()).await.is_ok());
        assert!(writes.opendir(1, "/".into()).await.is_err());
        assert!(writes.mkdir(1, "/new".into(), plain()).await.is_ok());
        assert!(writes.rmdir(1, "/new".into()).await.is_err());

        let mut deletes = with(false, false, true);
        assert!(deletes.rmdir(1, "/new".into()).await.is_ok());
        assert!(deletes.rename(1, a(), "/b.txt".into()).await.is_err());
        assert!(deletes.remove(1, a()).await.is_ok());

        let mut nothing = with(false, false, false);
        assert!(nothing.lstat(1, "/".into()).await.is_err());
    }

    #[tokio::test]
    async fn a_big_folder_is_listed_in_pieces() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        for n in 0..NAMES_AT_ONCE + 5 {
            std::fs::write(root.join(format!("{n}")), b"").unwrap();
        }
        let mut sftp = Sftp::new(root, Rights::ALL, Uuid::new_v4());
        let handle = sftp.opendir(1, "/".into()).await.unwrap().handle;
        let first = sftp.readdir(2, handle.clone()).await.unwrap();
        assert_eq!(first.files.len(), NAMES_AT_ONCE);
        let second = sftp.readdir(3, handle.clone()).await.unwrap();
        assert_eq!(second.files.len(), 6);
        assert_eq!(sftp.readdir(4, handle).await.unwrap_err(), StatusCode::Eof);
    }

    #[tokio::test]
    async fn open_files_and_listings_are_limited_and_given_back() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::write(root.join("a"), b"hello").unwrap();
        let most = crate::sftp_limit::Limits::default().handles_per_session;
        let mut sftp = Sftp::new(root.clone(), Rights::ALL, Uuid::new_v4());
        let new = OpenFlags::WRITE | OpenFlags::CREATE;
        let plain = FileAttributes::default;
        let mut last = String::new();
        for n in 0..5000 {
            let opened = sftp.open(1, "/a".into(), OpenFlags::READ, plain()).await;
            match n < most {
                true => last = opened.unwrap().handle,
                false => assert_eq!(opened.unwrap_err(), StatusCode::Failure),
            }
        }
        let refused = sftp.open(1, "/new".into(), new, plain()).await;
        assert_eq!(refused.unwrap_err(), StatusCode::Failure);
        assert!(!root.join("new").exists());
        assert_eq!(sftp.handles.len(), most);
        assert_eq!(
            sftp.read(1, last.clone(), 0, 5).await.unwrap().data,
            b"hello"
        );
        sftp.close(1, last).await.unwrap();
        assert!(
            sftp.open(1, "/a".into(), OpenFlags::READ, plain())
                .await
                .is_ok()
        );

        let mut lists = Sftp::new(root, Rights::ALL, Uuid::new_v4());
        for _ in 0..MOST_LISTINGS {
            lists.opendir(1, "/".into()).await.unwrap();
        }
        assert!(lists.opendir(1, "/".into()).await.is_err());
        assert!(
            lists
                .open(1, "/a".into(), OpenFlags::READ, plain())
                .await
                .is_ok()
        );
        assert!(lists.opendir(1, "/none".into()).await.is_err());
    }

    #[tokio::test]
    async fn very_long_paths_are_refused_with_an_answer() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let mut sftp = Sftp::new(root, Rights::ALL, Uuid::new_v4());
        for path in ["a/".repeat(100_000), "a/".repeat(2048), "n".repeat(300)] {
            let plain = FileAttributes::default;
            assert!(sftp.stat(1, path.clone()).await.is_err());
            assert!(sftp.mkdir(1, path.clone(), plain()).await.is_err());
            assert!(sftp.opendir(1, path.clone()).await.is_err());
        }
        let far = "a/".repeat(100_000);
        assert!(sftp.symlink(1, "/x".into(), far).await.is_err());
        assert!(sftp.realpath(1, "a/".repeat(100_000)).await.is_err());
        assert!(sftp.stat(1, "/".into()).await.is_ok());
    }

    struct Anyone;

    impl russh::client::Handler for Anyone {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    #[tokio::test]
    async fn connections_that_never_sign_in_make_room_and_the_others_stay() {
        use tokio::io::AsyncReadExt;

        let mut lab = Paired::new().await;
        let game = game(&lab.store, false);
        lab.lets_in(game, true);
        lab.server.limiter = Limiter::new(crate::sftp_limit::Limits {
            waiting_each: 1,
            patience: Duration::from_secs(3600),
            ..Default::default()
        });
        let key = host_key(&lab.dir.path().join("host_key")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut server = lab.server.clone();
        let config = Arc::new(config(key));
        tokio::spawn(async move { server.welcome(&listener, &config).await });

        let ours = Arc::new(russh::client::Config::default());
        let mut inside = russh::client::connect(ours, address, Anyone).await.unwrap();
        let signed_in = inside.authenticate_password("lucky.a1b2", "secret").await;
        assert!(signed_in.unwrap().success());
        let mut first = TcpStream::connect(address).await.unwrap();
        let mut hello = [0; 8];
        first.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"SSH-2.0-");
        let mut second = TcpStream::connect(address).await.unwrap();
        second.read_exact(&mut hello).await.unwrap();
        let mut rest = Vec::new();
        let _ = first.read_to_end(&mut rest).await;
        assert!(inside.channel_open_session().await.is_ok());
    }

    #[tokio::test]
    async fn a_connection_without_a_login_is_closed_after_a_while() {
        use tokio::io::AsyncReadExt;

        let mut lab = Paired::new().await;
        lab.server.limiter = Limiter::new(crate::sftp_limit::Limits {
            patience: Duration::from_millis(20),
            ..Default::default()
        });
        let key = host_key(&lab.dir.path().join("host_key")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut server = lab.server.clone();
        let config = Arc::new(config(key));
        tokio::spawn(async move { server.welcome(&listener, &config).await });
        for says in [&b""[..], b"SSH-2.0-idle\r\n"] {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, says).await;
            let mut all = Vec::new();
            let _ = stream.read_to_end(&mut all).await;
        }
    }

    #[test]
    fn a_host_key_is_never_replaced_when_it_can_not_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host_key");
        std::fs::write(&path, "not a key").unwrap();
        assert!(host_key(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a key");
        std::fs::write(&path, "").unwrap();
        let made = host_key(&path).unwrap();
        assert_eq!(host_key(&path).unwrap().public_key(), made.public_key());
        let folder = dir.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        assert!(host_key(&folder).is_err());
    }

    #[test]
    fn the_desk_shows_the_port_and_the_key() {
        let desk = Desk::default();
        assert_eq!(desk.facts(), json!({"enabled": false}));
        desk.shown.set((2022, "SHA256:x".into())).unwrap();
        assert_eq!(
            desk.facts(),
            json!({"enabled": false, "port": 2022, "fingerprint": "SHA256:x"})
        );
    }

    #[test]
    fn paths_stay_under_the_root() {
        assert_eq!(clean(""), "/");
        assert_eq!(clean("."), "/");
        assert_eq!(clean("../../etc/passwd"), "/etc/passwd");
        assert_eq!(clean("/plugins/./a/../b.jar"), "/plugins/b.jar");
    }

    #[test]
    fn host_keys_are_made_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sftp/host_key");
        let one = host_key(&path).unwrap();
        let two = host_key(&path).unwrap();
        assert_eq!(one.public_key(), two.public_key());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[tokio::test]
    async fn symlinks_out_of_the_volume_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let root = base.join("vol");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(base.join("secret"), b"x").unwrap();
        std::os::unix::fs::symlink(base.join("secret"), root.join("leak")).unwrap();
        std::fs::write(root.join("ok.txt"), b"fine").unwrap();
        let mut sftp = Sftp::new(root.clone(), Rights::ALL, Uuid::new_v4());
        let err = sftp
            .open(
                1,
                "/leak".into(),
                OpenFlags::READ,
                FileAttributes::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err, StatusCode::PermissionDenied);
        let handle = sftp
            .open(
                2,
                "../../ok.txt".into(),
                OpenFlags::READ,
                FileAttributes::default(),
            )
            .await
            .unwrap();
        let data = sftp.read(3, handle.handle.clone(), 0, 64).await.unwrap();
        assert_eq!(data.data, b"fine");

        let mut ro = Sftp::new(root, Rights::local(true), Uuid::new_v4());
        assert_eq!(
            ro.remove(4, "/ok.txt".into()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );
    }

    #[tokio::test]
    async fn new_files_are_made_in_the_server_folder_only() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let root = base.join("vol");
        std::fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(base.join("elsewhere"), root.join("link")).unwrap();
        let mut sftp = Sftp::new(root.clone(), Rights::ALL, Uuid::new_v4());
        let new = OpenFlags::WRITE | OpenFlags::CREATE;
        for flags in [
            new,
            new | OpenFlags::TRUNCATE,
            new | OpenFlags::EXCLUDE,
            OpenFlags::APPEND | OpenFlags::CREATE,
            OpenFlags::CREATE,
        ] {
            let opened = sftp
                .open(1, "/link".into(), flags, FileAttributes::default())
                .await;
            assert!(opened.is_err());
        }
        assert!(!base.join("elsewhere").exists());
        let made = sftp
            .open(2, "/new.txt".into(), new, FileAttributes::default())
            .await;
        assert!(made.is_ok());
        assert!(root.join("new.txt").is_file());
    }

    #[tokio::test]
    async fn links_inside_the_server_work_over_sftp() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap().join("vol");
        std::fs::create_dir_all(root.join("logs")).unwrap();
        std::fs::write(root.join("logs/a.log"), b"line").unwrap();
        std::os::unix::fs::symlink("/home/container/logs", root.join("game")).unwrap();
        std::os::unix::fs::symlink("logs/later", root.join("later")).unwrap();
        let mut sftp = Sftp::new(root.clone(), Rights::ALL, Uuid::new_v4());
        let plain = FileAttributes::default;
        let read = sftp
            .open(1, "/game/a.log".into(), OpenFlags::READ, plain())
            .await
            .unwrap();
        assert_eq!(sftp.read(1, read.handle, 0, 9).await.unwrap().data, b"line");
        assert!(sftp.opendir(1, "/game".into()).await.is_ok());
        assert!(sftp.stat(1, "/game".into()).await.unwrap().attrs.is_dir());
        let new = OpenFlags::WRITE | OpenFlags::CREATE;
        assert!(sftp.open(1, "/later".into(), new, plain()).await.is_ok());
        assert!(root.join("logs/later").is_file());

        sftp.symlink(1, "/logs/up".into(), "/later".into())
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_link(root.join("logs/up")).unwrap(),
            Path::new("later")
        );
        sftp.symlink(1, "/logs/root".into(), "/".into())
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_link(root.join("logs/root")).unwrap(),
            Path::new("..")
        );
        let shown = sftp.readlink(1, "/game".into()).await.unwrap();
        assert_eq!(shown.files[0].filename, "/logs");
    }

    #[tokio::test]
    async fn every_request_stays_in_the_server_folder() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let root = base.join("vol");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(base.join("outside/empty")).unwrap();
        std::fs::write(base.join("outside/x"), b"host").unwrap();
        std::os::unix::fs::symlink(base.join("outside"), root.join("out")).unwrap();
        std::os::unix::fs::symlink(base.join("outside/x"), root.join("x")).unwrap();
        std::fs::write(root.join("mine"), b"m").unwrap();
        let before = std::fs::metadata(base.join("outside/x")).unwrap();
        let mut sftp = Sftp::new(root.clone(), Rights::ALL, Uuid::new_v4());
        let plain = FileAttributes::default;
        let (x, new) = (|| "/out/x".to_string(), || "/out/new".to_string());
        for path in ["/x", "/out/x", "/out/new"] {
            for flags in [
                OpenFlags::READ,
                OpenFlags::WRITE,
                OpenFlags::WRITE | OpenFlags::TRUNCATE,
                OpenFlags::WRITE | OpenFlags::CREATE,
            ] {
                assert!(sftp.open(1, path.into(), flags, plain()).await.is_err());
            }
        }
        let changed = FileAttributes {
            permissions: Some(0o777),
            size: Some(0),
            ..plain()
        };
        for path in ["/x", "/out/x", "/out"] {
            assert!(sftp.setstat(1, path.into(), changed.clone()).await.is_err());
            assert!(sftp.stat(1, path.into()).await.is_err());
        }
        assert!(sftp.lstat(1, x()).await.is_err());
        assert!(sftp.lstat(1, "/x".into()).await.is_ok());
        assert!(sftp.opendir(1, "/out".into()).await.is_err());
        assert!(sftp.remove(1, x()).await.is_err());
        assert!(sftp.mkdir(1, new(), plain()).await.is_err());
        assert!(sftp.rmdir(1, "/out/empty".into()).await.is_err());
        assert!(sftp.rename(1, x(), "/y".into()).await.is_err());
        assert!(sftp.rename(1, "/mine".into(), new()).await.is_err());
        assert!(sftp.readlink(1, x()).await.is_err());
        assert!(sftp.symlink(1, new(), "/mine".into()).await.is_err());
        assert!(sftp.symlink(1, "/z".into(), x()).await.is_err());
        let after = std::fs::metadata(base.join("outside/x")).unwrap();
        assert_eq!(after.permissions(), before.permissions());
        assert_eq!(std::fs::read(base.join("outside/x")).unwrap(), b"host");
        assert_eq!(std::fs::read_dir(base.join("outside")).unwrap().count(), 2);
        assert!(sftp.remove(1, "/x".into()).await.is_ok());
        assert!(base.join("outside/x").exists());
    }

    #[tokio::test]
    async fn guessing_passwords_gets_an_address_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("games")).unwrap();
        let uuid = Uuid::new_v4();
        let spec: crate::ServerSpec = serde_json::from_value(serde_json::json!({
            "uuid": uuid,
            "name": "limits",
            "image": "alpine",
            "startup": "true"
        }))
        .unwrap();
        store.save(&spec).unwrap();
        let users = Arc::new(Users::new(dir.path().join("users.json")));
        let name = format!("steve.{}", &uuid.simple().to_string()[..8]);
        users
            .set(
                uuid,
                &name,
                crate::sftp_users::Change {
                    password: Some("a long password".into()),
                    keys: None,
                    read_only: None,
                },
            )
            .unwrap();
        let mut server = lone(users, store, dir.path(), Reporter::default());
        server.limiter = crate::sftp_limit::Limiter::new(crate::sftp_limit::Limits {
            failures: 3,
            sessions_per_user: 1,
            ..Default::default()
        });
        let peer = Some("203.0.113.7:50000".parse().unwrap());
        let mut first = server.new_client(peer);
        assert!(matches!(
            first.auth_password(&name, "a long password").await.unwrap(),
            Auth::Accept
        ));
        let mut second = server.new_client(Some("203.0.113.8:50000".parse().unwrap()));
        assert!(!matches!(
            second
                .auth_password(&name, "a long password")
                .await
                .unwrap(),
            Auth::Accept
        ));
        drop(first);

        let mut guesser = server.new_client(peer);
        for _ in 0..3 {
            assert!(!matches!(
                guesser.auth_password(&name, "wrong guess").await.unwrap(),
                Auth::Accept
            ));
        }
        assert!(!matches!(
            guesser
                .auth_password(&name, "a long password")
                .await
                .unwrap(),
            Auth::Accept
        ));
        let mut elsewhere = server.new_client(Some("203.0.113.9:50000".parse().unwrap()));
        assert!(matches!(
            elsewhere
                .auth_password(&name, "a long password")
                .await
                .unwrap(),
            Auth::Accept
        ));
    }
}
