use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use russh::keys::{PrivateKey, PublicKey};
use russh::server::{Auth, Msg, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode, Version,
};
use tracing::{debug, info};
use uuid::Uuid;

use crate::files::VolumeFiles;
use crate::sftp_users::{User, Users};
use crate::store::Store;

pub fn host_key(path: &Path) -> crate::Result<PrivateKey> {
    if let Ok(text) = std::fs::read_to_string(path) {
        return PrivateKey::from_openssh(&text)
            .map_err(|e| crate::Error::Invalid(format!("{}: {e}", path.display())));
    }
    let seed: [u8; 32] = rand::random();
    let pair = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let key = PrivateKey::from(pair);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let text = key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .map_err(|e| crate::Error::Runtime(e.to_string()))?;
    std::fs::write(path, text.as_bytes())?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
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

#[derive(Clone)]
pub struct Server {
    pub users: Arc<Users>,
    pub store: Store,
    pub limiter: Arc<crate::sftp_limit::Limiter>,
    pub activity: Arc<crate::activity::Activity>,
}

pub async fn run(server: Server, key: PrivateKey, listen: SocketAddr) -> crate::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    info!(%listen, "sftp listening");
    let mut server = server;
    russh::server::Server::run_on_socket(&mut server, Arc::new(config(key)), &listener)
        .await
        .map_err(|e| crate::Error::Runtime(e.to_string()))
}

impl russh::server::Server for Server {
    type Handler = Connection;

    fn new_client(&mut self, peer: Option<SocketAddr>) -> Connection {
        Connection {
            users: Arc::clone(&self.users),
            store: self.store.clone(),
            link: self.limiter.connect(),
            limiter: Arc::clone(&self.limiter),
            activity: Arc::clone(&self.activity),
            session: None,
            peer,
            user: None,
            channels: HashMap::new(),
        }
    }
}

pub struct Connection {
    users: Arc<Users>,
    store: Store,
    limiter: Arc<crate::sftp_limit::Limiter>,
    activity: Arc<crate::activity::Activity>,
    link: Option<crate::sftp_limit::Link>,
    session: Option<crate::sftp_limit::Session>,
    peer: Option<SocketAddr>,
    user: Option<User>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl Connection {
    fn ip(&self) -> Option<std::net::IpAddr> {
        self.peer.map(|p| p.ip())
    }

    fn refused(&self) -> bool {
        self.link.is_none() || self.limiter.blocked(self.ip())
    }

    fn accept(&mut self, user: Option<User>) -> Auth {
        let Some(user) = user.filter(|u| self.store.load(u.server).is_ok()) else {
            self.limiter.failed(self.ip());
            return Auth::reject();
        };
        let Some(session) = self.limiter.session(self.ip(), &user.username) else {
            debug!(user = %user.username, "sftp session limit reached");
            return Auth::reject();
        };
        debug!(user = %user.username, peer = ?self.peer, "sftp login");
        self.activity
            .record(
                user.server,
                crate::activity::Entry {
                    at: crate::crash::now(),
                    event: "server:sftp.login".into(),
                    user: Some(user.username.clone()),
                    ip: self.ip().map(|ip| ip.to_string()),
                    metadata: serde_json::Value::Null,
                },
            )
            .ok();
        self.session = Some(session);
        self.user = Some(user);
        Auth::Accept
    }
}

impl russh::server::Handler for Connection {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.refused() {
            return Ok(Auth::reject());
        }
        let (users, name, pass) = (
            Arc::clone(&self.users),
            user.to_string(),
            password.to_string(),
        );
        let found = tokio::task::spawn_blocking(move || users.check_password(&name, &pass))
            .await
            .ok()
            .flatten();
        Ok(self.accept(found))
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if self.refused() {
            return Ok(Auth::reject());
        }
        Ok(match self.users.check_key(user, key) {
            Some(_) => Auth::Accept,
            None => Auth::reject(),
        })
    }

    async fn auth_publickey(&mut self, user: &str, key: &PublicKey) -> Result<Auth, Self::Error> {
        if self.refused() {
            return Ok(Auth::reject());
        }
        let found = self.users.check_key(user, key);
        Ok(self.accept(found))
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.user.is_none() || self.channels.len() >= 8 {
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
        let Some(user) = self.user.clone() else {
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
        let files = self
            .store
            .load(user.server)
            .and_then(|spec| self.store.files(&spec));
        let Ok(files) = files else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        session.channel_success(channel)?;
        let mut sftp = Sftp::new(files.root().to_path_buf(), user.read_only, user.server);
        sftp.files = files;
        sftp.activity = Some((Arc::clone(&self.activity), user.username.clone()));
        russh_sftp::server::run(open.into_stream(), sftp).await;
        Ok(())
    }
}

enum Open {
    File(std::fs::File),
    Dir(Option<Vec<File>>),
}

pub struct Sftp {
    files: VolumeFiles,
    read_only: bool,
    server: Uuid,
    handles: HashMap<String, Open>,
    next: u64,
    activity: Option<(Arc<crate::activity::Activity>, String)>,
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

impl Sftp {
    pub fn new(root: PathBuf, read_only: bool, server: Uuid) -> Self {
        Sftp {
            files: VolumeFiles::new(root),
            read_only,
            server,
            handles: HashMap::new(),
            next: 0,
            activity: None,
        }
    }

    fn note(&self, event: &str, metadata: serde_json::Value) {
        if let Some((activity, user)) = &self.activity {
            activity.note(self.server, event, Some(user.clone()), metadata);
        }
    }

    fn resolve(&self, path: &str) -> Result<PathBuf, StatusCode> {
        let path = clean(path);
        if path == "/" {
            return Ok(self.files.root().to_path_buf());
        }
        let real = self.files.real(&path).map_err(|_| StatusCode::NoSuchFile)?;
        if let Ok(meta) = std::fs::symlink_metadata(&real)
            && meta.file_type().is_symlink()
        {
            let target = std::fs::canonicalize(&real).map_err(|_| StatusCode::NoSuchFile)?;
            if !target.starts_with(self.files.root()) {
                return Err(StatusCode::PermissionDenied);
            }
            return Ok(target);
        }
        Ok(real)
    }

    fn writable(&self) -> Result<(), StatusCode> {
        if self.read_only || self.files.suspended() || self.files.writable().is_err() {
            Err(StatusCode::PermissionDenied)
        } else {
            Ok(())
        }
    }

    fn handle(&mut self, open: Open) -> String {
        self.next += 1;
        let id = format!("{}-{}", self.server.simple(), self.next);
        self.handles.insert(id.clone(), open);
        id
    }

    fn listing(&self, dir: &Path) -> Result<Vec<File>, StatusCode> {
        let mut out = vec![];
        if let Ok(meta) = std::fs::metadata(dir) {
            out.push(File::new(".", attrs(&meta)));
        }
        let entries = std::fs::read_dir(dir).map_err(|e| io_code(&e))?;
        for entry in entries.filter_map(|e| e.ok()) {
            if let Ok(meta) = std::fs::symlink_metadata(entry.path()) {
                out.push(File::new(entry.file_name().to_string_lossy(), attrs(&meta)));
            }
        }
        Ok(out)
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
        let path = match self.resolve(&filename) {
            Ok(path) => path,
            Err(StatusCode::NoSuchFile) if flags.contains(OpenFlags::CREATE) => self
                .files
                .real_new(&clean(&filename))
                .map_err(|_| StatusCode::NoSuchFile)?,
            Err(e) => return Err(e),
        };
        if path == self.files.root() || path.is_dir() {
            return Err(StatusCode::Failure);
        }
        let mut options = std::fs::OpenOptions::new();
        options
            .read(flags.contains(OpenFlags::READ) || !writing)
            .write(flags.intersects(OpenFlags::WRITE | OpenFlags::APPEND))
            .append(flags.contains(OpenFlags::APPEND))
            .truncate(flags.contains(OpenFlags::TRUNCATE));
        if flags.contains(OpenFlags::CREATE) {
            if flags.contains(OpenFlags::EXCLUDE) {
                options.create_new(true);
            } else {
                options.create(true);
            }
        }
        let before = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let file = options.open(&path).map_err(|e| io_code(&e))?;
        if flags.contains(OpenFlags::TRUNCATE) {
            self.files.shrink(before);
        }
        if writing {
            self.files.hand_over(&path);
            self.note(
                "server:sftp.write",
                serde_json::json!({"file": self.files.inside(&path)}),
            );
        }
        let handle = self.handle(Open::File(file));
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
        let Some(Open::File(file)) = self.handles.get(&handle) else {
            return Err(StatusCode::Failure);
        };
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
        let Some(Open::File(file)) = self.handles.get(&handle) else {
            return Err(StatusCode::Failure);
        };
        let size = file.metadata().map_err(|e| io_code(&e))?.len();
        let end = offset.saturating_add(data.len() as u64);
        self.files
            .grow(end.saturating_sub(size))
            .map_err(|_| StatusCode::Failure)?;
        file.write_all_at(&data, offset).map_err(|e| io_code(&e))?;
        Ok(status(id, StatusCode::Ok))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let clean_path = clean(&path);
        let real = if clean_path == "/" {
            self.files.root().to_path_buf()
        } else {
            self.files
                .real(&clean_path)
                .map_err(|_| StatusCode::NoSuchFile)?
        };
        let meta = std::fs::symlink_metadata(real).map_err(|e| io_code(&e))?;
        Ok(Attrs {
            id,
            attrs: attrs(&meta),
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let real = self.resolve(&path)?;
        let meta = std::fs::metadata(real).map_err(|e| io_code(&e))?;
        Ok(Attrs {
            id,
            attrs: attrs(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let Some(Open::File(file)) = self.handles.get(&handle) else {
            return Err(StatusCode::Failure);
        };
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
        let real = self.resolve(&path)?;
        if let Some(mode) = attrs.permissions {
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(mode & 0o777))
                .map_err(|e| io_code(&e))?;
        }
        if let Some(size) = attrs.size {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&real)
                .and_then(|f| f.set_len(size))
                .map_err(|e| io_code(&e))?;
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
        let Some(Open::File(file)) = self.handles.get(&handle) else {
            return Err(StatusCode::Failure);
        };
        if let Some(mode) = attrs.permissions {
            file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))
                .map_err(|e| io_code(&e))?;
        }
        if let Some(size) = attrs.size {
            file.set_len(size).map_err(|e| io_code(&e))?;
        }
        Ok(status(id, StatusCode::Ok))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let real = self.resolve(&path)?;
        if !real.is_dir() {
            return Err(StatusCode::NoSuchFile);
        }
        let listing = self.listing(&real)?;
        let handle = self.handle(Open::Dir(Some(listing)));
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        let Some(Open::Dir(listing)) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::Failure);
        };
        match listing.take() {
            Some(files) if !files.is_empty() => Ok(Name { id, files }),
            _ => Err(StatusCode::Eof),
        }
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        self.writable()?;
        let real = self
            .files
            .real(&clean(&filename))
            .map_err(|_| StatusCode::NoSuchFile)?;
        let meta = std::fs::symlink_metadata(&real).map_err(|e| io_code(&e))?;
        if meta.is_dir() {
            return Err(StatusCode::Failure);
        }
        std::fs::remove_file(real).map_err(|e| io_code(&e))?;
        self.files.shrink(meta.len());
        self.note(
            "server:sftp.delete",
            serde_json::json!({"file": clean(&filename)}),
        );
        Ok(status(id, StatusCode::Ok))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.writable()?;
        let real = self
            .files
            .real(&clean(&path))
            .map_err(|_| StatusCode::NoSuchFile)?;
        std::fs::create_dir(&real).map_err(|e| io_code(&e))?;
        self.files.hand_over(&real);
        self.note(
            "server:sftp.create_directory",
            serde_json::json!({"directory": clean(&path)}),
        );
        Ok(status(id, StatusCode::Ok))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        self.writable()?;
        let clean_path = clean(&path);
        if clean_path == "/" {
            return Err(StatusCode::PermissionDenied);
        }
        let real = self
            .files
            .real(&clean_path)
            .map_err(|_| StatusCode::NoSuchFile)?;
        std::fs::remove_dir(real).map_err(|e| io_code(&e))?;
        self.note(
            "server:sftp.delete",
            serde_json::json!({"directory": clean_path}),
        );
        Ok(status(id, StatusCode::Ok))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        Ok(Name {
            id,
            files: vec![File::dummy(clean(&path))],
        })
    }

    async fn rename(&mut self, id: u32, from: String, to: String) -> Result<Status, Self::Error> {
        self.writable()?;
        let source = self
            .files
            .real(&clean(&from))
            .map_err(|_| StatusCode::NoSuchFile)?;
        let target = self
            .files
            .real(&clean(&to))
            .map_err(|_| StatusCode::NoSuchFile)?;
        if std::fs::symlink_metadata(&target).is_ok() {
            return Err(StatusCode::Failure);
        }
        std::fs::rename(source, target).map_err(|e| io_code(&e))?;
        self.note(
            "server:sftp.rename",
            serde_json::json!({"from": clean(&from), "to": clean(&to)}),
        );
        Ok(status(id, StatusCode::Ok))
    }

    async fn readlink(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let real = self
            .files
            .real(&clean(&path))
            .map_err(|_| StatusCode::NoSuchFile)?;
        let target = std::fs::read_link(&real).map_err(|e| io_code(&e))?;
        let absolute = real.parent().unwrap_or(self.files.root()).join(target);
        let inside = absolute
            .strip_prefix(self.files.root())
            .map(|p| clean(&p.to_string_lossy()))
            .unwrap_or_else(|_| "/".into());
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
        let link_path = self
            .files
            .real(&clean(&link))
            .map_err(|_| StatusCode::NoSuchFile)?;
        let target_path = self.resolve(&target)?;
        std::os::unix::fs::symlink(target_path, link_path).map_err(|e| io_code(&e))?;
        Ok(status(id, StatusCode::Ok))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        use russh_sftp::server::Handler;
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let root = base.join("vol");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(base.join("secret"), b"x").unwrap();
        std::os::unix::fs::symlink(base.join("secret"), root.join("leak")).unwrap();
        std::fs::write(root.join("ok.txt"), b"fine").unwrap();
        let mut sftp = Sftp::new(root.clone(), false, Uuid::new_v4());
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

        let mut ro = Sftp::new(root, true, Uuid::new_v4());
        assert_eq!(
            ro.remove(4, "/ok.txt".into()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );
    }

    #[tokio::test]
    async fn guessing_passwords_gets_an_address_refused() {
        use russh::server::{Handler, Server as _};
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
        let mut server = Server {
            users,
            store,
            limiter: crate::sftp_limit::Limiter::new(crate::sftp_limit::Limits {
                failures: 3,
                sessions_per_user: 1,
                ..Default::default()
            }),
            activity: Arc::new(crate::activity::Activity::new(dir.path().join("activity"))),
        };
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
