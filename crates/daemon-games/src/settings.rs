use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8090";
pub const DEFAULT_BACKUPS_KEPT: usize = 5;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backups_kept: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sftp_listen: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub servers: Option<Node>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OverDisk {
    #[default]
    Stop,
    Warn,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Node {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub network: String,
    pub servers_can_reach_each_other: bool,
    pub dns: Vec<String>,
    pub pids_limit: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_overhead_percent: Option<u64>,
    pub read_only_root: bool,
    pub tmp_mb: u64,
    pub log_mb: u64,
    pub refresh_images_hours: u64,
    pub allowed_mounts: Vec<PathBuf>,
    pub over_disk: OverDisk,
    pub disk_check_secs: u64,
    pub trash_days: u64,
    pub upload_limit_mb: usize,
    pub start_on_boot: bool,
    pub start_at_once: usize,
    pub install_memory_mb: u64,
    pub install_cpu_percent: u64,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub registries: BTreeMap<String, Registry>,
}

impl Default for Node {
    fn default() -> Self {
        Node {
            user: None,
            network: crate::network::OWN.into(),
            servers_can_reach_each_other: false,
            dns: Vec::new(),
            pids_limit: 2048,
            memory_overhead_percent: None,
            read_only_root: true,
            tmp_mb: 100,
            log_mb: 5,
            refresh_images_hours: 6,
            allowed_mounts: Vec::new(),
            over_disk: OverDisk::Stop,
            disk_check_secs: 150,
            trash_days: 7,
            upload_limit_mb: 4096,
            start_on_boot: true,
            start_at_once: 3,
            install_memory_mb: 2048,
            install_cpu_percent: 200,
            registries: BTreeMap::new(),
        }
    }
}

fn parsed<T: std::str::FromStr>(name: &str, value: Option<String>) -> Result<Option<T>> {
    match value {
        None => Ok(None),
        Some(v) if v.trim().is_empty() => Ok(None),
        Some(v) => v
            .trim()
            .parse()
            .map(Some)
            .map_err(|_| Error::Invalid(format!("{name}={v:?} doesn't parse"))),
    }
}

impl Settings {
    pub fn from_file(path: &Path) -> Result<Settings> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text)
                .map_err(|e| Error::Invalid(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(e) => Err(Error::Io(e)),
        }
    }

    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Settings> {
        let var = |name: &str| get(&format!("IMPERIUM_GAMES_{name}"));
        Ok(Settings {
            listen: parsed("IMPERIUM_GAMES_LISTEN", var("LISTEN"))?,
            data_dir: var("DATA_DIR").filter(|v| !v.is_empty()).map(PathBuf::from),
            socket: var("SOCKET").filter(|v| !v.is_empty()),
            token_file: var("TOKEN_FILE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            backups_kept: parsed("IMPERIUM_GAMES_BACKUPS_KEPT", var("BACKUPS_KEPT"))?,
            sftp_listen: parsed("IMPERIUM_GAMES_SFTP_LISTEN", var("SFTP_LISTEN"))?,
            servers: None,
        })
    }

    pub fn over(self, base: Settings) -> Settings {
        Settings {
            listen: self.listen.or(base.listen),
            data_dir: self.data_dir.or(base.data_dir),
            socket: self.socket.or(base.socket),
            token_file: self.token_file.or(base.token_file),
            backups_kept: self.backups_kept.or(base.backups_kept),
            sftp_listen: self.sftp_listen.or(base.sftp_listen),
            servers: self.servers.or(base.servers),
        }
    }

    pub fn listen(&self) -> SocketAddr {
        self.listen
            .unwrap_or_else(|| DEFAULT_LISTEN.parse().expect("the default address parses"))
    }

    pub fn socket(&self) -> String {
        self.socket
            .clone()
            .unwrap_or_else(|| crate::serve::DEFAULT_SOCKET.to_string())
    }

    pub fn backups_kept(&self) -> usize {
        self.backups_kept.unwrap_or(DEFAULT_BACKUPS_KEPT)
    }

    pub fn node(&self) -> Node {
        self.servers.clone().unwrap_or_default()
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string(self).map_err(|e| Error::Runtime(e.to_string()))
    }
}

pub fn write_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let tmp = path.with_file_name(name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let done = file
        .write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(done?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn flags_beat_env_beat_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("games.toml");
        std::fs::write(
            &file,
            "listen = \"0.0.0.0:8090\"\nbackups_kept = 9\nsftp_listen = \"0.0.0.0:2022\"\n",
        )
        .unwrap();
        let from_file = Settings::from_file(&file).unwrap();
        let env: HashMap<&str, &str> = [
            ("IMPERIUM_GAMES_LISTEN", "127.0.0.1:9000"),
            ("IMPERIUM_GAMES_SOCKET", "/run/podman.sock"),
        ]
        .into();
        let from_env = Settings::from_env(|k| env.get(k).map(|v| v.to_string())).unwrap();
        let flags = Settings {
            backups_kept: Some(2),
            ..Default::default()
        };
        let got = flags.over(from_env.over(from_file));
        assert_eq!(got.listen(), "127.0.0.1:9000".parse().unwrap());
        assert_eq!(got.socket(), "/run/podman.sock");
        assert_eq!(got.backups_kept(), 2);
        assert_eq!(got.sftp_listen, Some("0.0.0.0:2022".parse().unwrap()));
    }

    #[test]
    fn missing_files_are_empty_and_typos_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            Settings::from_file(&dir.path().join("nope.toml")).unwrap(),
            Settings::default()
        );
        let bad = dir.path().join("bad.toml");
        std::fs::write(&bad, "lisen = \"0.0.0.0:1\"\n").unwrap();
        assert!(Settings::from_file(&bad).is_err());
        assert!(
            Settings::from_env(|k| (k == "IMPERIUM_GAMES_LISTEN").then(|| "nope".into())).is_err()
        );
        let defaults = Settings::default();
        assert_eq!(defaults.listen(), DEFAULT_LISTEN.parse().unwrap());
        assert_eq!(defaults.backups_kept(), DEFAULT_BACKUPS_KEPT);
    }

    #[test]
    fn the_servers_table_fills_in_what_it_leaves_out() {
        let text = "listen = \"0.0.0.0:8090\"\n\n[servers]\npids_limit = 512\nover_disk = \"warn\"\nallowed_mounts = [\"/srv/shared\"]\n\n[servers.registries.\"ghcr.io\"]\nusername = \"me\"\npassword = \"hidden\"\n";
        let settings: Settings = toml::from_str(text).unwrap();
        let node = settings.node();
        assert_eq!(node.pids_limit, 512);
        assert_eq!(node.over_disk, OverDisk::Warn);
        assert_eq!(node.tmp_mb, Node::default().tmp_mb);
        assert_eq!(node.registries["ghcr.io"].username, "me");
        assert!(!format!("{node:?}").contains("hidden"));
        let again: Settings = toml::from_str(&settings.to_toml().unwrap()).unwrap();
        assert_eq!(again, settings);
        assert!(toml::from_str::<Settings>("[servers]\npid_limit = 1\n").is_err());
        assert_eq!(Settings::default().node(), Node::default());
    }

    #[test]
    fn private_files_with_the_same_stem_never_share_a_draft() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let stale = dir.path().join("node.tmp");
        std::fs::write(&stale, "left behind").unwrap();
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap();
        let names = ["node.key", "node.crt", "node.conf"];
        std::thread::scope(|scope| {
            for name in names {
                let path = dir.path().join(name);
                scope.spawn(move || {
                    for _ in 0..50 {
                        write_private(&path, &name.repeat(100)).unwrap();
                    }
                });
            }
        });
        for name in names {
            let path = dir.path().join(name);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), name.repeat(100));
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(std::fs::read_to_string(stale).unwrap(), "left behind");
        let folder = dir.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        assert!(write_private(&folder, "x").is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 5);
    }

    #[test]
    fn settings_round_trip_and_secrets_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let s = Settings {
            listen: Some("0.0.0.0:8090".parse().unwrap()),
            token_file: Some("/etc/imperium/games.token".into()),
            ..Default::default()
        };
        let text = s.to_toml().unwrap();
        assert_eq!(toml::from_str::<Settings>(&text).unwrap(), s);
        let token = dir.path().join("sub/games.token");
        write_private(&token, "secret").unwrap();
        let mode = std::fs::metadata(&token).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
