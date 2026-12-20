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
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(tmp, path)?;
    Ok(())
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
