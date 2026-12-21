use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use uuid::Uuid;

pub const DEFAULT: &str = "/etc/pterodactyl/config.yml";

#[derive(Debug, Clone, Deserialize)]
pub struct WingsConfig {
    pub uuid: Uuid,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub remote: String,
    #[serde(default)]
    pub api: Api,
    #[serde(default)]
    pub system: System,
    #[serde(default)]
    pub docker: Docker,
    #[serde(default)]
    pub allowed_mounts: Option<Vec<PathBuf>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Api {
    pub host: String,
    pub port: u16,
    pub ssl: Ssl,
}

impl Default for Api {
    fn default() -> Self {
        Api {
            host: "0.0.0.0".into(),
            port: 8080,
            ssl: Ssl::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Ssl {
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct System {
    pub data: PathBuf,
    pub backup_directory: PathBuf,
    pub username: String,
    pub user: User,
    pub sftp: Sftp,
}

impl Default for System {
    fn default() -> Self {
        System {
            data: "/var/lib/pterodactyl/volumes".into(),
            backup_directory: "/var/lib/pterodactyl/backups".into(),
            username: "pterodactyl".into(),
            user: User::default(),
            sftp: Sftp::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct User {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub rootless: Rootless,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Rootless {
    pub enabled: bool,
    pub container_uid: u32,
    pub container_gid: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Sftp {
    pub bind_address: String,
    pub bind_port: u16,
}

impl Default for Sftp {
    fn default() -> Self {
        Sftp {
            bind_address: "0.0.0.0".into(),
            bind_port: 2022,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Docker {
    pub network: Network,
    pub registries: Option<BTreeMap<String, Registry>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Registry {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Network {
    pub network_mode: String,
    pub dns: Option<Vec<String>>,
    pub enable_icc: bool,
}

impl Default for Network {
    fn default() -> Self {
        Network {
            network_mode: "pterodactyl_nw".into(),
            dns: None,
            enable_icc: true,
        }
    }
}

impl WingsConfig {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        serde_saphyr::from_str(text).map_err(|e| anyhow::anyhow!("{e}"))
    }

    pub fn read(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            anyhow::anyhow!(
                "could not read the Wings settings at {}: {e}. Pass --config if they are somewhere else",
                path.display()
            )
        })?;
        let mut config = Self::parse(&text)
            .map_err(|e| anyhow::anyhow!("{} could not be understood: {e}", path.display()))?;
        if let Some(file) = config.token.strip_prefix("file://") {
            config.token = std::fs::read_to_string(file)
                .map_err(|e| anyhow::anyhow!("could not read the Wings token from {file}: {e}"))?
                .trim()
                .to_string();
        }
        if config.token.is_empty() || config.token.starts_with('$') {
            anyhow::bail!(
                "the Wings token is not in {}, so Wings can't be asked to stop servers",
                path.display()
            );
        }
        Ok(config)
    }

    pub fn api_url(&self) -> String {
        let host = match self.api.host.as_str() {
            "" | "0.0.0.0" | "::" | "[::]" => "127.0.0.1".to_string(),
            host if host.contains(':') && !host.starts_with('[') => format!("[{host}]"),
            host => host.to_string(),
        };
        let scheme = if self.api.ssl.enabled {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://{host}:{}", self.api.port)
    }

    pub fn container_user(&self) -> Option<String> {
        let user = &self.system.user;
        if user.rootless.enabled {
            return Some(format!(
                "{}:{}",
                user.rootless.container_uid, user.rootless.container_gid
            ));
        }
        match (user.uid, user.gid) {
            (Some(uid), Some(gid)) if uid > 0 => Some(format!("{uid}:{gid}")),
            _ => None,
        }
    }

    pub fn sftp_listen(&self) -> anyhow::Result<std::net::SocketAddr> {
        let host = match self.system.sftp.bind_address.as_str() {
            "" => "0.0.0.0",
            other => other,
        };
        let ip: std::net::IpAddr = host
            .trim_matches(|c| c == '[' || c == ']')
            .parse()
            .map_err(|_| {
                anyhow::anyhow!("Wings listens for SFTP on {host}, which is not an address")
            })?;
        Ok(std::net::SocketAddr::new(ip, self.system.sftp.bind_port))
    }

    pub fn host_key(&self) -> PathBuf {
        self.system.data.join(".sftp/id_ed25519")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &str = r#"
debug: false
app_name: Pterodactyl
uuid: 6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11
token_id: abcdefghijklmnop
token: not-a-real-token
api:
  host: 0.0.0.0
  port: 8443
  ssl:
    enabled: true
    cert: /etc/letsencrypt/live/node.example.com/fullchain.pem
    key: /etc/letsencrypt/live/node.example.com/privkey.pem
  upload_limit: 100
system:
  root_directory: /var/lib/pterodactyl
  data: /srv/volumes
  username: pterodactyl
  user:
    rootless:
      enabled: false
      container_uid: 0
      container_gid: 0
    uid: 998
    gid: 997
  sftp:
    bind_address: 0.0.0.0
    bind_port: 2023
    read_only: false
docker:
  network:
    interface: 172.18.0.1
    dns: [1.1.1.1, 1.0.0.1]
    name: pterodactyl_nw
    network_mode: pterodactyl_nw
    enable_icc: true
  registries: {}
allowed_mounts: []
remote: https://panel.example.com
"#;

    #[test]
    fn reads_a_stock_config() {
        let c = WingsConfig::parse(REAL).unwrap();
        assert_eq!(c.api_url(), "https://127.0.0.1:8443");
        assert_eq!(c.container_user().as_deref(), Some("998:997"));
        assert_eq!(c.sftp_listen().unwrap(), "0.0.0.0:2023".parse().unwrap());
        assert_eq!(c.host_key(), Path::new("/srv/volumes/.sftp/id_ed25519"));
        assert_eq!(c.docker.network.network_mode, "pterodactyl_nw");
        assert!(c.docker.network.enable_icc);
        assert_eq!(
            c.system.backup_directory,
            Path::new("/var/lib/pterodactyl/backups")
        );
    }

    #[test]
    fn a_short_config_gets_the_defaults() {
        let c = WingsConfig::parse(
            "uuid: 6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11\ntoken: x\nallowed_mounts:\n",
        )
        .unwrap();
        assert_eq!(c.api_url(), "http://127.0.0.1:8080");
        assert_eq!(c.container_user(), None);
        assert_eq!(c.sftp_listen().unwrap().port(), 2022);
        assert!(WingsConfig::parse("token: x").is_err());
    }
}
