pub mod command;
pub mod compose;
pub mod env;
pub mod request;
pub mod run;
pub mod service;
pub mod store;

use std::path::{Path, PathBuf};

use serde::Deserialize;

pub const PROTOCOL: u32 = 1;
pub const STATE_DIR: &str = "/var/lib/imperium-updater";
pub const CONFIG: &str = "/etc/imperium/updater.toml";
pub const BINARY: &str = "/usr/local/sbin/imperium-updater";

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub dir: PathBuf,
    pub layout: u32,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("could not read {}: {e}", path.display()))?;
        let config: Self = toml::from_str(&text)
            .map_err(|e| anyhow::anyhow!("{} was not understood: {e}", path.display()))?;
        anyhow::ensure!(
            config.dir.is_absolute(),
            "dir in {} must be a full path",
            path.display()
        );
        Ok(config)
    }
}

pub fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
