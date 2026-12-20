use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::process::Command;
use uuid::Uuid;

use crate::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Repository {
    pub repository: String,
    pub password: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_binary")]
    pub binary: Vec<String>,
}

fn default_binary() -> Vec<String> {
    vec!["restic".into()]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub id: String,
    pub bytes: u64,
    pub files: u64,
}

pub fn tag(uuid: Uuid) -> String {
    format!("server:{uuid}")
}

impl Repository {
    fn command(&self) -> Result<Command> {
        let (program, args) = self
            .binary
            .split_first()
            .ok_or_else(|| Error::Invalid("restic binary is empty".into()))?;
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env("RESTIC_REPOSITORY", &self.repository)
            .env("RESTIC_PASSWORD", &self.password)
            .env("LC_ALL", "C")
            .envs(&self.env)
            .kill_on_drop(true);
        Ok(cmd)
    }

    async fn run(&self, args: &[&str]) -> Result<String> {
        let output = self
            .command()?
            .args(args)
            .output()
            .await
            .map_err(|e| Error::Runtime(format!("couldn't run restic: {e}")))?;
        if !output.status.success() {
            return Err(Error::Runtime(format!(
                "restic {} exited with {}: {}",
                args.first().unwrap_or(&""),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    pub async fn init(&self) -> Result<()> {
        if self.run(&["cat", "config"]).await.is_ok() {
            return Ok(());
        }
        self.run(&["init"]).await.map(|_| ())
    }

    pub async fn backup(
        &self,
        uuid: Uuid,
        volume: &Path,
        files: &[std::path::PathBuf],
        list: &Path,
    ) -> Result<Snapshot> {
        let mut raw = Vec::new();
        for file in files {
            raw.extend_from_slice(file.as_os_str().as_encoded_bytes());
            raw.push(0);
        }
        if raw.is_empty() {
            raw.extend_from_slice(volume.as_os_str().as_encoded_bytes());
            raw.push(0);
        }
        tokio::fs::write(list, raw).await?;
        let tag = tag(uuid);
        let list_arg = list.display().to_string();
        let out = self
            .run(&[
                "backup",
                "--json",
                "--host",
                "imperium",
                "--tag",
                "imperium",
                "--tag",
                &tag,
                "--files-from-raw",
                &list_arg,
            ])
            .await;
        let _ = tokio::fs::remove_file(list).await;
        summary(&out?)
    }

    pub async fn snapshots(&self, uuid: Uuid) -> Result<Vec<Value>> {
        let tag = tag(uuid);
        let out = self.run(&["snapshots", "--json", "--tag", &tag]).await?;
        serde_json::from_str(out.trim())
            .map_err(|e| Error::Runtime(format!("restic snapshots: {e}")))
    }

    pub async fn restore(&self, id: &str, volume: &Path) -> Result<()> {
        checked(id)?;
        let source = format!("{id}:{}", volume.display());
        let target = volume.display().to_string();
        self.run(&["restore", &source, "--target", &target])
            .await
            .map(|_| ())
    }

    pub async fn forget(&self, id: &str) -> Result<()> {
        checked(id)?;
        self.run(&["forget", "--prune", id]).await.map(|_| ())
    }
}

fn checked(id: &str) -> Result<()> {
    if id.len() >= 8 && id.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(Error::Invalid(format!("bad restic snapshot id {id:?}")))
    }
}

pub fn summary(out: &str) -> Result<Snapshot> {
    for line in out.lines().rev() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if value["message_type"] == "summary" {
            let id = value["snapshot_id"]
                .as_str()
                .ok_or_else(|| Error::Runtime("restic gave no snapshot id".into()))?;
            return Ok(Snapshot {
                id: id.to_string(),
                bytes: value["total_bytes_processed"].as_u64().unwrap_or(0),
                files: value["total_files_processed"].as_u64().unwrap_or(0),
            });
        }
    }
    Err(Error::Runtime("restic finished without a summary".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_summary_line() {
        let out = "{\"message_type\":\"status\",\"percent_done\":0.5}\n{\"message_type\":\"summary\",\"files_new\":3,\"total_files_processed\":3,\"total_bytes_processed\":2051,\"snapshot_id\":\"8b2f0c1d9e8a7b6c\"}\n";
        assert_eq!(
            summary(out).unwrap(),
            Snapshot {
                id: "8b2f0c1d9e8a7b6c".into(),
                bytes: 2051,
                files: 3
            }
        );
        assert!(summary("{\"message_type\":\"status\"}").is_err());
    }

    #[test]
    fn ids_are_checked_before_reaching_restic() {
        assert!(checked("8b2f0c1d").is_ok());
        assert!(checked("--help").is_err());
        assert!(checked("latest").is_err());
    }
}
