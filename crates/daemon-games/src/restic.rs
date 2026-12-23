use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio_util::io::SyncIoBridge;
use uuid::Uuid;

use crate::jobs::Progress;
use crate::pack::Sent;
use crate::{Error, Result};

const FILE: &str = "files.tar";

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

pub struct Kept {
    pub location: String,
    pub sent: Sent<()>,
    pub sha256: String,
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
        let output = self.command()?.args(args).output().await;
        told(args[0], output)
    }

    pub fn disk(&self) -> Option<&Path> {
        let place = self.repository.strip_prefix("local:");
        let place = Path::new(place.unwrap_or(&self.repository));
        place.is_absolute().then_some(place)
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
        ignore: &str,
        progress: &Arc<Progress>,
        held: impl Send + 'static,
    ) -> Result<Kept> {
        let tag = tag(uuid);
        let mut child = self
            .command()?
            .args(["backup", "--json", "--host", "imperium"])
            .args(["--tag", "imperium", "--tag", &tag])
            .args(["--stdin", "--stdin-filename", FILE])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(missing)?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::Runtime("restic takes no files".into()))?;
        let restic = tokio::spawn(child.wait_with_output());
        let (volume, ignore) = (volume.to_path_buf(), ignore.to_string());
        let progress = Arc::clone(progress);
        let mut pipe = SyncIoBridge::new(stdin);
        let (pipe, packed) = tokio::task::spawn_blocking(move || {
            let _held = held;
            let packed = crate::pack::pack_plain(&volume, &ignore, &mut pipe, &progress);
            (pipe, packed)
        })
        .await
        .map_err(|e| Error::Runtime(e.to_string()))?;
        let mut stdin = pipe.into_inner();
        let cut =
            |e: &Error| matches!(e, Error::Io(e) if e.kind() == std::io::ErrorKind::BrokenPipe);
        let packed = match packed {
            Err(e) if !cut(&e) => {
                restic.abort();
                let _ = restic.await;
                drop(stdin);
                return Err(e);
            }
            packed => packed,
        };
        let _ = stdin.shutdown().await;
        drop(stdin);
        let output = restic.await.map_err(|e| Error::Runtime(e.to_string()))?;
        let snapshot = summary(&told("backup", output)?)?;
        let (sent, sha256) = packed?;
        Ok(Kept {
            location: format!("{}:/{FILE}", snapshot.id),
            sent,
            sha256,
        })
    }

    pub fn is_one_file(location: &str) -> bool {
        location.contains(':')
    }

    pub async fn check(&self, location: &str) -> Result<()> {
        self.run(&["cat", "snapshot", id(location)?])
            .await
            .map(|_| ())
    }

    pub async fn fetch(&self, location: &str, to: &Path) -> Result<()> {
        let file = std::fs::File::create_new(to)?;
        let output = self
            .command()?
            .args(["dump", id(location)?, &format!("/{FILE}")])
            .stdin(Stdio::null())
            .stdout(file)
            .stderr(Stdio::piped())
            .spawn()
            .map_err(missing)?
            .wait_with_output()
            .await;
        told("dump", output).map(|_| ())
    }

    pub async fn snapshots(&self, uuid: Uuid) -> Result<Vec<Value>> {
        let tag = tag(uuid);
        let out = self.run(&["snapshots", "--json", "--tag", &tag]).await?;
        serde_json::from_str(out.trim())
            .map_err(|e| Error::Runtime(format!("restic snapshots: {e}")))
    }

    pub async fn restore(&self, id: &str, volume: &Path) -> Result<()> {
        let id = self::id(id)?;
        let source = format!("{id}:{}", volume.display());
        let target = volume.display().to_string();
        self.run(&["restore", &source, "--target", &target])
            .await
            .map(|_| ())
    }

    pub async fn forget(&self, location: &str) -> Result<()> {
        self.run(&["forget", "--prune", id(location)?])
            .await
            .map(|_| ())
    }
}

fn missing(e: std::io::Error) -> Error {
    Error::Runtime(format!("couldn't run restic: {e}"))
}

fn told(what: &str, output: std::io::Result<std::process::Output>) -> Result<String> {
    let output = output.map_err(missing)?;
    if !output.status.success() {
        return Err(Error::Runtime(format!(
            "restic {what} exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn id(location: &str) -> Result<&str> {
    let id = location.split(':').next().unwrap_or_default();
    if id.len() >= 8 && id.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(id)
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
    fn only_a_repository_on_this_node_has_a_disk() {
        let disk = |repository: &str| {
            let text = format!("{{\"repository\": \"{repository}\", \"password\": \"p\"}}");
            let repo: Repository = serde_json::from_str(&text).unwrap();
            repo.disk().map(Path::to_path_buf)
        };
        assert_eq!(disk("/srv/restic"), Some("/srv/restic".into()));
        assert_eq!(disk("local:/srv/restic"), Some("/srv/restic".into()));
        assert_eq!(disk("s3:https://s3.example.com/b"), None);
        assert_eq!(disk("sftp:me@host:/srv/restic"), None);
    }

    #[test]
    fn ids_are_checked_before_reaching_restic() {
        assert_eq!(id("8b2f0c1d").unwrap(), "8b2f0c1d");
        assert_eq!(id("8b2f0c1d:/files.tar").unwrap(), "8b2f0c1d");
        for bad in ["--help", "latest", "", ":/files.tar", "latest:/files.tar"] {
            assert!(id(bad).is_err(), "{bad}");
        }
    }
}
