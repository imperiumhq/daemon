use std::path::{Path, PathBuf};
use std::sync::Arc;

use daemon_backup::{Manifest, Snapshotter, Strategy};
use daemon_jobs::{Failure, Progress};
use daemon_protocol::{ServiceAction, ServiceOrigin, ServiceStatus};
use daemon_services::{Lifecycle, ManagedService, RunBy};
use daemon_state::State;
use tokio::sync::watch;
use uuid::Uuid;

use crate::{Error, Result};

#[derive(Clone)]
pub struct Backups {
    snapshotter: Snapshotter,
    state: Arc<State>,
    pub remote: crate::remote::Remote,
}

struct Untouched;

impl Lifecycle for Untouched {
    async fn act(&self, _target: &str, _action: ServiceAction) -> daemon_services::Result<()> {
        Ok(())
    }

    async fn status(&self, _target: &str) -> daemon_services::Result<ServiceStatus> {
        Ok(ServiceStatus::Stopped)
    }

    async fn logs(&self, _target: &str, _lines: u32) -> daemon_services::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

impl Backups {
    pub fn new(dir: PathBuf, keep: usize) -> Result<Self> {
        let state = State::in_memory().map_err(|e| Error::Runtime(e.to_string()))?;
        Ok(Backups {
            remote: crate::remote::Remote::new(&dir),
            snapshotter: Snapshotter::new(
                dir,
                95,
                keep.clamp(daemon_backup::MIN_KEEP, daemon_backup::MAX_KEEP),
            )
            .unpacking_with(put_back),
            state: Arc::new(state),
        })
    }

    fn service(uuid: Uuid, volume: PathBuf) -> ManagedService {
        ManagedService {
            key: format!("games:{uuid}"),
            name: uuid.to_string(),
            run_by: RunBy::Observed {
                manager: "imperium-games".into(),
            },
            origin: ServiceOrigin::Created,
            adopted_at: 0,
            capabilities: vec![],
            roots: vec![volume],
            config_paths: vec![],
            data_dir: None,
            added_artifacts: vec![],
        }
    }

    fn progress(&self, what: &str) -> Result<Progress> {
        let id = Uuid::new_v4();
        self.state
            .record_job(id, "games", what, "{}")
            .map_err(|e| Error::Runtime(e.to_string()))?;
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move { while rx.recv().await.is_some() {} });
        Ok(Progress::new(id, Arc::clone(&self.state), tx, vec![]))
    }

    pub fn list(&self, uuid: Uuid) -> Vec<Manifest> {
        self.snapshotter.list(&uuid.to_string())
    }

    pub async fn take(&self, uuid: Uuid, volume: PathBuf, reason: &str) -> Result<Manifest> {
        let estimate = crate::quota::measure(&volume);
        let strategy = Strategy::Files {
            paths: vec![volume.clone()],
        };
        let service = Self::service(uuid, volume);
        let (_cancel_tx, mut cancel) = watch::channel(false);
        let progress = self.progress("backup")?;
        self.snapshotter
            .take(
                &service,
                &strategy,
                reason,
                estimate,
                &mut cancel,
                &progress,
            )
            .await
            .map_err(failed)
    }

    pub async fn restore(&self, uuid: Uuid, volume: PathBuf, id: &str) -> Result<Manifest> {
        let strategy = Strategy::Files {
            paths: vec![volume.clone()],
        };
        let service = Self::service(uuid, volume);
        let (_cancel_tx, mut cancel) = watch::channel(false);
        let progress = self.progress("restore")?;
        let (_, manifest) = self
            .snapshotter
            .restore(&service, &strategy, id, &Untouched, &mut cancel, &progress)
            .await
            .map_err(failed)?;
        Ok(manifest)
    }

    pub fn delete(&self, uuid: Uuid, id: &str) -> Result<()> {
        if id.contains('/') || id.contains("..") || id.is_empty() {
            return Err(Error::Invalid(format!("bad backup id {id:?}")));
        }
        let dir = self.snapshotter.service_dir(&uuid.to_string()).join(id);
        if !dir.join("manifest.json").is_file() {
            return Err(Error::Invalid(format!("backup {id} not found")));
        }
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    pub fn forget_server(&self, uuid: Uuid) {
        let away: Vec<_> = self.remote.stored_away(uuid);
        self.remote.forget_server(uuid);
        if !away.is_empty() {
            let remote = self.remote.clone();
            tokio::spawn(async move { remote.delete_stored(uuid, away).await });
        }
        let _ = std::fs::remove_dir_all(self.snapshotter.service_dir(&uuid.to_string()));
    }

    pub fn archive(&self, uuid: Uuid, id: &str) -> Option<PathBuf> {
        let manifest = self.list(uuid).into_iter().find(|m| m.id == id)?;
        let file = manifest.files.first()?;
        Some(
            self.snapshotter
                .service_dir(&uuid.to_string())
                .join(&manifest.id)
                .join(&file.name),
        )
    }
}

fn put_back(archive: &Path, volumes: &[PathBuf]) -> std::result::Result<(), String> {
    for volume in volumes {
        let prefix = volume.strip_prefix("/").unwrap_or(volume);
        match crate::pack::unpack_without(archive, volume, prefix) {
            Ok(done) if done.entries == 0 => {
                return Err("the backup holds nothing for this server".into());
            }
            Ok(_) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

fn failed(f: Failure) -> Error {
    Error::Runtime(format!("{}: {}", f.phase, f.message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn backs_up_and_restores_a_volume() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("volumes/one");
        std::fs::create_dir_all(volume.join("world")).unwrap();
        std::fs::write(volume.join("world/level.dat"), b"original").unwrap();
        let uuid = Uuid::new_v4();
        let backups = Backups::new(dir.path().join("backups"), 3).unwrap();

        let manifest = backups.take(uuid, volume.clone(), "manual").await.unwrap();
        assert_eq!(manifest.files[0].name, "files.tar.gz");
        assert!(backups.archive(uuid, &manifest.id).unwrap().is_file());
        assert_eq!(backups.list(uuid).len(), 1);

        std::fs::write(volume.join("world/level.dat"), b"griefed").unwrap();
        backups
            .restore(uuid, volume.clone(), &manifest.id)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(volume.join("world/level.dat")).unwrap(),
            b"original"
        );

        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::remove_dir_all(volume.join("world")).unwrap();
        std::os::unix::fs::symlink(&outside, volume.join("world")).unwrap();
        let restored = backups.restore(uuid, volume.clone(), &manifest.id).await;
        assert!(restored.is_err());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);

        let ids: Vec<String> = backups.list(uuid).into_iter().map(|m| m.id).collect();
        assert!(ids.len() >= 2);
        backups.delete(uuid, &manifest.id).unwrap();
        assert!(backups.list(uuid).iter().all(|m| m.id != manifest.id));
        assert!(backups.delete(uuid, "../x").is_err());
    }

    #[tokio::test]
    async fn a_deleted_server_leaves_no_backups_here() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("backups");
        let backups = Backups::new(root.clone(), 3).unwrap();
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(&volume).unwrap();
        std::fs::write(volume.join("a"), b"a").unwrap();
        let (gone, kept) = (Uuid::new_v4(), Uuid::new_v4());
        let mut files = Vec::new();
        for uuid in [gone, kept] {
            backups.take(uuid, volume.clone(), "manual").await.unwrap();
            let archive = crate::remote::Adapter::Archive;
            let entry = backups.remote.take(uuid, &volume, archive, "").await;
            files.push(backups.remote.archive_file(uuid, &entry.unwrap().id));
        }
        backups.forget_server(gone);
        assert!(!files[0].as_ref().unwrap().exists());
        assert!(files[1].as_ref().unwrap().exists());
        assert!(backups.list(gone).is_empty() && backups.remote.list(gone).is_empty());
        assert_eq!(backups.list(kept).len(), 1);
        assert!(!root.join("archives").join(gone.to_string()).exists());
    }
}
