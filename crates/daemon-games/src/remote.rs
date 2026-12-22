use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::jobs::Progress;
use crate::pack::LeftOut;
use crate::restic::Repository;
use crate::s3::Bucket;
use crate::{Error, Result};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Targets {
    #[serde(default)]
    pub s3: Option<Bucket>,
    #[serde(default)]
    pub restic: Option<Repository>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Adapter {
    Archive,
    S3,
    Restic,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub adapter: Adapter,
    pub created_at: u64,
    pub bytes: u64,
    pub files: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    pub location: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ignored: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub schedule: String,
    #[serde(default, skip_serializing_if = "LeftOut::is_empty")]
    pub left_out: LeftOut,
}

#[derive(Debug, Clone, Default)]
pub struct Label {
    pub id: Option<Uuid>,
    pub schedule: String,
    pub progress: Arc<Progress>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Source {
    pub url: String,
    pub sha256: String,
    pub bytes: u64,
    #[serde(default)]
    pub private: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct Remote {
    root: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl Remote {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Remote {
            root: root.into(),
            lock: Default::default(),
        }
    }

    pub fn clean(&self) {
        let _ = std::fs::remove_dir_all(self.work());
    }

    pub fn targets(&self) -> Result<Targets> {
        let path = self.root.join("targets.json");
        match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| Error::Invalid(format!("{}: {e}", path.display()))),
            Err(_) => Ok(Targets::default()),
        }
    }

    fn index(&self, uuid: Uuid) -> PathBuf {
        self.root.join("remote").join(format!("{uuid}.json"))
    }

    fn work(&self) -> PathBuf {
        self.root.join("work")
    }

    pub fn list(&self, uuid: Uuid) -> Vec<Entry> {
        std::fs::read(self.index(uuid))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, uuid: Uuid, entries: &[Entry]) -> Result<()> {
        let path = self.index(uuid);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(entries)?)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }

    fn edit(&self, uuid: Uuid, change: impl FnOnce(&mut Vec<Entry>)) -> Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = self.list(uuid);
        change(&mut all);
        self.save(uuid, &all)
    }

    pub fn scheduled(&self) -> Vec<(Uuid, Entry)> {
        let Ok(files) = std::fs::read_dir(self.root.join("remote")) else {
            return Vec::new();
        };
        files
            .flatten()
            .filter_map(|f| {
                let name = f.file_name().to_string_lossy().into_owned();
                Uuid::parse_str(name.strip_suffix(".json")?).ok()
            })
            .flat_map(|uuid| self.list(uuid).into_iter().map(move |e| (uuid, e)))
            .filter(|(_, e)| !e.schedule.is_empty())
            .collect()
    }

    pub fn find(&self, uuid: Uuid, id: &str) -> Option<Entry> {
        self.list(uuid).into_iter().find(|e| e.id == id)
    }

    pub fn stored_away(&self, uuid: Uuid) -> Vec<Entry> {
        let mut entries = self.list(uuid);
        entries.retain(|entry| entry.adapter != Adapter::Archive);
        entries
    }

    pub async fn delete_stored(&self, uuid: Uuid, entries: Vec<Entry>) {
        for entry in entries {
            let done = match (self.targets(), entry.adapter) {
                (Err(e), _) => Err(e),
                (Ok(targets), Adapter::S3) => match Self::s3(targets) {
                    Ok(bucket) => bucket.delete(&entry.location).await,
                    Err(e) => Err(e),
                },
                (Ok(targets), Adapter::Restic) => match Self::restic(targets) {
                    Ok(repo) => repo.forget(&entry.location).await,
                    Err(e) => Err(e),
                },
                (Ok(_), Adapter::Archive) => Ok(()),
            };
            if let Err(e) = done {
                tracing::warn!(server = %uuid, backup = %entry.id, error = %e, "a deleted server's backup is still in this node's own storage");
            }
        }
    }

    pub fn forget_server(&self, uuid: Uuid) {
        let _ = std::fs::remove_file(self.index(uuid));
        let _ = std::fs::remove_dir_all(self.root.join("archives").join(uuid.to_string()));
    }

    fn archive(&self, uuid: Uuid, id: &str) -> PathBuf {
        self.root
            .join("archives")
            .join(uuid.to_string())
            .join(format!("{id}.tar.zst"))
    }

    pub fn archive_file(&self, uuid: Uuid, id: &str) -> Option<PathBuf> {
        let entry = self.find(uuid, id)?;
        (entry.adapter == Adapter::Archive).then(|| PathBuf::from(entry.location))
    }

    fn s3(targets: Targets) -> Result<Bucket> {
        targets
            .s3
            .ok_or_else(|| Error::Invalid("no s3 bucket is set up for backups".into()))
    }

    fn restic(targets: Targets) -> Result<Repository> {
        targets
            .restic
            .ok_or_else(|| Error::Invalid("no restic repository is set up for backups".into()))
    }

    pub async fn take(
        &self,
        uuid: Uuid,
        volume: &Path,
        adapter: Adapter,
        ignore: &str,
    ) -> Result<Entry> {
        self.take_as(uuid, volume, adapter, ignore, Label::default())
            .await
    }

    pub async fn take_as(
        &self,
        uuid: Uuid,
        volume: &Path,
        adapter: Adapter,
        ignore: &str,
        label: Label,
    ) -> Result<Entry> {
        let targets = self.targets()?;
        let id = label.id.unwrap_or_else(Uuid::new_v4).to_string();
        if self.find(uuid, &id).is_some() {
            return Err(Error::Conflict(format!("backup {id} already exists")));
        }
        std::fs::create_dir_all(self.work())?;
        let mut entry = Entry {
            id: id.clone(),
            adapter,
            created_at: crate::crash::now(),
            bytes: 0,
            files: 0,
            sha256: String::new(),
            location: String::new(),
            ignored: ignore.to_string(),
            schedule: label.schedule.clone(),
            left_out: LeftOut::default(),
        };
        match adapter {
            Adapter::Archive => {
                let out = self.archive(uuid, &id);
                let partial = self.work().join(format!("{id}.tar.zst"));
                let packed = packed(volume, ignore, partial.clone(), &label.progress).await?;
                if let Some(parent) = out.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::rename(partial, &out)?;
                entry.bytes = packed.bytes;
                entry.files = packed.files as u64;
                entry.sha256 = packed.sha256;
                entry.left_out = packed.left_out;
                entry.location = out.display().to_string();
            }
            Adapter::S3 => {
                let bucket = Self::s3(targets)?;
                let out = self.work().join(format!("{id}.tar.zst"));
                let packed = packed(volume, ignore, out.clone(), &label.progress).await?;
                let key = bucket.key(&format!("{uuid}/{id}.tar.zst"));
                let sent = bucket.put(&key, &out).await;
                let _ = std::fs::remove_file(&out);
                sent?;
                entry.bytes = packed.bytes;
                entry.files = packed.files as u64;
                entry.sha256 = packed.sha256;
                entry.left_out = packed.left_out;
                entry.location = key;
            }
            Adapter::Restic => {
                let repo = Self::restic(targets)?;
                repo.init().await?;
                let (vol, ign) = (volume.to_path_buf(), ignore.to_string());
                let files = tokio::task::spawn_blocking(move || {
                    crate::pack::rules(&vol, &ign).and_then(|rules| crate::pack::walk(&vol, &rules))
                })
                .await
                .map_err(|e| Error::Runtime(e.to_string()))??;
                let list = self.work().join(format!("{id}.files"));
                let snap = repo.backup(uuid, volume, &files, &list).await?;
                entry.bytes = snap.bytes;
                entry.files = snap.files;
                entry.location = snap.id;
            }
        }
        self.edit(uuid, |all| all.push(entry.clone()))?;
        Ok(entry)
    }

    pub async fn send_own(&self, uuid: Uuid, id: &str) -> Result<Entry> {
        let mut entry = self
            .find(uuid, id)
            .ok_or_else(|| Error::Invalid(format!("backup {id} not found")))?;
        if entry.adapter != Adapter::Archive {
            return Ok(entry);
        }
        let bucket = Self::s3(self.targets()?)?;
        let file = PathBuf::from(&entry.location);
        let key = bucket.key(&format!("{uuid}/{id}.tar.zst"));
        bucket.put(&key, &file).await?;
        entry.adapter = Adapter::S3;
        entry.location = key;
        let mut kept = false;
        self.edit(uuid, |all| {
            if let Some(e) = all.iter_mut().find(|e| e.id == entry.id) {
                *e = entry.clone();
                kept = true;
            }
        })?;
        if !kept {
            bucket.delete(&entry.location).await?;
            return Err(Error::Invalid(format!("backup {id} was deleted")));
        }
        let _ = std::fs::remove_file(file);
        Ok(entry)
    }

    pub async fn restore_from(
        &self,
        volume: &Path,
        id: Uuid,
        source: &Source,
        truncate: bool,
    ) -> Result<()> {
        if !source.sha256.is_empty() && source.sha256.len() != 64 {
            return Err(Error::Invalid("that is not a sha256".into()));
        }
        std::fs::create_dir_all(self.work())?;
        let file = self.work().join(format!("{id}.restore.tar.zst"));
        let _ = std::fs::remove_file(&file);
        let got = crate::upload::download(&source.url, &file, source.bytes, source.private);
        let done = match got.await {
            Ok(()) => {
                unpacked(
                    file.clone(),
                    volume,
                    source.sha256.to_ascii_lowercase(),
                    truncate,
                )
                .await
            }
            Err(fault) => Err(Error::Runtime(format!("download failed: {fault}"))),
        };
        let _ = std::fs::remove_file(&file);
        done
    }

    pub async fn restore(
        &self,
        uuid: Uuid,
        volume: &Path,
        id: &str,
        truncate: bool,
    ) -> Result<Entry> {
        let entry = self
            .find(uuid, id)
            .ok_or_else(|| Error::Invalid(format!("backup {id} not found")))?;
        let targets = self.targets()?;
        match entry.adapter {
            Adapter::Archive => {
                unpacked(
                    PathBuf::from(&entry.location),
                    volume,
                    entry.sha256.clone(),
                    truncate,
                )
                .await?;
            }
            Adapter::S3 => {
                let bucket = Self::s3(targets)?;
                std::fs::create_dir_all(self.work())?;
                let file = self.work().join(format!("{id}.restore.tar.zst"));
                let done = match bucket.get(&entry.location, &file).await {
                    Ok(_) => unpacked(file.clone(), volume, entry.sha256.clone(), truncate).await,
                    Err(e) => Err(e),
                };
                let _ = std::fs::remove_file(&file);
                done?;
            }
            Adapter::Restic => {
                let repo = Self::restic(targets)?;
                if truncate {
                    let vol = volume.to_path_buf();
                    tokio::task::spawn_blocking(move || crate::pack::clear(&vol))
                        .await
                        .map_err(|e| Error::Runtime(e.to_string()))??;
                }
                let vol = volume.to_path_buf();
                let _aside =
                    tokio::task::spawn_blocking(move || crate::pack::SetAside::links_out(&vol))
                        .await
                        .map_err(|e| Error::Runtime(e.to_string()))??;
                repo.restore(&entry.location, volume).await?;
            }
        }
        Ok(entry)
    }

    pub async fn delete(&self, uuid: Uuid, id: &str) -> Result<()> {
        let entry = self
            .find(uuid, id)
            .ok_or_else(|| Error::Invalid(format!("backup {id} not found")))?;
        let targets = self.targets()?;
        match entry.adapter {
            Adapter::Archive => {
                let _ = std::fs::remove_file(&entry.location);
            }
            Adapter::S3 => Self::s3(targets)?.delete(&entry.location).await?,
            Adapter::Restic => Self::restic(targets)?.forget(&entry.location).await?,
        }
        self.edit(uuid, |all| all.retain(|e| e.id != id))
    }
}

async fn packed(
    volume: &Path,
    ignore: &str,
    out: PathBuf,
    progress: &Arc<Progress>,
) -> Result<crate::pack::Packed> {
    let (vol, ign, o) = (volume.to_path_buf(), ignore.to_string(), out.clone());
    let told = Arc::clone(progress);
    let packed = tokio::task::spawn_blocking(move || crate::pack::pack_told(&vol, &ign, &o, &told))
        .await
        .map_err(|e| Error::Runtime(e.to_string()))?;
    if packed.is_err() {
        let _ = std::fs::remove_file(&out);
    }
    packed
}

async fn unpacked(file: PathBuf, volume: &Path, sha256: String, truncate: bool) -> Result<()> {
    let vol = volume.to_path_buf();
    tokio::task::spawn_blocking(move || {
        if !sha256.is_empty() && crate::pack::sha256(&file)? != sha256 {
            return Err(Error::Runtime(
                "the backup doesn't match its checksum".into(),
            ));
        }
        if truncate {
            crate::pack::clear(&vol)?;
        }
        crate::pack::unpack(&file, &vol).map(|_| ())
    })
    .await
    .map_err(|e| Error::Runtime(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_default_to_none_and_read_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let remote = Remote::new(dir.path());
        assert_eq!(remote.targets().unwrap(), Targets::default());
        std::fs::write(
            dir.path().join("targets.json"),
            r#"{"s3": {"endpoint": "http://127.0.0.1:9000", "bucket": "b", "access_key": "a", "secret_key": "s", "path_style": true},
                "restic": {"repository": "/srv/restic", "password": "p"}}"#,
        )
        .unwrap();
        let targets = remote.targets().unwrap();
        assert_eq!(targets.s3.unwrap().region, "us-east-1");
        assert_eq!(targets.restic.unwrap().binary, vec!["restic".to_string()]);
    }

    #[tokio::test]
    async fn archives_honour_ignore_rules_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        let remote = Remote::new(dir.path().join("backups"));
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(volume.join("logs")).unwrap();
        std::fs::write(volume.join("world.dat"), b"original").unwrap();
        std::fs::write(volume.join("logs/latest.log"), b"noise").unwrap();
        let uuid = Uuid::new_v4();
        let entry = remote
            .take(uuid, &volume, Adapter::Archive, "logs/")
            .await
            .unwrap();
        assert_eq!(entry.files, 1);
        assert!(remote.archive_file(uuid, &entry.id).unwrap().is_file());

        std::fs::write(volume.join("world.dat"), b"griefed").unwrap();
        std::fs::write(volume.join("extra.txt"), b"x").unwrap();
        remote
            .restore(uuid, &volume, &entry.id, true)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(volume.join("world.dat")).unwrap(),
            b"original"
        );
        assert!(!volume.join("extra.txt").exists());

        remote.delete(uuid, &entry.id).await.unwrap();
        assert!(remote.list(uuid).is_empty());
        assert!(!PathBuf::from(&entry.location).exists());
    }

    #[tokio::test]
    async fn a_backup_says_what_it_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let remote = Remote::new(dir.path().join("backups"));
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(&volume).unwrap();
        std::fs::write(volume.join("a"), b"a").unwrap();
        let uuid = Uuid::new_v4();
        let take = || remote.take(uuid, &volume, Adapter::Archive, "");
        let whole = serde_json::to_value(take().await.unwrap()).unwrap();
        assert!(whole.get("left_out").is_none());
        let _socket = std::os::unix::net::UnixListener::bind(volume.join("socket")).unwrap();
        let entry = take().await.unwrap();
        assert_eq!((entry.files, entry.left_out.count), (1, 1));
        assert_eq!(remote.find(uuid, &entry.id), Some(entry));
    }

    #[tokio::test]
    async fn missing_targets_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let remote = Remote::new(dir.path());
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(&volume).unwrap();
        let uuid = Uuid::new_v4();
        let err = remote
            .take(uuid, &volume, Adapter::S3, "")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no s3 bucket"), "{err}");
        assert!(remote.list(uuid).is_empty());
        assert!(remote.delete(uuid, "nope").await.is_err());
    }

    #[tokio::test]
    async fn scheduled_backups_are_labelled_and_ids_can_be_chosen() {
        let dir = tempfile::tempdir().unwrap();
        let remote = Remote::new(dir.path().join("backups"));
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(&volume).unwrap();
        std::fs::write(volume.join("a"), b"a").unwrap();
        let server = Uuid::new_v4();
        remote
            .take(server, &volume, Adapter::Archive, "")
            .await
            .unwrap();
        let id = Uuid::new_v4();
        let label = || Label {
            id: Some(id),
            schedule: "nightly".into(),
            ..Default::default()
        };
        let entry = remote
            .take_as(server, &volume, Adapter::Archive, "", label())
            .await
            .unwrap();
        assert_eq!(entry.id, id.to_string());
        assert_eq!(remote.scheduled(), vec![(server, entry)]);
        assert!(matches!(
            remote
                .take_as(server, &volume, Adapter::Archive, "", label())
                .await,
            Err(Error::Conflict(_))
        ));
        assert_eq!(remote.list(server).len(), 2);
    }

    #[tokio::test]
    async fn a_failed_own_upload_keeps_the_archive() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("backups");
        let remote = Remote::new(&root);
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(&volume).unwrap();
        let server = Uuid::new_v4();
        let entry = remote
            .take(server, &volume, Adapter::Archive, "")
            .await
            .unwrap();
        assert!(remote.send_own(server, &entry.id).await.is_err());
        std::fs::write(
            root.join("targets.json"),
            r#"{"s3": {"endpoint": "http://127.0.0.1:1", "bucket": "b", "access_key": "a", "secret_key": "s", "path_style": true}}"#,
        )
        .unwrap();
        assert!(remote.send_own(server, &entry.id).await.is_err());
        assert!(remote.archive_file(server, &entry.id).unwrap().is_file());
    }
}
