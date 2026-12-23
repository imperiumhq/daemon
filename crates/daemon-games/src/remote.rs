use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::jobs::Progress;
use crate::line::{Line, Room, Turn};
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
    pub line: Line,
}

impl Remote {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Remote {
            root: root.into(),
            lock: Default::default(),
            line: Line::default(),
        }
    }

    pub async fn room(&self, turn: &Arc<Turn>, volume: &Path) -> Result<Arc<Room>> {
        let volume = volume.to_path_buf();
        let bytes = apart(move || Ok(crate::quota::measure(&volume))).await?;
        turn.room(&self.root, None, bytes).await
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
        self.read(uuid).unwrap_or_else(|e| {
            tracing::warn!(server = %uuid, error = %e, "the list of backups can't be read");
            Vec::new()
        })
    }

    fn read(&self, uuid: Uuid) -> Result<Vec<Entry>> {
        crate::kept::list(&self.index(uuid))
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
        let mut all = self.read(uuid)?;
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
        let turn = self.line.place(uuid)?.turn().await?;
        self.take_in(&turn, uuid, volume, adapter, ignore, label)
            .await
    }

    pub async fn take_in(
        &self,
        turn: &Arc<Turn>,
        uuid: Uuid,
        volume: &Path,
        adapter: Adapter,
        ignore: &str,
        label: Label,
    ) -> Result<Entry> {
        let targets = self.targets()?;
        let id = label.id.unwrap_or_else(Uuid::new_v4).to_string();
        if self.read(uuid)?.iter().any(|e| e.id == id) {
            return Err(Error::Conflict(format!("backup {id} already exists")));
        }
        std::fs::create_dir_all(self.work())?;
        let (vol, rules) = (volume.to_path_buf(), ignore.to_string());
        let need = apart(move || crate::pack::needs(&vol, &rules)).await?;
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
                let room = turn.room(&self.work(), Some(&partial), need).await?;
                let packed =
                    packed(volume, ignore, partial.clone(), &label.progress, &room).await?;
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
                let room = turn.room(&self.work(), Some(&out), need).await?;
                let packed = packed(volume, ignore, out.clone(), &label.progress, &room).await?;
                room.written();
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
                let room = match repo.disk() {
                    Some(disk) => Some(turn.room(disk, None, need).await?),
                    None => None,
                };
                repo.init().await?;
                let held = (Arc::clone(turn), room);
                let kept = repo
                    .backup(uuid, volume, ignore, &label.progress, held)
                    .await?;
                entry.bytes = kept.sent.tally.bytes;
                entry.files = kept.sent.tally.files + kept.sent.tally.links;
                entry.sha256 = kept.sha256;
                entry.location = kept.location;
                entry.left_out = kept.sent.left_out;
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
                if Repository::is_one_file(&entry.location) {
                    std::fs::create_dir_all(self.work())?;
                    let file = self.work().join(format!("{id}.restore.tar"));
                    let _ = std::fs::remove_file(&file);
                    let done = match repo.fetch(&entry.location, &file).await {
                        Ok(()) => {
                            unpacked(file.clone(), volume, entry.sha256.clone(), truncate).await
                        }
                        Err(e) => Err(e),
                    };
                    let _ = std::fs::remove_file(&file);
                    done?;
                    return Ok(entry);
                }
                repo.check(&entry.location).await?;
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

async fn apart<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| Error::Runtime(e.to_string()))?
}

async fn packed(
    volume: &Path,
    ignore: &str,
    out: PathBuf,
    progress: &Arc<Progress>,
    room: &Arc<Room>,
) -> Result<crate::pack::Packed> {
    let (vol, ign, o) = (volume.to_path_buf(), ignore.to_string(), out.clone());
    let (told, room) = (Arc::clone(progress), Arc::clone(room));
    let packed = apart(move || {
        let _room = room;
        crate::pack::pack_told(&vol, &ign, &o, &told)
    })
    .await;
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

    fn with_restic(root: &Path) -> Remote {
        const RESTIC: &str = r#"
repo="$RESTIC_REPOSITORY"
case "$1" in
  cat) [ "$2" = config ] || [ -e "$repo/$3" ] || exit 1 ;;
  backup) cat > "$repo/part" || exit 1
    mv "$repo/part" "$repo/0123456789abcdef"
    echo '{"message_type":"summary","snapshot_id":"0123456789abcdef"}' ;;
  dump) [ "$3" = /files.tar ] && cat "$repo/$2" ;;
  forget) rm "$repo/$3" ;;
  *) exit 1 ;;
esac
"#;
        std::fs::create_dir_all(root.join("repo")).unwrap();
        std::fs::create_dir_all(root.join("backups")).unwrap();
        std::fs::write(root.join("restic.sh"), RESTIC).unwrap();
        let targets = serde_json::json!({"restic": {
            "repository": root.join("repo"), "password": "p",
            "binary": ["sh", root.join("restic.sh")],
        }});
        std::fs::write(root.join("backups/targets.json"), targets.to_string()).unwrap();
        Remote::new(root.join("backups"))
    }

    #[tokio::test]
    async fn restic_gets_the_files_from_the_daemon_and_gives_them_back() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let remote = with_restic(&base);
        let volume = base.join("vol");
        std::fs::create_dir_all(volume.join("logs")).unwrap();
        std::fs::write(base.join("host"), b"the machine's").unwrap();
        std::os::unix::fs::symlink(base.join("host"), volume.join("link")).unwrap();
        std::fs::write(volume.join("world.dat"), vec![7u8; 300_000]).unwrap();
        std::fs::write(volume.join("logs/latest.log"), b"noise").unwrap();
        let uuid = Uuid::new_v4();
        let take = || remote.take(uuid, &volume, Adapter::Restic, "logs/");
        let entry = take().await.unwrap();
        assert_eq!((entry.files, entry.bytes), (2, 300_000));
        let kept = std::fs::read(base.join("repo/0123456789abcdef")).unwrap();
        assert!(!kept.windows(8).any(|w| w == b"machine'"));

        std::fs::write(volume.join("world.dat"), b"griefed").unwrap();
        std::fs::write(volume.join("extra"), b"x").unwrap();
        remote
            .restore(uuid, &volume, &entry.id, true)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(volume.join("world.dat")).unwrap(),
            vec![7u8; 300_000]
        );
        assert!(!volume.join("extra").exists());
        assert!(volume.join("link").is_symlink());

        std::fs::rename(base.join("repo"), base.join("away")).unwrap();
        let away = remote.restore(uuid, &volume, &entry.id, true).await;
        assert!(away.is_err() && volume.join("world.dat").exists());
        std::fs::rename(base.join("away"), base.join("repo")).unwrap();
        std::fs::write(base.join("repo/0123456789abcdef"), b"damaged").unwrap();
        let damaged = remote.restore(uuid, &volume, &entry.id, true).await;
        assert!(damaged.is_err() && volume.join("world.dat").exists());
        remote.delete(uuid, &entry.id).await.unwrap();
        assert_eq!(std::fs::read_dir(base.join("repo")).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(remote.work()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn a_restic_backup_that_breaks_off_is_not_kept() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let remote = with_restic(&base);
        let volume = base.join("vol");
        let mut at = daemon_core::safefs::Dir::open(&base).unwrap();
        for name in std::iter::once("vol").chain(std::iter::repeat_n("d", 3000)) {
            at.make_dir(name.as_ref(), 0o755).unwrap();
            at = at.sub(name.as_ref()).unwrap();
        }
        let uuid = Uuid::new_v4();
        let e = remote
            .take(uuid, &volume, Adapter::Restic, "")
            .await
            .unwrap_err();
        assert!(e.to_string().contains("can't be read"), "{e}");
        assert!(remote.list(uuid).is_empty());
        assert!(!base.join("repo/0123456789abcdef").exists());
        crate::within::remove_folder(&volume).unwrap();

        std::fs::create_dir(&volume).unwrap();
        std::fs::write(volume.join("a"), vec![1u8; 1_000_000]).unwrap();
        std::fs::remove_dir_all(base.join("repo")).unwrap();
        let e = remote
            .take(uuid, &volume, Adapter::Restic, "")
            .await
            .unwrap_err();
        assert!(e.to_string().contains("restic backup exited"), "{e}");
    }

    #[tokio::test]
    async fn a_list_that_can_not_be_read_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let remote = Remote::new(dir.path().join("backups"));
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(&volume).unwrap();
        let uuid = Uuid::new_v4();
        let take = || remote.take(uuid, &volume, Adapter::Archive, "");
        take().await.unwrap();
        std::fs::write(remote.index(uuid), "[{").unwrap();
        assert!(take().await.is_err());
        assert_eq!(std::fs::read(remote.index(uuid)).unwrap(), b"[{");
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
