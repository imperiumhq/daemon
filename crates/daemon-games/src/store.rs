use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::files::VolumeFiles;
use crate::model::{Install, ServerSpec};
use crate::quota::{Gate, Gates, Room};
use crate::within::remove_folder;
use crate::{Error, Result};

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
    gates: Arc<Gates>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Record {
    pub wanted: bool,
    pub install: Install,
    pub install_error: Option<String>,
    pub files_changed: bool,
    pub applied: Option<ServerSpec>,
    pub disk_grace_hours: u32,
    pub was_root: bool,
}

impl Store {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        for dir in [
            root.join("servers"),
            root.join("volumes"),
            root.join("backups"),
            root.join("states"),
        ] {
            std::fs::create_dir_all(&dir)?;
        }
        if let Err(e) = close(&root) {
            tracing::warn!(folder = %root.display(), error = %e, "the folder can't be closed to other users");
        }
        restrict(&root.join("servers"));
        restrict(&root.join("states"));
        Ok(Store {
            root,
            gates: Arc::default(),
        })
    }

    pub fn let_in(&self, group: u32) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let now = std::fs::metadata(&self.root)?;
        if now.gid() != group {
            std::os::unix::fs::chown(&self.root, None, Some(group))?;
        }
        if now.mode() & 0o7777 != PASSABLE {
            set_mode(&self.root, PASSABLE)?;
        }
        Ok(())
    }

    pub fn gate(&self, uuid: Uuid) -> Arc<Gate> {
        self.gates.get(uuid)
    }

    pub fn room(&self, uuid: Uuid) -> Room {
        Room {
            gate: self.gate(uuid),
            trash: self.trash(uuid),
            volume: self.volume(uuid),
        }
    }

    pub fn files(&self, spec: &ServerSpec) -> Result<VolumeFiles> {
        let volume = self.volume(spec.uuid);
        std::fs::create_dir_all(&volume)?;
        let deny = spec
            .egg
            .as_ref()
            .map(|e| e.file_denylist.as_slice())
            .unwrap_or_default();
        Ok(VolumeFiles::new(std::fs::canonicalize(volume)?)
            .with_denylist(deny)
            .with_room(self.room(spec.uuid)))
    }

    fn record_path(&self, uuid: Uuid) -> PathBuf {
        self.root.join("states").join(format!("{uuid}.json"))
    }

    pub fn record(&self, uuid: Uuid) -> Option<Record> {
        let bytes = std::fs::read(self.record_path(uuid)).ok()?;
        serde_json::from_slice(&bytes)
            .inspect_err(
                |e| tracing::warn!(server = %uuid, error = %e, "the saved state is damaged"),
            )
            .ok()
    }

    pub fn save_record(&self, uuid: Uuid, record: &Record) -> Result<()> {
        write_whole(&self.record_path(uuid), &serde_json::to_vec_pretty(record)?)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn volume(&self, uuid: Uuid) -> PathBuf {
        self.root.join("volumes").join(uuid.to_string())
    }

    pub fn crashes(&self, uuid: Uuid) -> crate::crash::History {
        crate::crash::History::new(self.root.join("crashes").join(format!("{uuid}.json")))
    }

    pub fn trash(&self, uuid: Uuid) -> crate::trash::Trash {
        crate::trash::Trash::new(self.root.join("trash").join(uuid.to_string()))
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.root.join("backups")
    }

    fn spec_path(&self, uuid: Uuid) -> PathBuf {
        self.root.join("servers").join(format!("{uuid}.json"))
    }

    pub fn save(&self, spec: &ServerSpec) -> Result<()> {
        write_whole(
            &self.spec_path(spec.uuid),
            &serde_json::to_vec_pretty(spec)?,
        )?;

        let volume = self.volume(spec.uuid);
        std::fs::create_dir_all(&volume)?;
        Ok(())
    }

    pub fn load(&self, uuid: Uuid) -> Result<ServerSpec> {
        let json = std::fs::read(self.spec_path(uuid)).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::NotFound(uuid),
            _ => Error::Io(e),
        })?;
        Ok(serde_json::from_slice(&json)?)
    }

    pub fn all(&self) -> Result<Vec<ServerSpec>> {
        let mut specs = Vec::new();
        for entry in std::fs::read_dir(self.root.join("servers"))?.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(json) = std::fs::read(&path) else {
                continue;
            };
            match serde_json::from_slice::<ServerSpec>(&json) {
                Ok(spec) => specs.push(spec),
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "skipping unreadable server")
                }
            }
        }
        specs.sort_by_key(|s| s.uuid);
        Ok(specs)
    }

    pub fn remove(&self, uuid: Uuid, with_files: bool) -> Result<()> {
        let spec = self.spec_path(uuid);
        if !spec.exists() {
            return Err(Error::NotFound(uuid));
        }
        if with_files {
            remove_folder(&self.volume(uuid))?;
        }
        remove_folder(self.trash(uuid).dir())?;
        crate::parts::forget_server(self, uuid);
        let _ = std::fs::remove_file(self.crashes(uuid).path());
        let _ = std::fs::remove_file(self.record_path(uuid));
        std::fs::remove_file(spec)?;
        self.gates.forget(uuid);
        Ok(())
    }

    pub fn disk_usage(&self, uuid: Uuid) -> u64 {
        crate::quota::measure(&self.volume(uuid))
    }
}

fn write_whole(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;

    let partial = path.with_extension("json.partial");
    let mut file = std::fs::File::create(&partial)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&partial, path)?;
    Ok(())
}

const PASSABLE: u32 = 0o710;

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

fn close(root: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata(root)?.mode() & 0o7777 {
        PASSABLE => Ok(()),
        _ => set_mode(root, 0o700),
    }
}

fn restrict(path: &Path) {
    let _ = set_mode(path, 0o700);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(uuid: Uuid) -> ServerSpec {
        serde_json::from_value(serde_json::json!({
            "uuid": uuid,
            "image": "alpine:3",
            "startup": "sh -c 'echo hi'",
        }))
        .unwrap()
    }

    #[test]
    fn only_the_daemon_and_the_engine_get_through_the_folder() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("games");
        std::fs::create_dir(&root).unwrap();
        let mode = || std::fs::metadata(&root).unwrap().mode() & 0o7777;
        for old in [0o755, 0o777, 0o750] {
            set_mode(&root, old).unwrap();
            let store = Store::open(&root).unwrap();
            assert_eq!(mode(), 0o700);
            store.let_in(crate::owner::me().1).unwrap();
            assert_eq!(mode(), 0o710);
            Store::open(&root).unwrap();
            assert_eq!(mode(), 0o710);
        }
    }

    #[test]
    fn saves_loads_and_lists_servers() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        store.save(&spec(a)).unwrap();
        store.save(&spec(b)).unwrap();

        assert_eq!(store.load(a).unwrap().uuid, a);
        assert!(store.volume(a).is_dir());
        assert_eq!(store.all().unwrap().len(), 2);
    }

    #[test]
    fn a_missing_server_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let uuid = Uuid::new_v4();
        assert!(matches!(store.load(uuid), Err(Error::NotFound(u)) if u == uuid));
        assert!(matches!(store.remove(uuid, true), Err(Error::NotFound(_))));
    }

    #[test]
    fn removing_can_keep_or_drop_the_volume() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let keep = Uuid::new_v4();
        let drop = Uuid::new_v4();
        for uuid in [keep, drop] {
            store.save(&spec(uuid)).unwrap();
            std::fs::write(store.volume(uuid).join("world.dat"), b"12345").unwrap();
        }
        assert_eq!(store.disk_usage(keep), 4096);

        store.remove(keep, false).unwrap();
        store.remove(drop, true).unwrap();
        assert!(store.volume(keep).join("world.dat").is_file());
        assert!(!store.volume(drop).exists());
        assert!(store.all().unwrap().is_empty());
    }

    #[test]
    fn a_server_with_very_deep_folders_can_be_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let uuid = Uuid::new_v4();
        store.save(&spec(uuid)).unwrap();
        let trash = store.trash(uuid).dir().to_path_buf();
        std::fs::create_dir_all(&trash).unwrap();
        for root in [store.volume(uuid), trash.clone()] {
            let mut at = daemon_core::safefs::Dir::open(&root).unwrap();
            for _ in 0..20_000 {
                at.make_dir("d".as_ref(), 0o755).unwrap();
                at = at.sub("d".as_ref()).unwrap();
            }
        }
        store.remove(uuid, true).unwrap();
        assert!(!store.volume(uuid).exists() && !trash.exists());
    }

    #[test]
    fn a_server_stays_known_until_its_files_are_gone() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let uuid = Uuid::new_v4();
        store.save(&spec(uuid)).unwrap();
        let in_the_way = store.trash(uuid).dir().parent().unwrap().to_path_buf();
        std::fs::write(&in_the_way, b"in the way").unwrap();
        assert!(store.remove(uuid, true).is_err());
        assert_eq!(store.load(uuid).unwrap().uuid, uuid);
        std::fs::remove_file(&in_the_way).unwrap();
        store.remove(uuid, true).unwrap();
        assert!(matches!(store.remove(uuid, true), Err(Error::NotFound(_))));
    }

    #[test]
    fn what_a_server_was_doing_is_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let uuid = Uuid::new_v4();
        store.save(&spec(uuid)).unwrap();
        assert_eq!(store.record(uuid), None);
        let record = Record {
            wanted: true,
            install: Install::Running,
            ..Default::default()
        };
        store.save_record(uuid, &record).unwrap();
        assert_eq!(
            Store::open(dir.path()).unwrap().record(uuid),
            Some(record.clone())
        );
        std::fs::write(store.record_path(uuid), b"{\"later\": 1}").unwrap();
        assert_eq!(store.record(uuid), Some(Record::default()));
        store.save_record(uuid, &record).unwrap();
        store.remove(uuid, true).unwrap();
        assert_eq!(store.record(uuid), None);
    }

    #[test]
    fn everyone_shares_one_disk_gate_for_a_server() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let spec = spec(Uuid::new_v4());
        let files = store.clone().files(&spec).unwrap();
        store.gate(spec.uuid).set_suspended(true);
        assert!(files.suspended());
    }

    #[test]
    fn skips_files_that_are_not_servers() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        std::fs::write(dir.path().join("servers/junk.json"), b"{").unwrap();
        std::fs::write(dir.path().join("servers/notes.txt"), b"x").unwrap();
        store.save(&spec(Uuid::new_v4())).unwrap();
        assert_eq!(store.all().unwrap().len(), 1);
    }
}
