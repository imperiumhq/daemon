use std::fs::File;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nix::fcntl::{Flock, FlockArg};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::env::replace;
use crate::PROTOCOL;

pub const API_USER: u32 = 10001;
pub const KEEP_BACKUPS: usize = 3;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Running,
    Done,
    Failed,
    RolledBack,
    Stuck,
    Restored,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Check,
    Download,
    Backup,
    Install,
    Health,
    Rollback,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Passed {
    pub step: Step,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Backup {
    pub id: Uuid,
    pub at: i64,
    pub bytes: u64,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub id: Uuid,
    pub from: String,
    pub to: String,
    pub state: State,
    pub step: Step,
    pub steps: Vec<Passed>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub migrations: Vec<String>,
    #[serde(default)]
    pub backup: Option<Backup>,
    pub started_at: i64,
    #[serde(default)]
    pub finished_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Helper {
    pub protocol: u32,
    pub version: String,
    pub installed: String,
    pub services: Vec<String>,
    pub layout: u32,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Seen {
    issued_at: i64,
}

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

fn read<T: DeserializeOwned>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn write<T: Serialize>(path: &Path, value: &T, mode: u32) -> anyhow::Result<()> {
    replace(path, &serde_json::to_vec_pretty(value)?, mode)?;
    Ok(())
}

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn inbox(&self) -> PathBuf {
        self.root.join("inbox")
    }

    pub fn backups(&self) -> PathBuf {
        self.root.join("backups")
    }

    fn status_dir(&self) -> PathBuf {
        self.root.join("status")
    }

    pub fn prepare(&self, owner: Option<u32>) -> anyhow::Result<()> {
        for (dir, mode) in [
            (self.root.clone(), 0o700),
            (self.inbox(), 0o700),
            (self.backups(), 0o700),
            (self.status_dir(), 0o755),
        ] {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(mode)
                .create(&dir)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode))?;
        }
        if let Some(uid) = owner {
            std::os::unix::fs::chown(self.inbox(), Some(uid), Some(uid))?;
        }
        Ok(())
    }

    pub fn lock(&self) -> anyhow::Result<Flock<File>> {
        let file = File::create(self.root.join("lock"))?;
        Flock::lock(file, FlockArg::LockExclusiveNonblock)
            .map_err(|_| anyhow::anyhow!("another update or restore is already running"))
    }

    pub fn status(&self) -> Option<Status> {
        read(&self.status_dir().join("status.json"))
    }

    pub fn save_status(&self, status: &Status) -> anyhow::Result<()> {
        write(&self.status_dir().join("status.json"), status, 0o644)
    }

    pub fn save_helper(
        &self,
        version: &str,
        installed: &str,
        services: Vec<String>,
        layout: u32,
    ) -> anyhow::Result<()> {
        let helper = Helper {
            protocol: PROTOCOL,
            version: version.into(),
            installed: installed.into(),
            services,
            layout,
        };
        write(&self.status_dir().join("helper.json"), &helper, 0o644)
    }

    pub fn fresh(&self, issued_at: i64) -> anyhow::Result<()> {
        let path = self.root.join("seen.json");
        let seen: Seen = read(&path).unwrap_or_default();
        anyhow::ensure!(
            issued_at >= seen.issued_at,
            "the release list that was downloaded is older than one seen before, so it was not used"
        );
        write(&path, &Seen { issued_at }, 0o600)
    }

    pub fn dump_path(&self, id: Uuid) -> PathBuf {
        self.backups().join(format!("{id}.dump"))
    }

    pub fn save_backup(&self, backup: &Backup) -> anyhow::Result<()> {
        write(
            &self.backups().join(format!("{}.json", backup.id)),
            backup,
            0o600,
        )
    }

    pub fn save_migrations(&self, id: Uuid, names: &[String]) -> anyhow::Result<()> {
        write(
            &self.root.join("migrations.json"),
            &(id, names.to_vec()),
            0o600,
        )
    }

    pub fn migrations_before(&self, id: Uuid) -> Option<Vec<String>> {
        read::<(Uuid, Vec<String>)>(&self.root.join("migrations.json"))
            .filter(|(of, _)| *of == id)
            .map(|(_, names)| names)
    }

    pub fn list_backups(&self) -> Vec<Backup> {
        let Ok(entries) = std::fs::read_dir(self.backups()) else {
            return Vec::new();
        };
        let mut all: Vec<Backup> = entries
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| read(&e.path()))
            .filter(|b: &Backup| self.dump_path(b.id).exists())
            .collect();
        all.sort_by_key(|b| std::cmp::Reverse(b.at));
        all
    }

    pub fn drop_unfinished_dumps(&self) {
        let Ok(entries) = std::fs::read_dir(self.backups()) else {
            return;
        };
        for path in entries.flatten().map(|e| e.path()) {
            if path.extension().is_some_and(|x| x == "dump")
                && !path.with_extension("json").exists()
            {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    pub fn prune_backups(&self) {
        for old in self.list_backups().into_iter().skip(KEEP_BACKUPS) {
            let _ = std::fs::remove_file(self.dump_path(old.id));
            let _ = std::fs::remove_file(self.backups().join(format!("{}.json", old.id)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("updater"));
        store.prepare(None).unwrap();
        (dir, store)
    }

    fn backup(at: i64) -> Backup {
        Backup {
            id: Uuid::new_v4(),
            at,
            bytes: 1,
            from: "1.0.0".into(),
            to: "1.1.0".into(),
        }
    }

    #[test]
    fn an_older_release_list_is_refused() {
        let (_dir, store) = store();
        store.fresh(100).unwrap();
        store.fresh(100).unwrap();
        assert!(store.fresh(99).is_err());
        store.fresh(101).unwrap();
        assert!(store.fresh(100).is_err());
    }

    #[test]
    fn only_the_newest_backups_stay() {
        let (_dir, store) = store();
        for at in 1..=5 {
            let b = backup(at);
            std::fs::write(store.dump_path(b.id), "x").unwrap();
            store.save_backup(&b).unwrap();
        }
        store.save_backup(&backup(9)).unwrap();
        store.prune_backups();
        let left: Vec<_> = store.list_backups().iter().map(|b| b.at).collect();
        assert_eq!(left, [5, 4, 3]);
    }

    #[test]
    fn dumps_that_never_finished_are_cleared() {
        let (_dir, store) = store();
        let whole = backup(1);
        std::fs::write(store.dump_path(whole.id), "x").unwrap();
        store.save_backup(&whole).unwrap();
        let half = store.dump_path(Uuid::new_v4());
        std::fs::write(&half, "x").unwrap();
        store.drop_unfinished_dumps();
        assert!(!half.exists());
        assert!(store.dump_path(whole.id).exists());
    }

    #[test]
    fn one_run_at_a_time() {
        let (_dir, store) = store();
        let held = store.lock().unwrap();
        assert!(store.lock().is_err());
        drop(held);
        assert!(store.lock().is_ok());
    }

    #[test]
    fn backups_are_private_and_status_is_readable() {
        let (_dir, store) = store();
        let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(store.backups()), 0o700);
        assert_eq!(mode(store.inbox()), 0o700);
        store
            .save_helper("1.0.0", "1.0.0", vec!["api".into()], 1)
            .unwrap();
        assert_eq!(mode(store.root.join("status/helper.json")), 0o644);
    }
}
