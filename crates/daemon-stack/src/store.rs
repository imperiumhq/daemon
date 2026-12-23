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
pub const TRIES_PER_VERSION: usize = 2;
pub const FAILURES_PER_DAY: usize = 3;
const DAY: i64 = 24 * 60 * 60;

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
    pub run: Uuid,
    pub at: i64,
    pub bytes: u64,
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub migrations: Vec<String>,
    #[serde(default)]
    pub extra: Option<Vec<String>>,
}

impl Backup {
    pub fn clean(&self) -> bool {
        self.extra.as_ref().is_some_and(Vec::is_empty)
    }

    pub fn before_update(&self) -> bool {
        self.from != self.to
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Asked,
    Saving,
    Loading,
    Undoing,
    Starting,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Plan {
    pub backup: Uuid,
    pub safety: Option<Uuid>,
    pub current: String,
    pub phase: Phase,
    pub started_at: i64,
    #[serde(default)]
    pub why: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Outcome {
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Try {
    version: String,
    at: i64,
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

    pub fn taken(&self) -> PathBuf {
        self.root.join("taken")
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
            (self.taken(), 0o700),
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
        Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|_| {
            anyhow::anyhow!("another update or restore is already running. Try again in a minute")
        })
    }

    pub fn status(&self) -> Option<Status> {
        read(&self.status_dir().join("status.json"))
    }

    pub fn save_status(&self, status: &Status) -> anyhow::Result<()> {
        if status.finished_at.is_some() && status.step > Step::Check {
            let _ = write(&self.root.join("last.json"), status, 0o600);
        }
        write(&self.status_dir().join("status.json"), status, 0o644)
    }

    pub fn last_real_run(&self) -> Option<Status> {
        read(&self.root.join("last.json"))
    }

    pub fn plan(&self) -> Option<Plan> {
        read(&self.root.join("restore.json"))
    }

    pub fn save_plan(&self, plan: &Plan) -> anyhow::Result<()> {
        write(&self.root.join("restore.json"), plan, 0o600)
    }

    pub fn end_plan(&self, outcome: &Outcome) {
        let _ = write(&self.root.join("restore-result.json"), outcome, 0o600);
        let _ = std::fs::remove_file(self.root.join("restore.json"));
    }

    pub fn outcome(&self) -> Option<Outcome> {
        read(&self.root.join("restore-result.json"))
    }

    pub fn unfinished(&self) -> bool {
        self.plan().is_some() || self.status().is_some_and(|s| s.state == State::Running)
    }

    fn tries(&self) -> Vec<Try> {
        read(&self.root.join("tries.json")).unwrap_or_default()
    }

    pub fn may_try(&self, version: &str, now: i64) -> anyhow::Result<()> {
        let tries = self.tries();
        anyhow::ensure!(
            tries.iter().filter(|t| t.version == version).count() < TRIES_PER_VERSION,
            "{version} has failed here {TRIES_PER_VERSION} times, so it is not tried again. To allow it, run on the machine: sudo imperium-updater retry"
        );
        anyhow::ensure!(
            tries.iter().filter(|t| t.at > now - DAY).count() < FAILURES_PER_DAY,
            "updates have failed here {FAILURES_PER_DAY} times in a day. Wait until tomorrow, or run on the machine: sudo imperium-updater retry"
        );
        Ok(())
    }

    pub fn add_try(&self, version: &str, now: i64) -> anyhow::Result<()> {
        let mut tries = self.tries();
        tries.push(Try {
            version: version.into(),
            at: now,
        });
        write(&self.root.join("tries.json"), &tries, 0o600)
    }

    pub fn it_worked(&self, version: &str) {
        let mut tries = self.tries();
        tries.retain(|t| t.version != version);
        let _ = write(&self.root.join("tries.json"), &tries, 0o600);
    }

    pub fn clear_tries(&self) -> anyhow::Result<()> {
        write(&self.root.join("tries.json"), &Vec::<Try>::new(), 0o600)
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
        Ok(daemon_selfupdate::index::not_older_than_seen(
            &self.root.join("seen.json"),
            issued_at,
        )?)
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
        all.sort_by_key(|b| std::cmp::Reverse((b.at, b.extra.as_ref().map_or(0, Vec::len))));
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

    pub fn clean_backup_of(&self, version: &str) -> Option<Backup> {
        self.list_backups()
            .into_iter()
            .find(|b| b.before_update() && b.from == version && b.clean())
    }

    pub fn best_to_restore(&self) -> Option<Backup> {
        let all = self.list_backups();
        let mut before = all.iter().filter(|b| b.before_update());
        before
            .clone()
            .find(|b| b.clean())
            .or_else(|| before.next())
            .cloned()
    }

    pub fn prune_backups(&self) {
        let all = self.list_backups();
        let keep = worth_keeping(&all);
        for old in all.iter().filter(|b| !keep.contains(&b.id)) {
            let _ = std::fs::remove_file(self.dump_path(old.id));
            let _ = std::fs::remove_file(self.backups().join(format!("{}.json", old.id)));
        }
    }
}

fn worth_keeping(newest_first: &[Backup]) -> Vec<Uuid> {
    let mut keep: Vec<Uuid> = newest_first
        .iter()
        .take(KEEP_BACKUPS)
        .map(|b| b.id)
        .collect();
    let mut versions: Vec<&str> = Vec::new();
    for b in newest_first.iter().filter(|b| b.before_update()) {
        if !versions.contains(&b.from.as_str()) {
            versions.push(&b.from);
        }
    }
    for version in versions.into_iter().take(2) {
        let of = || newest_first.iter().rev().filter(|b| b.from == version);
        if let Some(b) = of().find(|b| b.clean()).or_else(|| of().next()) {
            keep.push(b.id);
        }
    }
    keep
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
            run: Uuid::new_v4(),
            at,
            bytes: 1,
            from: "1.0.0".into(),
            to: "1.1.0".into(),
            migrations: Vec::new(),
            extra: Some(Vec::new()),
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

    fn keep(store: &Store, b: Backup) -> Uuid {
        std::fs::write(store.dump_path(b.id), "x").unwrap();
        store.save_backup(&b).unwrap();
        b.id
    }

    fn dirty(at: i64) -> Backup {
        Backup {
            extra: Some(vec!["0099_new.sql".into()]),
            ..backup(at)
        }
    }

    #[test]
    fn the_first_backup_of_a_version_outlives_later_ones() {
        let (_dir, store) = store();
        let first = keep(&store, backup(1));
        for at in 2..=6 {
            keep(&store, dirty(at));
        }
        store.save_backup(&backup(9)).unwrap();
        store.prune_backups();
        let left: Vec<_> = store.list_backups().iter().map(|b| b.at).collect();
        assert_eq!(left, [6, 5, 4, 1]);
        assert_eq!(store.best_to_restore().unwrap().id, first);
        assert_eq!(store.clean_backup_of("1.0.0").unwrap().id, first);
        assert!(store.clean_backup_of("1.1.0").is_none());
    }

    #[test]
    fn a_clean_backup_wins_over_the_oldest_and_unknown_is_not_clean() {
        let (_dir, store) = store();
        keep(
            &store,
            Backup {
                extra: None,
                ..backup(1)
            },
        );
        assert!(!store.best_to_restore().unwrap().clean());
        let clean = keep(&store, backup(2));
        for at in 3..=6 {
            keep(&store, dirty(at));
        }
        store.prune_backups();
        assert_eq!(store.best_to_restore().unwrap().id, clean);
    }

    #[test]
    fn a_version_that_keeps_failing_is_left_alone_until_someone_says_so() {
        let (_dir, store) = store();
        let now = 1_000_000;
        store.may_try("1.1.0", now).unwrap();
        store.add_try("1.1.0", now).unwrap();
        store.may_try("1.1.0", now).unwrap();
        store.add_try("1.1.0", now).unwrap();
        assert!(store.may_try("1.1.0", now + 10 * DAY).is_err());
        store.may_try("1.2.0", now).unwrap();
        store.add_try("1.2.0", now).unwrap();
        assert!(store.may_try("1.3.0", now).is_err());
        store.may_try("1.3.0", now + DAY + 1).unwrap();
        store.it_worked("1.2.0");
        store.may_try("1.3.0", now).unwrap();
        store.clear_tries().unwrap();
        store.may_try("1.1.0", now).unwrap();
    }

    #[test]
    fn a_refusal_does_not_hide_the_last_real_run() {
        let (_dir, store) = store();
        let status = |state, step| Status {
            id: Uuid::new_v4(),
            from: "1.0.0".into(),
            to: "1.1.0".into(),
            state,
            step,
            steps: Vec::new(),
            message: None,
            migrations: Vec::new(),
            backup: None,
            started_at: 1,
            finished_at: Some(2),
        };
        let real = status(State::RolledBack, Step::Rollback);
        store.save_status(&real).unwrap();
        store
            .save_status(&status(State::Failed, Step::Check))
            .unwrap();
        assert_eq!(store.last_real_run().unwrap(), real);
        assert_eq!(store.status().unwrap().state, State::Failed);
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
