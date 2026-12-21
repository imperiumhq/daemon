use std::path::Path;
use std::time::Duration;

use daemon_selfupdate::index::valid_version;
use daemon_selfupdate::{Index, Release};
use uuid::Uuid;

use crate::now;
use crate::store::{Backup, Passed, State, Status, Step, Store};

pub const IMAGE_ROOM: u64 = 3 * 1024 * 1024 * 1024;
pub const SPARE_ROOM: u64 = 512 * 1024 * 1024;
pub const API_WAIT: Duration = Duration::from_secs(15 * 60);
pub const BACK_WAIT: Duration = Duration::from_secs(5 * 60);

pub trait Stack {
    fn installed(&self) -> anyhow::Result<String>;
    fn services(&self) -> anyhow::Result<Vec<String>>;
    fn image_room(&self) -> anyhow::Result<u64>;
    fn backup_room(&self) -> anyhow::Result<u64>;
    fn database_bytes(&self) -> anyhow::Result<u64>;
    fn migrations(&self) -> anyhow::Result<Vec<String>>;
    fn pull(&self, image: &str, digest: &str, version: &str) -> anyhow::Result<()>;
    fn has(&self, image: &str, version: &str) -> bool;
    fn stop(&self, services: &[String]) -> anyhow::Result<()>;
    fn dump(&self, to: &Path, limit: u64) -> anyhow::Result<u64>;
    fn load(&self, from: &Path) -> anyhow::Result<()>;
    fn set_version(&self, version: &str) -> anyhow::Result<()>;
    fn up(&self, services: &[String]) -> anyhow::Result<()>;
    fn wait(&self, service: &str, version: &str, timeout: Duration) -> anyhow::Result<()>;
    fn forget(&self, image: &str, version: &str);
}

pub fn image_of(service: &str) -> Option<&'static str> {
    match service {
        "api" | "plugins" => Some("api"),
        "panel" => Some("panel"),
        _ => None,
    }
}

fn ours(services: Vec<String>) -> anyhow::Result<Vec<String>> {
    let found: Vec<String> = ["plugins", "api", "panel"]
        .into_iter()
        .filter(|s| services.iter().any(|x| x == s))
        .map(String::from)
        .collect();
    anyhow::ensure!(
        found.iter().any(|s| s == "api"),
        "the API does not run from the compose file here"
    );
    Ok(found)
}

fn database_users(services: &[String]) -> Vec<String> {
    services
        .iter()
        .filter(|s| *s == "api" || *s == "plugins")
        .cloned()
        .collect()
}

struct Run<'a, S: Stack> {
    stack: &'a S,
    store: &'a Store,
    status: Status,
}

impl<S: Stack> Run<'_, S> {
    fn step(&mut self, step: Step) -> anyhow::Result<()> {
        self.status.step = step;
        self.status.steps.push(Passed { step, at: now() });
        self.store.save_status(&self.status)
    }

    fn finish(mut self, state: State, message: Option<String>) -> anyhow::Result<Status> {
        self.status.state = state;
        self.status.message = message;
        self.status.finished_at = Some(now());
        self.store.save_status(&self.status)?;
        Ok(self.status)
    }

    fn wait_all(&self, services: &[String], version: &str, api: Duration) -> anyhow::Result<()> {
        for service in services.iter().filter(|s| *s != "plugins") {
            let limit = if service == "api" { api } else { BACK_WAIT };
            self.stack.wait(service, version, limit)?;
        }
        Ok(())
    }

    fn go_back(mut self, services: &[String], why: String) -> anyhow::Result<Status> {
        let from = self.status.from.clone();
        self.step(Step::Rollback)?;
        let back = self
            .stack
            .set_version(&from)
            .and_then(|()| self.stack.up(services))
            .and_then(|()| self.wait_all(services, &from, BACK_WAIT));
        self.note_migrations();
        match back {
            Ok(()) => self.finish(State::RolledBack, Some(why)),
            Err(e) => self.finish(
                State::Stuck,
                Some(format!(
                    "{why} Going back to {from} did not work either: {e}"
                )),
            ),
        }
    }

    fn note_migrations(&mut self) {
        let Some(before) = self.store.migrations_before(self.status.id) else {
            return;
        };
        if let Ok(after) = self.stack.migrations() {
            self.status.migrations = after.into_iter().filter(|m| !before.contains(m)).collect();
        }
    }
}

pub fn refuse(
    store: &Store,
    id: Uuid,
    from: &str,
    to: &str,
    why: String,
) -> anyhow::Result<Status> {
    let at = now();
    let status = Status {
        id,
        from: from.into(),
        to: to.into(),
        state: State::Failed,
        step: Step::Check,
        steps: vec![Passed {
            step: Step::Check,
            at,
        }],
        message: Some(why),
        migrations: Vec::new(),
        backup: None,
        started_at: at,
        finished_at: Some(at),
    };
    store.save_status(&status)?;
    Ok(status)
}

fn check<'i, S: Stack>(
    stack: &S,
    index: &'i Index,
    installed: &str,
    version: &str,
    services: &[String],
    layout: u32,
) -> anyhow::Result<(&'i Release, u64)> {
    let release = index
        .find(version)
        .ok_or_else(|| anyhow::anyhow!("{version} is not in the signed list of releases"))?;
    release.allows(installed)?;
    anyhow::ensure!(
        release.layout <= layout,
        "{version} changes how Imperium is set up on this machine. Run the installer again to get it: curl -fsSL rcon.sh | sudo sh"
    );
    for service in services {
        let image = image_of(service).unwrap_or_default();
        anyhow::ensure!(
            release.images.contains_key(image),
            "{version} was published without the {image} image"
        );
    }
    let room = stack.image_room()?;
    anyhow::ensure!(
        room >= IMAGE_ROOM,
        "Docker has {} MB of disk free, and an update needs {} MB",
        room >> 20,
        IMAGE_ROOM >> 20
    );
    let database = stack.database_bytes()?;
    let room = stack.backup_room()?;
    let need = database.saturating_add(SPARE_ROOM);
    anyhow::ensure!(
        room >= need,
        "the database backup needs {} MB of disk free, and there are {} MB",
        need >> 20,
        room >> 20
    );
    Ok((release, room - SPARE_ROOM))
}

pub fn update<S: Stack>(
    stack: &S,
    store: &Store,
    index: &Index,
    id: Uuid,
    version: &str,
    layout: u32,
) -> anyhow::Result<Status> {
    let installed = stack.installed()?;
    let mut run = Run {
        stack,
        store,
        status: Status {
            id,
            from: installed.clone(),
            to: version.into(),
            state: State::Running,
            step: Step::Check,
            steps: Vec::new(),
            message: None,
            migrations: Vec::new(),
            backup: None,
            started_at: now(),
            finished_at: None,
        },
    };
    run.step(Step::Check)?;
    let services = match stack.services().and_then(ours) {
        Ok(s) => s,
        Err(e) => return run.finish(State::Failed, Some(e.to_string())),
    };
    let (release, limit) = match check(stack, index, &installed, version, &services, layout) {
        Ok(found) => found,
        Err(e) => return run.finish(State::Failed, Some(e.to_string())),
    };

    run.step(Step::Download)?;
    let mut images: Vec<&str> = services.iter().filter_map(|s| image_of(s)).collect();
    images.dedup();
    for image in images {
        if let Err(e) = stack.pull(image, &release.images[image], version) {
            return run.finish(State::Failed, Some(e.to_string()));
        }
    }

    run.step(Step::Backup)?;
    let busy = database_users(&services);
    let backup_id = Uuid::new_v4();
    let saved = stack.migrations().and_then(|before| {
        store.save_migrations(id, &before)?;
        stack.stop(&busy)?;
        let bytes = stack.dump(&store.dump_path(backup_id), limit)?;
        let backup = Backup {
            id: backup_id,
            at: now(),
            bytes,
            from: installed.clone(),
            to: version.into(),
        };
        store.save_backup(&backup)?;
        Ok(backup)
    });
    match saved {
        Ok(backup) => run.status.backup = Some(backup),
        Err(e) => {
            store.drop_unfinished_dumps();
            return run.go_back(&services, format!("The database backup failed: {e}."));
        }
    }

    run.step(Step::Install)?;
    if let Err(e) = stack
        .set_version(version)
        .and_then(|()| stack.up(&services))
    {
        return run.go_back(&services, format!("{version} did not start: {e}."));
    }

    run.step(Step::Health)?;
    if let Err(e) = run.wait_all(&services, version, API_WAIT) {
        return run.go_back(&services, format!("{version} did not become healthy: {e}."));
    }
    run.note_migrations();
    let done = run.finish(State::Done, None)?;
    let before = store.list_backups();
    store.prune_backups();
    tidy(stack, store, &before);
    Ok(done)
}

pub fn recover<S: Stack>(stack: &S, store: &Store) -> anyhow::Result<Option<Status>> {
    let Some(status) = store.status().filter(|s| s.state == State::Running) else {
        return Ok(None);
    };
    let services = ours(stack.services()?)?;
    let (step, version) = (status.step, status.to.clone());
    let mut run = Run {
        stack,
        store,
        status,
    };
    store.drop_unfinished_dumps();
    let cut = "The machine or the updater stopped in the middle of the update.";
    let ended = match step {
        Step::Check | Step::Download => run.finish(State::Failed, Some(cut.into())),
        Step::Backup | Step::Rollback => run.go_back(&services, cut.into()),
        Step::Install | Step::Health => {
            let healthy = stack
                .set_version(&version)
                .and_then(|()| stack.up(&services))
                .and_then(|()| run.wait_all(&services, &version, API_WAIT));
            match healthy {
                Ok(()) => {
                    run.note_migrations();
                    run.finish(State::Done, None)
                }
                Err(e) => run.go_back(&services, format!("{cut} {version} is not healthy: {e}.")),
            }
        }
    };
    ended.map(Some)
}

pub fn restore<S: Stack>(stack: &S, store: &Store, backup: &Backup) -> anyhow::Result<Status> {
    anyhow::ensure!(
        valid_version(&backup.from),
        "the backup does not say which version it belongs to"
    );
    let services = ours(stack.services()?)?;
    for service in &services {
        let image = image_of(service).unwrap_or_default();
        anyhow::ensure!(
            stack.has(image, &backup.from),
            "the {image} image for {} is no longer on this machine",
            backup.from
        );
    }
    let current = stack.installed()?;
    let room = stack.backup_room()?;
    let need = stack.database_bytes()?.saturating_add(SPARE_ROOM);
    anyhow::ensure!(
        room >= need,
        "saving the current database first needs {} MB of disk free",
        need >> 20
    );

    let busy = database_users(&services);
    let safety = Backup {
        id: Uuid::new_v4(),
        at: now(),
        bytes: 0,
        from: current.clone(),
        to: current.clone(),
    };
    let kept = store.dump_path(safety.id);
    let started_at = now();
    stack.stop(&busy)?;
    let saved = stack.dump(&kept, room - SPARE_ROOM).and_then(|bytes| {
        store.save_backup(&Backup {
            bytes,
            ..safety.clone()
        })
    });
    if let Err(e) = saved {
        stack.up(&services)?;
        anyhow::bail!("nothing was changed, because the current database could not be saved: {e}");
    }
    if let Err(e) = stack.load(&store.dump_path(backup.id)) {
        let undone = stack.load(&kept).and_then(|()| stack.up(&services));
        match undone {
            Ok(()) => anyhow::bail!("the backup did not load, so the database was put back: {e}"),
            Err(again) => anyhow::bail!(
                "the backup did not load ({e}) and putting the database back failed ({again}). The current data is in {}",
                kept.display()
            ),
        }
    }
    stack.set_version(&backup.from)?;
    stack.up(&services)?;

    let run = Run {
        stack,
        store,
        status: Status {
            id: backup.id,
            from: backup.from.clone(),
            to: backup.to.clone(),
            state: State::Restored,
            step: Step::Rollback,
            steps: vec![Passed {
                step: Step::Rollback,
                at: started_at,
            }],
            message: None,
            migrations: Vec::new(),
            backup: Some(backup.clone()),
            started_at,
            finished_at: None,
        },
    };
    match run.wait_all(&services, &backup.from, BACK_WAIT) {
        Ok(()) => run.finish(State::Restored, None),
        Err(e) => run.finish(
            State::Stuck,
            Some(format!(
                "The database is back, but {} is not healthy: {e}.",
                backup.from
            )),
        ),
    }
}

fn tidy<S: Stack>(stack: &S, store: &Store, before: &[Backup]) {
    let Ok(installed) = stack.installed() else {
        return;
    };
    let kept = store.list_backups();
    for old in before {
        let version = &old.from;
        if *version != installed
            && valid_version(version)
            && !kept.iter().any(|b| b.from == *version)
        {
            for image in ["api", "panel"] {
                stack.forget(image, version);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    use super::*;

    struct Fake {
        version: RefCell<String>,
        log: RefCell<Vec<String>>,
        broken: Vec<&'static str>,
        room: u64,
        database: u64,
        schema: Cell<usize>,
        services: Vec<&'static str>,
    }

    impl Fake {
        fn new(version: &str) -> Self {
            Self {
                version: RefCell::new(version.into()),
                log: RefCell::default(),
                broken: Vec::new(),
                room: 100 << 30,
                database: 10 << 20,
                schema: Cell::new(1),
                services: vec!["postgres", "api", "plugins", "panel", "caddy"],
            }
        }

        fn broken(mut self, what: &[&'static str]) -> Self {
            self.broken = what.to_vec();
            self
        }

        fn does(&self, what: String) -> anyhow::Result<()> {
            let failed = self.broken.iter().any(|b| *b == what);
            self.log.borrow_mut().push(what);
            anyhow::ensure!(!failed, "broken");
            Ok(())
        }

        fn log(&self) -> Vec<String> {
            self.log.borrow().clone()
        }
    }

    impl Stack for Fake {
        fn installed(&self) -> anyhow::Result<String> {
            Ok(self.version.borrow().clone())
        }
        fn services(&self) -> anyhow::Result<Vec<String>> {
            Ok(self.services.iter().map(|s| s.to_string()).collect())
        }
        fn image_room(&self) -> anyhow::Result<u64> {
            Ok(self.room)
        }
        fn backup_room(&self) -> anyhow::Result<u64> {
            Ok(self.room)
        }
        fn database_bytes(&self) -> anyhow::Result<u64> {
            Ok(self.database)
        }
        fn migrations(&self) -> anyhow::Result<Vec<String>> {
            Ok((0..self.schema.get()).map(|n| format!("{n}.sql")).collect())
        }
        fn pull(&self, image: &str, digest: &str, version: &str) -> anyhow::Result<()> {
            assert!(digest.starts_with("sha256:"));
            self.does(format!("pull {image} {version}"))
        }
        fn has(&self, _: &str, _: &str) -> bool {
            !self.broken.contains(&"has")
        }
        fn stop(&self, services: &[String]) -> anyhow::Result<()> {
            self.does(format!("stop {}", services.join(" ")))
        }
        fn dump(&self, to: &Path, _: u64) -> anyhow::Result<u64> {
            self.does("dump".into())?;
            std::fs::write(to, "dump")?;
            Ok(4)
        }
        fn load(&self, _: &Path) -> anyhow::Result<()> {
            let first = !self.log().contains(&"load".to_string());
            let result = self.does("load".into());
            if first {
                result
            } else {
                Ok(())
            }
        }
        fn set_version(&self, version: &str) -> anyhow::Result<()> {
            *self.version.borrow_mut() = version.into();
            Ok(())
        }
        fn up(&self, services: &[String]) -> anyhow::Result<()> {
            let version = self.installed()?;
            if version == "1.1.0" {
                self.schema.set(2);
            }
            self.does(format!("up {} {version}", services.join(" ")))
        }
        fn wait(&self, service: &str, version: &str, _: Duration) -> anyhow::Result<()> {
            self.does(format!("wait {service} {version}"))
        }
        fn forget(&self, image: &str, version: &str) {
            let _ = self.does(format!("forget {image} {version}"));
        }
    }

    fn index() -> Index {
        let mut index = Index::empty();
        let digest = format!("sha256:{}", "a".repeat(64));
        for (version, layout) in [("1.1.0", 1), ("2.0.0", 2)] {
            index.put(Release {
                version: version.into(),
                channel: "stable".into(),
                released_at: 1,
                min_from: None,
                layout,
                notes: String::new(),
                images: BTreeMap::from([
                    ("api".into(), digest.clone()),
                    ("panel".into(), digest.clone()),
                ]),
                daemon: BTreeMap::new(),
            });
        }
        index
    }

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("updater"));
        store.prepare(None).unwrap();
        (dir, store)
    }

    fn go(stack: &Fake, store: &Store, version: &str) -> Status {
        let done = update(stack, store, &index(), Uuid::new_v4(), version, 1).unwrap();
        assert_eq!(store.status().unwrap(), done);
        done
    }

    #[test]
    fn a_good_update_backs_up_before_the_new_version_starts() {
        let (_dir, store) = store();
        let stack = Fake::new("1.0.0");
        let done = go(&stack, &store, "1.1.0");
        assert_eq!(done.state, State::Done);
        assert_eq!(done.migrations, ["1.sql"]);
        assert_eq!(
            stack.log(),
            [
                "pull api 1.1.0",
                "pull panel 1.1.0",
                "stop plugins api",
                "dump",
                "up plugins api panel 1.1.0",
                "wait api 1.1.0",
                "wait panel 1.1.0",
            ]
        );
        assert_eq!(store.list_backups()[0].from, "1.0.0");
    }

    #[test]
    fn a_reused_request_id_can_not_replace_an_older_backup() {
        let (_dir, store) = store();
        let id = Uuid::new_v4();
        let stack = Fake::new("1.0.0");
        update(&stack, &store, &index(), id, "1.1.0", 1).unwrap();
        let first = store.list_backups().remove(0);
        let stack = Fake::new("1.0.0").broken(&["dump"]);
        update(&stack, &store, &index(), id, "1.1.0", 1).unwrap();
        assert_eq!(store.list_backups(), [first.clone()]);
        assert!(store.dump_path(first.id).exists());
    }

    #[test]
    fn refused_versions_touch_nothing() {
        for (installed, wanted, word) in [
            ("1.1.0", "1.1.0", "not newer"),
            ("1.2.0", "1.1.0", "not newer"),
            ("1.0.0", "1.5.0", "signed list"),
            ("1.0.0", "2.0.0", "installer"),
        ] {
            let (_dir, store) = store();
            let stack = Fake::new(installed);
            let done = go(&stack, &store, wanted);
            assert_eq!(done.state, State::Failed);
            assert!(done.message.unwrap().contains(word));
            assert!(stack.log().is_empty());
            assert_eq!(stack.installed().unwrap(), installed);
        }
    }

    #[test]
    fn a_full_disk_stops_it_before_anything_changes() {
        let (_dir, store) = store();
        let mut stack = Fake::new("1.0.0");
        stack.room = 1 << 30;
        assert_eq!(go(&stack, &store, "1.1.0").state, State::Failed);
        stack.room = 4 << 30;
        stack.database = 4 << 30;
        assert_eq!(go(&stack, &store, "1.1.0").state, State::Failed);
        assert!(stack.log().is_empty());
    }

    #[test]
    fn a_failed_download_leaves_the_panel_running() {
        let (_dir, store) = store();
        let stack = Fake::new("1.0.0").broken(&["pull panel 1.1.0"]);
        assert_eq!(go(&stack, &store, "1.1.0").state, State::Failed);
        assert!(!stack.log().iter().any(|l| l.starts_with("stop")));
    }

    #[test]
    fn a_failed_backup_starts_the_old_version_again() {
        let (_dir, store) = store();
        let stack = Fake::new("1.0.0").broken(&["dump"]);
        let done = go(&stack, &store, "1.1.0");
        assert_eq!(done.state, State::RolledBack);
        assert!(done.backup.is_none());
        assert!(stack.log().contains(&"up plugins api panel 1.0.0".into()));
        assert!(!stack
            .log()
            .iter()
            .any(|l| l.ends_with("panel 1.1.0") && l.starts_with("up")));
    }

    #[test]
    fn an_unhealthy_version_goes_back_and_keeps_the_database_as_it_is() {
        let (_dir, store) = store();
        let stack = Fake::new("1.0.0").broken(&["wait api 1.1.0"]);
        let done = go(&stack, &store, "1.1.0");
        assert_eq!(done.state, State::RolledBack);
        assert_eq!(done.migrations, ["1.sql"]);
        assert!(done.backup.is_some());
        assert_eq!(stack.installed().unwrap(), "1.0.0");
        assert!(!stack.log().contains(&"load".into()));
    }

    #[test]
    fn when_going_back_fails_too_it_says_so() {
        let (_dir, store) = store();
        let stack = Fake::new("1.0.0").broken(&["wait api 1.1.0", "wait api 1.0.0"]);
        assert_eq!(go(&stack, &store, "1.1.0").state, State::Stuck);
    }

    fn cut_at(store: &Store, step: Step) {
        store
            .save_status(&Status {
                id: Uuid::new_v4(),
                from: "1.0.0".into(),
                to: "1.1.0".into(),
                state: State::Running,
                step,
                steps: Vec::new(),
                message: None,
                migrations: Vec::new(),
                backup: None,
                started_at: 1,
                finished_at: None,
            })
            .unwrap();
    }

    #[test]
    fn an_update_cut_short_ends_in_a_known_state() {
        for (step, state, version) in [
            (Step::Download, State::Failed, "1.0.0"),
            (Step::Backup, State::RolledBack, "1.0.0"),
            (Step::Install, State::Done, "1.1.0"),
            (Step::Health, State::Done, "1.1.0"),
            (Step::Rollback, State::RolledBack, "1.0.0"),
        ] {
            let (_dir, store) = store();
            let stack = Fake::new("1.0.0");
            cut_at(&store, step);
            let done = recover(&stack, &store).unwrap().unwrap();
            assert_eq!(done.state, state, "{step:?}");
            assert_eq!(stack.installed().unwrap(), version, "{step:?}");
            assert!(recover(&stack, &store).unwrap().is_none());
        }
    }

    #[test]
    fn restoring_saves_the_current_database_first() {
        let (_dir, store) = store();
        let stack = Fake::new("1.0.0");
        go(&stack, &store, "1.1.0");
        let backup = store.list_backups().remove(0);
        stack.log.borrow_mut().clear();
        let done = restore(&stack, &store, &backup).unwrap();
        assert_eq!(done.state, State::Restored);
        assert_eq!(stack.installed().unwrap(), "1.0.0");
        assert_eq!(&stack.log()[..3], ["stop plugins api", "dump", "load"]);
        assert_eq!(store.list_backups().len(), 2);
    }

    #[test]
    fn a_backup_that_does_not_load_is_undone() {
        let (_dir, store) = store();
        let stack = Fake::new("1.0.0").broken(&["load"]);
        go(&stack, &store, "1.1.0");
        let backup = store.list_backups().remove(0);
        assert!(restore(&stack, &store, &backup)
            .unwrap_err()
            .to_string()
            .contains("put back"));
        assert_eq!(stack.installed().unwrap(), "1.1.0");
        assert_eq!(stack.log().iter().filter(|l| *l == "load").count(), 2);
    }
}
