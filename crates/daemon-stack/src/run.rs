use std::path::Path;
use std::time::Duration;

use daemon_selfupdate::index::valid_version;
use daemon_selfupdate::{Index, Release};
use uuid::Uuid;

use crate::now;
use crate::store::{Backup, Outcome, Passed, Phase, Plan, State, Status, Step, Store};

pub const IMAGE_ROOM: u64 = 3 * 1024 * 1024 * 1024;
pub const SPARE_ROOM: u64 = 512 * 1024 * 1024;
pub const API_WAIT: Duration = Duration::from_secs(15 * 60);
pub const BACK_WAIT: Duration = Duration::from_secs(5 * 60);
const BACK_TRIES: u32 = 3;
const BETWEEN_TRIES: Duration = Duration::from_secs(15);
const NEXT: &str =
    "On the machine, free some disk space if it is full, then run: sudo imperium-updater repair";

pub trait Stack {
    fn installed(&self) -> anyhow::Result<String>;
    fn services(&self) -> anyhow::Result<Vec<String>>;
    fn image_room(&self) -> anyhow::Result<u64>;
    fn backup_room(&self) -> anyhow::Result<u64>;
    fn database_bytes(&self) -> anyhow::Result<Option<u64>>;
    fn migrations(&self) -> anyhow::Result<Vec<String>>;
    fn shipped(&self, version: &str) -> anyhow::Result<Vec<String>>;
    fn pull(&self, image: &str, digest: &str, version: &str) -> anyhow::Result<()>;
    fn has(&self, image: &str, version: &str) -> bool;
    fn stop(&self, services: &[String]) -> anyhow::Result<()>;
    fn dump(&self, to: &Path, limit: u64) -> anyhow::Result<u64>;
    fn load(&self, from: &Path) -> anyhow::Result<()>;
    fn prepare_way_back(&self) -> anyhow::Result<()>;
    fn set_version(&self, version: &str) -> anyhow::Result<()>;
    fn up(&self, services: &[String], version: &str) -> anyhow::Result<()>;
    fn pause(&self, time: Duration);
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

fn wait_all<S: Stack>(
    stack: &S,
    services: &[String],
    version: &str,
    api: Duration,
) -> anyhow::Result<()> {
    for service in services.iter().filter(|s| *s != "plugins") {
        let limit = if service == "api" { api } else { BACK_WAIT };
        stack.wait(service, version, limit)?;
    }
    Ok(())
}

fn bring_back<S: Stack>(stack: &S, services: &[String], version: &str) -> anyhow::Result<()> {
    let mut tries = 1;
    loop {
        let saved = stack.set_version(version);
        let up = stack
            .up(services, version)
            .and_then(|()| wait_all(stack, services, version, BACK_WAIT));
        match (up, saved) {
            (Ok(()), Ok(())) => return Ok(()),
            (Ok(()), Err(e)) if tries >= BACK_TRIES => {
                println!("the containers run {version}, but the version could not be saved: {e}");
                return Ok(());
            }
            (Err(e), _) if tries >= BACK_TRIES => return Err(e),
            _ => {}
        }
        tries += 1;
        stack.pause(BETWEEN_TRIES);
    }
}

fn added(now: &[String], known: &[String]) -> Vec<String> {
    now.iter().filter(|m| !known.contains(m)).cloned().collect()
}

impl<S: Stack> Run<'_, S> {
    fn step(&mut self, step: Step) -> anyhow::Result<()> {
        self.status.step = step;
        self.status.steps.push(Passed { step, at: now() });
        self.store.save_status(&self.status)
    }

    fn note(&mut self, step: Step) {
        if let Err(e) = self.step(step) {
            println!("the step could not be saved, going on: {e}");
        }
    }

    fn finish(mut self, state: State, message: Option<String>) -> Status {
        self.status.state = state;
        self.status.message = message;
        self.status.finished_at = Some(now());
        if let Err(e) = self.store.save_status(&self.status) {
            println!("the result could not be saved: {e}");
        }
        self.status
    }

    fn go_back(mut self, services: &[String], why: String) -> Status {
        let (from, to) = (self.status.from.clone(), self.status.to.clone());
        self.note(Step::Rollback);
        let back = bring_back(self.stack, services, &from);
        self.note_migrations();
        if !self.status.backup.as_ref().is_some_and(Backup::clean) {
            if let Some(clean) = self.store.clean_backup_of(&from) {
                self.status.backup = Some(clean);
            }
        }
        match back {
            Ok(()) => {
                let before = self.store.list_backups();
                self.store.prune_backups();
                tidy(self.stack, self.store, &before);
                for image in ["api", "panel"] {
                    self.stack.forget(image, &to);
                }
                self.finish(State::RolledBack, Some(why))
            }
            Err(e) => self.finish(
                State::Stuck,
                Some(format!(
                    "{why} Going back to {from} did not work either: {e}. {NEXT}"
                )),
            ),
        }
    }

    fn note_migrations(&mut self) {
        let Ok(after) = self.stack.migrations() else {
            return;
        };
        let known = self.stack.shipped(&self.status.from).ok().or_else(|| {
            self.status
                .backup
                .as_ref()
                .map(|b| b.migrations.clone())
                .filter(|m| !m.is_empty())
        });
        if let Some(known) = known {
            self.status.migrations = added(&after, &known);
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
    store: &Store,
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
    store.may_try(version, now())?;
    anyhow::ensure!(
        release.layout <= layout,
        "{version} changes how Imperium is set up on this machine. Run the installer again to get it: curl -fsSL https://rcon.sh | sudo sh"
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
    Ok((release, room_for_backup(stack)?))
}

fn room_for_backup<S: Stack>(stack: &S) -> anyhow::Result<u64> {
    let database = stack
        .database_bytes()?
        .ok_or_else(|| anyhow::anyhow!("the panel's database is missing"))?;
    let room = stack.backup_room()?;
    let need = database.saturating_add(SPARE_ROOM);
    anyhow::ensure!(
        room >= need,
        "the database backup needs {} MB of disk free, and there are {} MB",
        need >> 20,
        room >> 20
    );
    Ok(room - SPARE_ROOM)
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
        Err(e) => return Ok(run.finish(State::Failed, Some(e.to_string()))),
    };
    let (release, _) = match check(stack, store, index, &installed, version, &services, layout) {
        Ok(found) => found,
        Err(e) => return Ok(run.finish(State::Failed, Some(e.to_string()))),
    };

    run.step(Step::Download)?;
    let mut images: Vec<&str> = services.iter().filter_map(|s| image_of(s)).collect();
    images.dedup();
    for image in images {
        if let Err(e) = stack.pull(image, &release.images[image], version) {
            return Ok(run.finish(State::Failed, Some(e.to_string())));
        }
    }

    let ready = room_for_backup(stack).and_then(|limit| {
        stack.prepare_way_back()?;
        store.add_try(version, now())?;
        Ok(limit)
    });
    let limit = match ready {
        Ok(limit) => limit,
        Err(e) => return Ok(run.finish(State::Failed, Some(e.to_string()))),
    };
    run.step(Step::Backup)?;

    let busy = database_users(&services);
    let backup_id = Uuid::new_v4();
    let saved = stack.migrations().and_then(|migrations| {
        stack.stop(&busy)?;
        let bytes = stack.dump(&store.dump_path(backup_id), limit)?;
        let extra = stack
            .shipped(&installed)
            .ok()
            .map(|known| added(&migrations, &known));
        let backup = Backup {
            id: backup_id,
            run: id,
            at: now(),
            bytes,
            from: installed.clone(),
            to: version.into(),
            migrations,
            extra,
        };
        store.save_backup(&backup)?;
        Ok(backup)
    });
    match saved {
        Ok(backup) => run.status.backup = Some(backup),
        Err(e) => {
            store.drop_unfinished_dumps();
            return Ok(run.go_back(&services, format!("The database backup failed: {e}.")));
        }
    }

    run.note(Step::Install);
    if let Err(e) = stack
        .set_version(version)
        .and_then(|()| stack.up(&services, version))
    {
        return Ok(run.go_back(&services, format!("{version} did not start: {e}.")));
    }

    run.note(Step::Health);
    if let Err(e) = wait_all(stack, &services, version, API_WAIT) {
        return Ok(run.go_back(&services, format!("{version} did not become healthy: {e}.")));
    }
    Ok(worked(run))
}

fn worked<S: Stack>(mut run: Run<'_, S>) -> Status {
    let (stack, store) = (run.stack, run.store);
    run.note_migrations();
    store.it_worked(&run.status.to);
    let done = run.finish(State::Done, None);
    let before = store.list_backups();
    store.prune_backups();
    tidy(stack, store, &before);
    done
}

pub fn recover<S: Stack>(stack: &S, store: &Store) -> anyhow::Result<Option<Status>> {
    if let Some(plan) = store.plan() {
        let outcome = restore(stack, store, plan)?;
        println!("{}", outcome.message);
        return Ok(store.status());
    }
    let Some(status) = store.status().filter(|s| s.state == State::Running) else {
        return Ok(None);
    };
    let services = ours(stack.services()?)?;
    let (step, version) = (status.step, status.to.clone());
    let run = Run {
        stack,
        store,
        status,
    };
    store.drop_unfinished_dumps();
    let cut = "The machine or the updater stopped in the middle of the update.";
    Ok(Some(match step {
        Step::Check | Step::Download => run.finish(State::Failed, Some(cut.into())),
        Step::Backup | Step::Rollback => run.go_back(&services, cut.into()),
        Step::Install | Step::Health => {
            let healthy = stack
                .set_version(&version)
                .and_then(|()| stack.up(&services, &version))
                .and_then(|()| wait_all(stack, &services, &version, API_WAIT));
            match healthy {
                Ok(()) => worked(run),
                Err(e) => run.go_back(&services, format!("{cut} {version} is not healthy: {e}.")),
            }
        }
    }))
}

pub fn repair<S: Stack>(stack: &S, store: &Store) -> anyhow::Result<String> {
    if let Some(done) = recover(stack, store)? {
        if done.state != State::Stuck {
            return stack.installed();
        }
    }
    let services = ours(stack.services()?)?;
    let version = stack.installed()?;
    bring_back(stack, &services, &version)?;
    if let Some(mut status) = store.status().filter(|s| s.state == State::Stuck) {
        status.state = State::RolledBack;
        status.message = Some(format!(
            "Someone repaired it on the machine. It runs {version}."
        ));
        status.finished_at = Some(now());
        store.save_status(&status)?;
    }
    Ok(version)
}

fn restorable<S: Stack>(stack: &S, store: &Store, plan: &Plan) -> anyhow::Result<Backup> {
    let backup = store
        .list_backups()
        .into_iter()
        .find(|b| b.id == plan.backup)
        .ok_or_else(|| anyhow::anyhow!("the backup is gone"))?;
    anyhow::ensure!(
        valid_version(&backup.from),
        "the backup does not say which version it belongs to"
    );
    for service in ours(stack.services()?)? {
        let image = image_of(&service).unwrap_or_default();
        anyhow::ensure!(
            stack.has(image, &backup.from),
            "the {image} image for {} is no longer on this machine",
            backup.from
        );
    }
    Ok(backup)
}

pub fn restore<S: Stack>(stack: &S, store: &Store, mut plan: Plan) -> anyhow::Result<Outcome> {
    let end = |ok: bool, message: String| {
        let outcome = Outcome { ok, message };
        store.end_plan(&outcome);
        Ok(outcome)
    };
    let backup = match restorable(stack, store, &plan) {
        Ok(backup) => backup,
        Err(e) if plan.phase == Phase::Asked => {
            return end(false, format!("Nothing was changed: {e}."))
        }
        Err(e) => return Err(e),
    };
    let services = ours(stack.services()?)?;
    let busy = database_users(&services);

    if plan.phase == Phase::Asked {
        plan.phase = Phase::Saving;
        if let Err(e) = store.save_plan(&plan) {
            return end(false, format!("Nothing was changed: {e}."));
        }
    }

    if plan.phase == Phase::Saving {
        store.drop_unfinished_dumps();
        let saved = save_current(stack, store, &busy, &plan.current);
        let next = saved.and_then(|safety| {
            plan.safety = safety;
            plan.phase = Phase::Loading;
            store.save_plan(&plan)
        });
        if let Err(e) = next {
            bring_back(stack, &services, &plan.current)?;
            return end(
                false,
                format!(
                    "Nothing was changed, because the current database could not be saved: {e}."
                ),
            );
        }
    }

    if plan.phase == Phase::Loading {
        stack.stop(&busy)?;
        match (stack.load(&store.dump_path(backup.id)), plan.safety) {
            (Ok(()), _) => plan.phase = Phase::Starting,
            (Err(e), Some(_)) => {
                plan.phase = Phase::Undoing;
                plan.why = Some(e.to_string());
            }
            (Err(e), None) => {
                return end(
                    false,
                    format!("The backup did not load: {e}. There was no database before either. Try another one, see: imperium-updater status"),
                )
            }
        }
        if let Err(e) = store.save_plan(&plan) {
            println!("the restore's progress could not be saved, going on: {e}");
        }
    }

    if plan.phase == Phase::Undoing {
        let kept = store.dump_path(plan.safety.unwrap_or_default());
        stack.stop(&busy)?;
        stack.load(&kept).map_err(|e| {
            anyhow::anyhow!(
                "putting the database back failed, trying again in a minute: {e}. The data is in {}",
                kept.display()
            )
        })?;
        bring_back(stack, &services, &plan.current)?;
        return end(
            false,
            format!(
                "The backup did not load, so the database was put back as it was: {}.",
                plan.why.unwrap_or_default()
            ),
        );
    }

    let back = bring_back(stack, &services, &backup.from);
    let run = Run {
        stack,
        store,
        status: Status {
            id: backup.run,
            from: backup.from.clone(),
            to: backup.to.clone(),
            state: State::Restored,
            step: Step::Rollback,
            steps: vec![Passed {
                step: Step::Rollback,
                at: plan.started_at,
            }],
            message: None,
            migrations: Vec::new(),
            backup: Some(backup.clone()),
            started_at: plan.started_at,
            finished_at: None,
        },
    };
    match back {
        Ok(()) => {
            run.finish(State::Restored, None);
            end(true, format!("Done. The panel runs {} again.", backup.from))
        }
        Err(e) => {
            let message = format!(
                "The database is back, but {} is not healthy: {e}. {NEXT}",
                backup.from
            );
            run.finish(State::Stuck, Some(message.clone()));
            end(false, message)
        }
    }
}

fn save_current<S: Stack>(
    stack: &S,
    store: &Store,
    busy: &[String],
    current: &str,
) -> anyhow::Result<Option<Uuid>> {
    let Some(bytes) = stack.database_bytes()? else {
        return Ok(None);
    };
    let room = stack.backup_room()?;
    let need = bytes.saturating_add(SPARE_ROOM);
    anyhow::ensure!(room >= need, "it needs {} MB of disk free", need >> 20);
    let migrations = stack.migrations().unwrap_or_default();
    stack.stop(busy)?;
    let id = Uuid::new_v4();
    let bytes = stack.dump(&store.dump_path(id), room - SPARE_ROOM)?;
    store.save_backup(&Backup {
        id,
        run: id,
        at: now(),
        bytes,
        from: current.into(),
        to: current.into(),
        migrations,
        extra: None,
    })?;
    Ok(Some(id))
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

    type Hook = Box<dyn Fn(&str)>;

    struct Fake {
        version: RefCell<String>,
        log: RefCell<Vec<String>>,
        broken: Vec<&'static str>,
        room: u64,
        database: u64,
        schema: Cell<usize>,
        missing: Cell<bool>,
        after: RefCell<Option<Hook>>,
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
                missing: Cell::new(false),
                after: RefCell::default(),
                services: vec!["postgres", "api", "plugins", "panel", "caddy"],
            }
        }

        fn broken(mut self, what: &[&'static str]) -> Self {
            self.broken = what.to_vec();
            self
        }

        fn does(&self, what: String) -> anyhow::Result<()> {
            let failed = self.broken.iter().any(|b| *b == what);
            self.log.borrow_mut().push(what.clone());
            if let Some(after) = self.after.borrow().as_ref() {
                after(&what);
            }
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
        fn database_bytes(&self) -> anyhow::Result<Option<u64>> {
            Ok((!self.missing.get()).then_some(self.database))
        }
        fn shipped(&self, version: &str) -> anyhow::Result<Vec<String>> {
            anyhow::ensure!(!self.broken.contains(&"shipped"), "broken");
            let many = if version == "1.0.0" { 1 } else { 2 };
            Ok((0..many).map(|n| format!("{n}.sql")).collect())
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
            std::fs::write(to, format!("{}", self.schema.get()))?;
            Ok(1)
        }
        fn load(&self, from: &Path) -> anyhow::Result<()> {
            self.missing.set(false);
            let text = std::fs::read_to_string(from)?;
            self.does(format!("load {text}"))
        }
        fn prepare_way_back(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn set_version(&self, version: &str) -> anyhow::Result<()> {
            anyhow::ensure!(!self.broken.contains(&"set_version"), "disk full");
            *self.version.borrow_mut() = version.into();
            Ok(())
        }
        fn up(&self, services: &[String], version: &str) -> anyhow::Result<()> {
            if version == "1.1.0" {
                self.schema.set(2);
            }
            self.does(format!("up {} {version}", services.join(" ")))
        }
        fn pause(&self, _: Duration) {}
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
            index
                .put(Release {
                    version: version.into(),
                    channel: "stable".into(),
                    released_at: 1,
                    min_from: None,
                    layout,
                    withdrawn: None,
                    notes: String::new(),
                    images: BTreeMap::from([
                        ("api".into(), digest.clone()),
                        ("panel".into(), digest.clone()),
                    ]),
                    daemon: BTreeMap::new(),
                })
                .unwrap();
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
        assert_eq!(store.list_backups(), std::slice::from_ref(&first));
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
        assert!(!stack.log().iter().any(|l| l.starts_with("load")));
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
    fn a_full_disk_after_the_api_stopped_still_ends_with_the_old_version_running() {
        let (dir, store) = store();
        let stack = Fake::new("1.0.0").broken(&["wait api 1.1.0"]);
        let status = dir.path().join("updater/status");
        *stack.after.borrow_mut() = Some(Box::new(move |what| {
            if what == "dump" {
                std::fs::remove_dir_all(&status).unwrap();
            }
        }));
        let done = update(&stack, &store, &index(), Uuid::new_v4(), "1.1.0", 1).unwrap();
        assert_eq!(done.state, State::RolledBack);
        assert_eq!(stack.log().last().unwrap(), "forget panel 1.1.0");
        assert!(stack.log().contains(&"wait panel 1.0.0".into()));
    }

    #[test]
    fn going_back_does_not_need_the_version_to_be_saved() {
        let (_dir, store) = store();
        let stack = Fake::new("1.0.0").broken(&["set_version"]);
        let done = go(&stack, &store, "1.1.0");
        assert_eq!(done.state, State::RolledBack);
        assert!(stack.log().contains(&"up plugins api panel 1.0.0".into()));
    }

    #[test]
    fn going_back_is_tried_more_than_once_and_then_says_what_to_do() {
        let (_dir, store) = store();
        let stack = Fake::new("1.0.0").broken(&["wait api 1.1.0", "up plugins api panel 1.0.0"]);
        let done = go(&stack, &store, "1.1.0");
        assert_eq!(done.state, State::Stuck);
        assert!(done.message.unwrap().contains("imperium-updater repair"));
        let ups = stack
            .log()
            .iter()
            .filter(|l| l.ends_with("1.0.0") && l.starts_with("up"))
            .count();
        assert_eq!(ups, BACK_TRIES as usize);

        let fixed = Fake::new("1.0.0");
        assert_eq!(repair(&fixed, &store).unwrap(), "1.0.0");
        assert_eq!(store.status().unwrap().state, State::RolledBack);
    }

    #[test]
    fn a_version_that_failed_twice_does_not_stop_the_panel_again() {
        let (_dir, store) = store();
        for _ in 0..2 {
            let stack = Fake::new("1.0.0").broken(&["wait api 1.1.0"]);
            assert_eq!(go(&stack, &store, "1.1.0").state, State::RolledBack);
        }
        let stack = Fake::new("1.0.0");
        let done = go(&stack, &store, "1.1.0");
        assert_eq!(done.state, State::Failed);
        assert!(done.message.unwrap().contains("imperium-updater retry"));
        assert!(stack.log().is_empty());
        store.clear_tries().unwrap();
        assert_eq!(go(&stack, &store, "1.1.0").state, State::Done);
    }

    #[test]
    fn a_second_failure_still_points_at_the_untouched_database() {
        let (_dir, store) = store();
        let stack = Fake::new("1.0.0").broken(&["wait api 1.1.0"]);
        let first = go(&stack, &store, "1.1.0").backup.unwrap();
        assert!(first.clean());
        let second = go(&stack, &store, "1.1.0");
        assert_eq!(second.migrations, ["1.sql"]);
        assert_eq!(second.backup.unwrap().id, first.id);
        assert_eq!(store.list_backups().len(), 2);
        assert!(!store.list_backups()[0].clean());
        assert_eq!(store.best_to_restore().unwrap().id, first.id);
    }

    fn plan(store: &Store, phase: Phase) -> Plan {
        Plan {
            backup: store.best_to_restore().unwrap().id,
            safety: None,
            current: "1.1.0".into(),
            phase,
            started_at: 1,
            why: None,
        }
    }

    fn updated(broken: &[&'static str]) -> (tempfile::TempDir, Store, Fake) {
        let (dir, store) = store();
        let stack = Fake::new("1.0.0").broken(broken);
        assert_eq!(go(&stack, &store, "1.1.0").state, State::Done);
        stack.log.borrow_mut().clear();
        (dir, store, stack)
    }

    #[test]
    fn restoring_saves_the_current_database_first() {
        let (_dir, store, stack) = updated(&[]);
        let run = store.status().unwrap().id;
        assert!(
            restore(&stack, &store, plan(&store, Phase::Asked))
                .unwrap()
                .ok
        );
        assert_eq!(stack.installed().unwrap(), "1.0.0");
        let order: Vec<_> = stack
            .log()
            .into_iter()
            .filter(|l| !l.starts_with("wait"))
            .collect();
        assert_eq!(
            order,
            [
                "stop plugins api",
                "dump",
                "stop plugins api",
                "load 1",
                "up plugins api panel 1.0.0"
            ]
        );
        let status = store.status().unwrap();
        assert_eq!((status.id, status.state), (run, State::Restored));
        assert!(store.plan().is_none());
        assert_eq!(store.list_backups().len(), 2);
    }

    #[test]
    fn a_backup_that_does_not_load_is_undone() {
        let (_dir, store, stack) = updated(&["load 1"]);
        let outcome = restore(&stack, &store, plan(&store, Phase::Asked)).unwrap();
        assert!(!outcome.ok);
        assert!(outcome.message.contains("put back"));
        assert!(stack.log().contains(&"load 2".into()));
        assert_eq!(stack.installed().unwrap(), "1.1.0");
        assert!(store.plan().is_none());
    }

    #[test]
    fn a_restore_cut_short_anywhere_is_finished_later() {
        for phase in [Phase::Asked, Phase::Saving, Phase::Loading, Phase::Starting] {
            let (_dir, store, stack) = updated(&[]);
            store.save_plan(&plan(&store, phase)).unwrap();
            assert!(store.unfinished());
            recover(&stack, &store).unwrap();
            assert_eq!(store.status().unwrap().state, State::Restored, "{phase:?}");
            assert_eq!(stack.installed().unwrap(), "1.0.0");
            assert!(!store.unfinished());
        }
    }

    #[test]
    fn a_missing_database_does_not_stop_a_restore() {
        let (_dir, store, stack) = updated(&[]);
        stack.missing.set(true);
        store.save_plan(&plan(&store, Phase::Saving)).unwrap();
        recover(&stack, &store).unwrap();
        assert_eq!(store.status().unwrap().state, State::Restored);
        assert!(!stack.log().contains(&"dump".into()));
    }

    #[test]
    fn a_restore_that_can_not_save_first_changes_nothing() {
        let (_dir, store, mut stack) = updated(&[]);
        stack.broken = vec!["dump"];
        let outcome = restore(&stack, &store, plan(&store, Phase::Asked)).unwrap();
        assert!(!outcome.ok);
        assert!(outcome.message.starts_with("Nothing was changed"));
        assert!(!stack.log().iter().any(|l| l.starts_with("load")));
        assert!(stack.log().contains(&"up plugins api panel 1.1.0".into()));
    }
}
