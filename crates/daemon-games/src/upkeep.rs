use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};

use crate::console::Event;
use crate::images::size;
use crate::model::ServerState;
use crate::quota::{self, GRACE_SECS, Verdict};
use crate::server::Server;
use crate::settings::OverDisk;
use crate::steady::keep_going;
use crate::{Manager, Result};

const DOCKER_EVERY: Duration = Duration::from_secs(5);
const DISK_EVERY: Duration = Duration::from_secs(10);
const WATCHED_CLOSELY_SECS: u64 = 30;
const DAY_SECS: u64 = 24 * 60 * 60;
const HOUR: Duration = Duration::from_secs(60 * 60);
pub(crate) const GRACE_HOURS: u32 = 7 * 24;

impl Manager {
    pub fn start_upkeep(self: &Arc<Self>) {
        let docker = Arc::clone(self);
        tokio::spawn(keep_going("the look at Docker", move || {
            Arc::clone(&docker).follow_docker()
        }));
        let disks = Arc::clone(self);
        tokio::spawn(keep_going("the look at disks", move || {
            Arc::clone(&disks).follow_disks()
        }));
    }

    async fn follow_docker(self: Arc<Self>) {
        let mut up = self.runtime.is_up();
        loop {
            tokio::time::sleep(DOCKER_EVERY).await;
            match (up, self.runtime.check().await) {
                (false, Ok(_)) => {
                    info!("Docker is answering again");
                    up = true;
                    self.docker_came_back().await;
                }
                (true, Err(e)) => {
                    warn!(error = %e, "lost Docker");
                    up = false;
                    self.docker_left();
                }
                _ => {}
            }
        }
    }

    async fn follow_disks(self: Arc<Self>) {
        let mut cleaned = Instant::now();
        loop {
            if cleaned.elapsed() >= HOUR {
                cleaned = Instant::now();
                self.pass_an_hour();
                self.expire_trash().await;
                self.expire_uploads().await;
            }
            self.check_disks().await;
            tokio::time::sleep(DISK_EVERY).await;
        }
    }

    async fn expire_uploads(&self) {
        for server in self.list() {
            let (store, spec) = (self.store.clone(), server.spec());
            let cleaning = tokio::task::spawn_blocking(move || {
                let files = store.files(&spec).ok()?;
                let now = crate::crash::now();
                Some(crate::parts::expire(&store, &files, spec.uuid, now))
            });
            if let Ok(Some(gone @ 1..)) = cleaning.await {
                debug!(server = %server.uuid, gone, "removed uploads nobody finished");
            }
        }
    }

    async fn expire_trash(&self) {
        let days = self.node().trash_days;
        if days == 0 {
            return;
        }
        let before = crate::crash::now().saturating_sub(days.saturating_mul(DAY_SECS));
        for server in self.list() {
            let trash = self.store.trash(server.uuid);
            let freed = tokio::task::spawn_blocking(move || trash.expire(before))
                .await
                .unwrap_or(0);
            if freed > 0 {
                server.gate.untrashed(freed);
                server.gate.give(freed);
                debug!(server = %server.uuid, freed, "emptied old trash");
            }
        }
    }

    pub(crate) fn lenient(&self, server: &Server) -> bool {
        server.record().disk_grace_hours > 0 || !self.panel_shows_disks()
    }

    fn pass_an_hour(&self) {
        let shown = self.panel_shows_disks();
        for server in self.list() {
            self.note(&server, |r| {
                r.disk_grace_hours = match shown {
                    true => r.disk_grace_hours.saturating_sub(1),
                    false => GRACE_HOURS,
                };
            });
        }
    }

    pub(crate) async fn free_trash_for(&self, server: &Server) {
        let usage = server.gate.usage();
        let used = usage.used_bytes.saturating_add(usage.trash_bytes);
        let missing = (used + 1).saturating_sub(usage.limit_bytes);
        if missing > usage.trash_bytes {
            return;
        }
        let room = self.store.room(server.uuid);
        let _ = tokio::task::spawn_blocking(move || room.free_trash(missing)).await;
    }

    async fn check_disks(self: &Arc<Self>) {
        for server in self.list() {
            self.keep_suspended(&server);
            server.gate.set_lenient(self.lenient(&server));
            if let freed @ 1.. = server.gate.take_freed() {
                server.console.emit(Event::Daemon(format!(
                    "deleted {} of the oldest trash to make room",
                    size(freed)
                )));
            }
            let every = self.interval(&server);
            if !server.gate.due(crate::crash::now(), every) {
                continue;
            }
            if let Err(e) = self.measure(&server).await {
                warn!(server = %server.uuid, error = %e, "couldn't measure the server's files");
            }
            self.judge(&server).await;
        }
    }

    fn interval(&self, server: &Server) -> u64 {
        let usual = self.node().disk_check_secs.max(WATCHED_CLOSELY_SECS);
        let limited = server.gate.limit() > 0;
        let close = server
            .notice
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .over_since
            .is_some();
        match server.state() {
            _ if close => WATCHED_CLOSELY_SECS,
            ServerState::Installing if limited => WATCHED_CLOSELY_SECS,
            state if state.is_up() || state == ServerState::Installing => usual,
            _ => DAY_SECS,
        }
    }

    pub(crate) async fn measure(&self, server: &Arc<Server>) -> Result<()> {
        let _turn = self
            .measuring
            .acquire()
            .await
            .map_err(|e| crate::Error::Runtime(e.to_string()))?;
        let store = self.store.clone();
        let uuid = server.uuid;
        let gate = Arc::clone(&server.gate);
        tokio::task::spawn_blocking(move || {
            let began = Instant::now();
            let files = store.disk_usage(uuid);
            let trash = store.trash(uuid).bytes();
            gate.measured(files, trash, crate::crash::now(), began.elapsed());
        })
        .await
        .map_err(|e| crate::Error::Runtime(e.to_string()))
    }

    pub(crate) async fn judge(self: &Arc<Self>, server: &Arc<Server>) {
        let up = server.state().is_up();
        let installing = server.state() == ServerState::Installing;
        if !up && !installing {
            return;
        }
        let lenient = self.lenient(server);
        let mut usage = server.gate.usage();
        if usage.over && usage.trash_bytes > 0 && !lenient {
            self.free_trash_for(server).await;
            usage = server.gate.usage();
        }
        let stops = self.node().over_disk == OverDisk::Stop && !lenient;
        let of = format!("{} of {}", size(usage.used_bytes), size(usage.limit_bytes));
        if installing {
            if stops && usage.over {
                self.stop_over_disk(
                    server,
                    format!("the install went over the server's disk limit ({of})"),
                );
            }
            return;
        }
        let verdict = {
            let mut notice = server.notice.lock().unwrap_or_else(|p| p.into_inner());
            quota::judge(&usage, stops, &mut notice, crate::crash::now())
        };
        let say = |line: String| server.console.emit(Event::Daemon(line));
        match verdict {
            Verdict::Quiet => {}
            Verdict::Close => say(format!("the server's disk is almost full: {of} used")),
            Verdict::Remind if lenient => say(format!(
                "the server is over its disk limit: {of} used.{} Delete files or ask for more space",
                match server.record().disk_grace_hours {
                    0 => String::new(),
                    hours => format!(" It will be stopped for this in {}.", days(hours)),
                }
            )),
            Verdict::Remind => say(format!(
                "the server is over its disk limit: {of} used. New files are refused"
            )),
            Verdict::StopSoon => say(format!(
                "the server is over its disk limit: {of} used. It will be stopped in about {GRACE_SECS} seconds unless files are deleted"
            )),
            Verdict::StopNow => self.stop_over_disk(
                server,
                format!("the server was stopped because it is over its disk limit: {of} used"),
            ),
        }
    }
}

fn days(hours: u32) -> String {
    match hours.div_ceil(24) {
        1 => "less than a day".into(),
        days => format!("about {days} days"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ServerSpec;
    use crate::runtime::Runtime;
    use crate::store::Store;

    async fn server(dir: &std::path::Path) -> (Arc<Manager>, Arc<Server>) {
        let runtime = Runtime::connect("/nowhere/docker.sock").unwrap();
        let manager = Manager::new(Store::open(dir).unwrap(), runtime, None);
        let spec: ServerSpec = serde_json::from_value(serde_json::json!({
            "uuid": uuid::Uuid::new_v4(), "image": "a", "startup": "x",
            "limits": {"disk_mb": 1}
        }))
        .unwrap();
        let server = manager.create(spec).await.unwrap();
        (manager, server)
    }

    #[tokio::test]
    async fn measuring_fills_in_the_usage_and_the_limit_stops_writes() {
        let dir = tempfile::tempdir().unwrap();
        let (manager, server) = server(dir.path()).await;
        assert_eq!(server.gate.usage().measured_at, None);
        std::fs::write(
            manager.store.volume(server.uuid).join("world"),
            vec![1u8; 1024 * 1024 - 8192],
        )
        .unwrap();
        manager.measure(&server).await.unwrap();
        let usage = server.gate.usage();
        assert_eq!(usage.used_bytes, 1024 * 1024 - 8192);
        assert!(!usage.over);
        let files = manager.store.files(&server.spec()).unwrap();
        files.write("small", b"12345").unwrap();
        assert!(files.write("big", &[0u8; 8190]).is_err());
    }

    #[tokio::test]
    async fn stopped_servers_are_measured_once_and_running_ones_often() {
        let dir = tempfile::tempdir().unwrap();
        let (manager, server) = server(dir.path()).await;
        assert_eq!(manager.interval(&server), DAY_SECS);
        server.set_state(ServerState::Running);
        assert_eq!(manager.interval(&server), manager.node().disk_check_secs);
        server.notice.lock().unwrap().over_since = Some(1);
        assert_eq!(manager.interval(&server), WATCHED_CLOSELY_SECS);
    }

    fn said(events: &mut tokio::sync::broadcast::Receiver<Event>, what: &str) -> bool {
        std::iter::from_fn(|| events.try_recv().ok())
            .any(|e| matches!(e, Event::Daemon(line) if line.contains(what)))
    }

    fn fill(manager: &Manager, server: &Server) {
        let files = manager.store.files(&server.spec()).unwrap();
        files.write("old", &[1u8; 1000]).unwrap();
        let trash = manager.store.trash(server.uuid);
        trash.put(&files, "/", &["old".into()]).unwrap();
        server
            .gate
            .measured(2 * 1024 * 1024, 1000, 1, Duration::ZERO);
    }

    #[tokio::test]
    async fn a_server_without_a_record_is_only_told_for_a_week() {
        let dir = tempfile::tempdir().unwrap();
        let (first, server) = server(dir.path()).await;
        assert_eq!(server.record().disk_grace_hours, 0);
        std::fs::remove_file(dir.path().join(format!("states/{}.json", server.uuid))).unwrap();
        let manager = Manager::new(first.store.clone(), first.runtime.clone(), None);
        manager.load().await.unwrap();
        let server = manager.get(server.uuid).unwrap();
        assert_eq!(server.record().disk_grace_hours, GRACE_HOURS);
        fill(&manager, &server);
        server.set_state(ServerState::Running);
        let mut events = server.console.subscribe();
        for _ in 0..3 {
            manager.judge(&server).await;
        }
        assert!(said(&mut events, "in about 7 days"));
        assert_eq!(server.state(), ServerState::Running);
        assert!(server.notice.lock().unwrap().over_since.is_none());
        assert_eq!(manager.store.trash(server.uuid).list().len(), 1);
        let files = manager.store.files(&server.spec()).unwrap();
        files.write("more", b"still fine").unwrap();
        assert!(!server.gate.full());

        for _ in 0..GRACE_HOURS {
            assert!(manager.lenient(&server));
            manager.pass_an_hour();
        }
        assert!(!manager.lenient(&server));
        server.gate.set_lenient(manager.lenient(&server));
        assert!(files.write("another", b"no").is_err());
        manager.judge(&server).await;
        assert!(said(&mut events, "stopped in about"));
        assert_eq!(manager.store.trash(server.uuid).list().len(), 1);
    }

    #[tokio::test]
    async fn a_panel_that_can_not_show_it_stops_no_server() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let (manager, server) = server(dir.path()).await;
        let modern = Arc::new(AtomicBool::new(false));
        manager.follow_panel(Arc::clone(&modern));
        fill(&manager, &server);
        server.set_state(ServerState::Running);
        let mut events = server.console.subscribe();
        manager.judge(&server).await;
        manager.pass_an_hour();
        manager.judge(&server).await;
        assert!(!said(&mut events, "stopped in about"));
        assert!(server.notice.lock().unwrap().over_since.is_none());
        modern.store(true, Ordering::Relaxed);
        assert!(manager.lenient(&server));
        assert_eq!(server.record().disk_grace_hours, GRACE_HOURS);
        assert_eq!(manager.store.trash(server.uuid).list().len(), 1);
    }

    #[tokio::test]
    async fn only_as_much_trash_goes_as_is_needed() {
        let dir = tempfile::tempdir().unwrap();
        let (manager, server) = server(dir.path()).await;
        let files = manager.store.files(&server.spec()).unwrap();
        let trash = manager.store.trash(server.uuid);
        for name in ["one", "two"] {
            files.write(name, &[1u8; 8192]).unwrap();
            trash.put(&files, "/", &[name.into()]).unwrap();
        }
        server.set_state(ServerState::Running);
        server
            .gate
            .measured(1024 * 1024 - 12_000, 16_384, 1, Duration::ZERO);
        manager.judge(&server).await;
        assert_eq!(trash.list().len(), 1);
        assert!(!server.gate.usage().over);
        assert_eq!(server.gate.take_freed(), 8192);
    }

    #[tokio::test]
    async fn a_running_server_is_told_before_it_is_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let (manager, server) = server(dir.path()).await;
        server.set_state(ServerState::Running);
        server.gate.measured(2 * 1024 * 1024, 0, 1, Duration::ZERO);
        let mut events = server.console.subscribe();
        manager.judge(&server).await;
        let said = std::iter::from_fn(|| events.try_recv().ok())
            .any(|e| matches!(e, Event::Daemon(line) if line.contains("stopped in about")));
        assert!(said);
        assert_eq!(server.state(), ServerState::Running);
    }
}
