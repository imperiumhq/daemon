use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};

use crate::console::Event;
use crate::images::size;
use crate::model::ServerState;
use crate::quota::{self, GRACE_SECS, Verdict};
use crate::server::Server;
use crate::settings::OverDisk;
use crate::{Manager, Result};

const DOCKER_EVERY: Duration = Duration::from_secs(5);
const DISK_EVERY: Duration = Duration::from_secs(10);
const WATCHED_CLOSELY_SECS: u64 = 30;
const DAY_SECS: u64 = 24 * 60 * 60;
const TRASH_EVERY: Duration = Duration::from_secs(60 * 60);

impl Manager {
    pub fn start_upkeep(self: &Arc<Self>) {
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            let mut up = manager.runtime.is_up();
            loop {
                tokio::time::sleep(DOCKER_EVERY).await;
                match (up, manager.runtime.check().await) {
                    (false, Ok(_)) => {
                        info!("Docker is answering again");
                        up = true;
                        manager.docker_came_back().await;
                    }
                    (true, Err(e)) => {
                        warn!(error = %e, "lost Docker");
                        up = false;
                        manager.docker_left();
                    }
                    _ => {}
                }
            }
        });
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            let mut cleaned: Option<Instant> = None;
            loop {
                if cleaned.is_none_or(|at| at.elapsed() >= TRASH_EVERY) {
                    cleaned = Some(Instant::now());
                    manager.expire_trash().await;
                    manager.expire_uploads().await;
                }
                manager.check_disks().await;
                tokio::time::sleep(DISK_EVERY).await;
            }
        });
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

    async fn check_disks(self: &Arc<Self>) {
        for server in self.list() {
            let every = self.interval(&server);
            if !server.gate.due(crate::crash::now(), every) {
                continue;
            }
            if let Err(e) = self.measure(&server).await {
                warn!(server = %server.uuid, error = %e, "couldn't measure the server's files");
            }
            self.judge(&server);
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

    pub(crate) fn judge(self: &Arc<Self>, server: &Arc<Server>) {
        let up = server.state().is_up();
        let installing = server.state() == ServerState::Installing;
        if !up && !installing {
            return;
        }
        let usage = server.gate.usage();
        if usage.over && usage.trash_bytes > 0 {
            let trash = self.store.trash(server.uuid);
            let gate = Arc::clone(&server.gate);
            tokio::task::spawn_blocking(move || {
                let freed = trash.free(usage.trash_bytes);
                gate.untrashed(freed);
                gate.give(freed);
            });
            return;
        }
        let stops = self.node().over_disk == OverDisk::Stop;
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
            vec![1u8; 1024 * 1024 - 10],
        )
        .unwrap();
        manager.measure(&server).await.unwrap();
        let usage = server.gate.usage();
        assert_eq!(usage.used_bytes, 1024 * 1024 - 10);
        assert!(!usage.over);
        let files = manager.store.files(&server.spec()).unwrap();
        files.write("small", b"12345").unwrap();
        assert!(files.write("big", &[0u8; 100]).is_err());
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

    #[tokio::test]
    async fn a_running_server_is_told_before_it_is_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let (manager, server) = server(dir.path()).await;
        server.set_state(ServerState::Running);
        server.gate.measured(2 * 1024 * 1024, 0, 1, Duration::ZERO);
        let mut events = server.console.subscribe();
        manager.judge(&server);
        let said = std::iter::from_fn(|| events.try_recv().ok())
            .any(|e| matches!(e, Event::Daemon(line) if line.contains("stopped in about")));
        assert!(said);
        assert_eq!(server.state(), ServerState::Running);
    }
}
