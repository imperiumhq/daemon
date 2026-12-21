use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::watch::Receiver;
use tracing::warn;
use uuid::Uuid;

use super::events::{Event, shown};
use super::link::Link;
use super::meter::{Meter, mib};
use super::players::Players;
use super::queue::Kind;
use crate::Manager;
use crate::crash::CrashReport;
use crate::model::{Install, ServerState};
use crate::server::Server;

const TICK: Duration = Duration::from_millis(500);
const STOPPED_EVERY: u64 = 10;
const ASK_FROM_SECOND: u64 = 20;
const MARKS: &str = "seen.json";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Mark {
    crash: u64,
    installing: bool,
}

struct Seen {
    state: Receiver<ServerState>,
    meter: Meter,
    over: bool,
}

pub struct Watch {
    manager: Arc<Manager>,
    link: Arc<Link>,
    players: Arc<Players>,
    file: PathBuf,
    seen: HashMap<Uuid, Seen>,
    marks: HashMap<Uuid, Mark>,
    minute: u64,
    asked: u64,
}

fn read_marks(file: &Path) -> Option<HashMap<Uuid, Mark>> {
    serde_json::from_slice(&std::fs::read(file).ok()?).ok()
}

fn crash(server: Uuid, report: &CrashReport) -> Value {
    json!({
        "server": server,
        "at": report.at,
        "exitCode": report.exit_code,
        "oomKilled": report.oom_killed,
        "reason": report.reason,
        "console": report.console,
        "restarting": report.restarting,
    })
}

impl Watch {
    pub fn new(manager: Arc<Manager>, link: Arc<Link>, now: u64) -> Self {
        let file = link.dir().join(MARKS);
        let marks = read_marks(&file).unwrap_or_else(|| {
            manager
                .list()
                .iter()
                .map(|server| {
                    let crash = manager.store.crashes(server.uuid).last();
                    let mark = Mark {
                        crash: crash.map_or(0, |c| c.at),
                        installing: false,
                    };
                    (server.uuid, mark)
                })
                .collect()
        });
        let watch = Watch {
            manager,
            link,
            players: Arc::default(),
            file,
            seen: HashMap::new(),
            marks,
            minute: now / 60,
            asked: 0,
        };
        watch.save();
        watch
    }

    fn save(&self) {
        let kept = serde_json::to_vec(&self.marks)
            .map_err(crate::Error::from)
            .and_then(|bytes| super::queue::write(self.link.dir(), MARKS, &bytes, true));
        if let Err(e) = kept {
            warn!(file = %self.file.display(), error = %e, "couldn't remember what was reported");
        }
    }

    pub async fn run(mut self) {
        let mut measure = false;
        loop {
            let now = crate::crash::now();
            self.look(now);
            measure = !measure;
            if measure {
                self.measure();
            }
            self.pass(now);
            self.link.add(Kind::Activity, &self.link.groups.ready(now));
            tokio::time::sleep(TICK).await;
        }
    }

    pub fn look(&mut self, now: u64) {
        let servers = self.manager.list();
        let mut marked = false;
        for server in &servers {
            let new = !self.seen.contains_key(&server.uuid);
            let seen = self.seen.entry(server.uuid).or_insert_with(|| Seen {
                state: server.watch_state(),
                meter: Meter::default(),
                over: server.gate.usage().over,
            });
            if !new && !seen.state.has_changed().unwrap_or(false) {
                continue;
            }
            let state = *seen.state.borrow_and_update();
            if !state.is_up() {
                seen.meter.stopped();
            }
            self.link.state(server.uuid, state, now);
            marked |= self.compare(server, new);
        }
        if self.seen.len() > servers.len() {
            let here: Vec<Uuid> = servers.iter().map(|s| s.uuid).collect();
            self.seen.retain(|uuid, _| {
                let stays = here.binary_search(uuid).is_ok();
                if !stays {
                    self.link.gone(*uuid);
                    self.marks.remove(uuid);
                    marked = true;
                }
                stays
            });
        }
        if marked {
            self.save();
        }
    }

    fn compare(&mut self, server: &Arc<Server>, new: bool) -> bool {
        let mark = self.marks.entry(server.uuid).or_default();
        let before = mark.clone();
        let crashes: Vec<CrashReport> = self
            .manager
            .store
            .crashes(server.uuid)
            .list()
            .into_iter()
            .filter(|report| report.at > mark.crash)
            .collect();
        if let Some(last) = crashes.last() {
            mark.crash = last.at;
            let told: Vec<Value> = crashes.iter().map(|c| crash(server.uuid, c)).collect();
            self.link.add(Kind::Crashes, &told);
            let restarts: Vec<Value> = crashes
                .iter()
                .filter(|report| report.restarting)
                .map(|report| {
                    let mut event = Event {
                        server: server.uuid,
                        event: "server.crash_restart",
                        ..Event::default()
                    };
                    event
                        .properties
                        .insert("exitCode".into(), json!(report.exit_code));
                    shown(&event, report.at)
                })
                .collect();
            self.link.add(Kind::Activity, &restarts);
        }
        let record = server.record();
        match (mark.installing, record.install == Install::Running) {
            (false, true) => {
                mark.installing = true;
                self.link.queue.forget(Kind::Install, server.uuid);
            }
            (true, false) => {
                mark.installing = false;
                let body = match record.install {
                    Install::Done => json!({"ok": true}),
                    _ => json!({"ok": false, "error": record.install_error}),
                };
                self.link.tell(Kind::Install, server.uuid, &body);
            }
            _ => {}
        }
        new || *mark != before
    }

    pub fn measure(&mut self) {
        if !self.manager.runtime.is_up() {
            return;
        }
        for server in self.manager.list() {
            if let Some(seen) = self.seen.get_mut(&server.uuid)
                && server.state().is_up()
            {
                seen.meter.read(&server.stats());
            }
        }
    }

    pub fn pass(&mut self, now: u64) {
        let minute = now / 60;
        if minute != self.minute {
            let done = std::mem::replace(&mut self.minute, minute);
            self.finish(done, now);
        }
        if now % 60 >= ASK_FROM_SECOND && self.asked != minute {
            self.asked = minute;
            let running = self
                .manager
                .list()
                .iter()
                .filter(|server| server.state() == ServerState::Running)
                .map(|server| server.spec())
                .collect();
            self.players.ask(running, now);
        }
    }

    fn finish(&mut self, minute: u64, now: u64) {
        let mut samples = Vec::new();
        let mut full = Vec::new();
        for server in self.manager.list() {
            let Some(seen) = self.seen.get_mut(&server.uuid) else {
                continue;
            };
            let state = server.state();
            let usage = server.gate.usage();
            if usage.over && !seen.over {
                let mut event = Event {
                    server: server.uuid,
                    event: "server.disk_full",
                    ..Event::default()
                };
                let used = usage.used_bytes.saturating_add(usage.trash_bytes);
                event.properties.insert("usedMiB".into(), json!(mib(used)));
                event
                    .properties
                    .insert("limitMiB".into(), json!(mib(usage.limit_bytes)));
                if let grace @ 1.. = server.record().disk_grace_hours {
                    event.properties.insert("graceHours".into(), json!(grace));
                }
                full.push(shown(&event, now));
            }
            seen.over = usage.over;
            let read = seen.meter.take();
            if read.is_none() && !minute.is_multiple_of(STOPPED_EVERY) {
                continue;
            }
            let mut sample = json!({
                "server": server.uuid,
                "at": minute * 60,
                "state": state,
            });
            if usage.measured_at.is_some() {
                sample["diskMiB"] = json!(mib(usage.used_bytes));
            }
            if let Some(read) = read {
                sample["cpuPct"] = json!(read.cpu);
                sample["cpuPeak"] = json!(read.peak);
                sample["memMiB"] = json!(read.memory_mib);
                sample["rxBytes"] = json!(read.moved.rx_bytes);
                sample["txBytes"] = json!(read.moved.tx_bytes);
            }
            if state == ServerState::Running
                && let Some(count) = self.players.count(server.uuid, now)
            {
                sample["players"] = json!(count.players);
                sample["slots"] = json!(count.slots);
            }
            samples.push(sample);
        }
        self.link.add(Kind::Usage, &samples);
        self.link.add(Kind::Activity, &full);
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::FakePanel;
    use super::*;
    use crate::runtime::Runtime;
    use crate::stats::{Network, Stats};
    use crate::{ServerSpec, Store};

    struct Lab {
        dir: tempfile::TempDir,
        manager: Arc<Manager>,
        link: Arc<Link>,
    }

    async fn lab() -> Lab {
        let dir = tempfile::tempdir().unwrap();
        let runtime = Runtime::connect("/nowhere/docker.sock").unwrap();
        let store = Store::open(dir.path().join("games")).unwrap();
        let manager = Manager::new(store, runtime, None);
        let panel = FakePanel::start().await;
        let link = Link::open(dir.path().join("reports"), Arc::new(panel.client())).unwrap();
        Lab {
            dir,
            manager,
            link: Arc::new(link),
        }
    }

    impl Lab {
        async fn server(&self) -> Arc<Server> {
            let spec: ServerSpec = serde_json::from_value(json!({
                "uuid": Uuid::new_v4(), "image": "a", "startup": "x", "limits": {"disk_mb": 10}
            }))
            .unwrap();
            self.manager.create(spec).await.unwrap()
        }

        fn watch(&self) -> Watch {
            Watch::new(Arc::clone(&self.manager), Arc::clone(&self.link), 600)
        }

        fn next(&self, kind: Kind) -> Option<Value> {
            let batch = self.link.queue.next(kind)?;
            self.link.queue.sent(&batch);
            Some(batch.body)
        }

        fn crash(&self, server: &Server, at: u64, restarting: bool) {
            let report = CrashReport {
                at,
                exit_code: Some(137),
                oom_killed: true,
                reason: "out of memory".into(),
                console: vec!["last line".into()],
                restarting,
            };
            self.manager
                .store
                .crashes(server.uuid)
                .record(&report)
                .unwrap();
            server.set_state(ServerState::Crashed);
        }
    }

    #[tokio::test]
    async fn crashes_are_told_once_even_after_a_restart() {
        let lab = lab().await;
        let server = lab.server().await;
        lab.crash(&server, 100, false);
        let mut watch = lab.watch();
        watch.look(600);
        assert!(lab.next(Kind::Crashes).is_none());

        server.set_state(ServerState::Running);
        lab.crash(&server, 700, true);
        watch.look(701);
        let told = lab.next(Kind::Crashes).unwrap();
        assert_eq!(told["crashes"].as_array().unwrap().len(), 1);
        assert_eq!(told["crashes"][0]["at"], 700);
        assert_eq!(told["crashes"][0]["exitCode"], 137);
        assert_eq!(told["crashes"][0]["oomKilled"], true);
        assert_eq!(told["crashes"][0]["console"], json!(["last line"]));
        let activity = lab.next(Kind::Activity).unwrap();
        assert_eq!(activity["events"][0]["event"], "server.crash_restart");

        drop(watch);
        lab.crash(&server, 800, false);
        let mut watch = lab.watch();
        watch.look(900);
        let told = lab.next(Kind::Crashes).unwrap();
        assert_eq!(told["crashes"][0]["at"], 800);
        watch.look(901);
        assert!(lab.next(Kind::Crashes).is_none());
        assert!(lab.dir.path().join("reports").join(MARKS).exists());
    }

    #[tokio::test]
    async fn an_install_is_told_when_it_ends() {
        let lab = lab().await;
        let server = lab.server().await;
        let mut watch = lab.watch();
        watch.look(600);
        assert!(lab.next(Kind::Install).is_none());
        lab.manager.note(&server, |r| r.install = Install::Running);
        server.set_state(ServerState::Installing);
        watch.look(601);
        assert!(lab.next(Kind::Install).is_none());

        drop(watch);
        lab.manager.note(&server, |r| {
            r.install = Install::Interrupted;
            r.install_error = Some("cut off".into());
        });
        server.set_state(ServerState::Offline);
        let mut watch = lab.watch();
        watch.look(602);
        assert_eq!(
            lab.next(Kind::Install),
            Some(json!({"ok": false, "error": "cut off"}))
        );
        lab.manager.note(&server, |r| r.install = Install::Running);
        server.set_state(ServerState::Installing);
        watch.look(603);
        lab.manager.note(&server, |r| r.install = Install::Done);
        server.set_state(ServerState::Offline);
        watch.look(604);
        assert_eq!(lab.next(Kind::Install), Some(json!({"ok": true})));
    }

    #[tokio::test]
    async fn an_old_result_is_forgotten_when_a_new_install_starts() {
        let lab = lab().await;
        let server = lab.server().await;
        let mut watch = lab.watch();
        for (at, install, state) in [
            (601, Install::Running, ServerState::Installing),
            (602, Install::Done, ServerState::Offline),
            (603, Install::Running, ServerState::Installing),
        ] {
            lab.manager.note(&server, |r| r.install = install);
            server.set_state(state);
            watch.look(at);
        }
        assert!(lab.next(Kind::Install).is_none());
    }

    #[tokio::test]
    async fn a_minute_of_a_running_server_becomes_one_sample() {
        let lab = lab().await;
        let server = lab.server().await;
        let mut watch = lab.watch();
        watch.look(600);
        server.set_state(ServerState::Running);
        watch.look(601);
        let stats = |cpu, rx| Stats {
            cpu_absolute: cpu,
            memory_bytes: 5 * 1024 * 1024,
            network: Network {
                rx_bytes: rx,
                tx_bytes: 0,
            },
            ..Default::default()
        };
        let uuid = server.uuid;
        for sample in [stats(10.0, 100), stats(20.0, 300)] {
            server.set_stats(sample);
            let seen = watch.seen.get_mut(&uuid).unwrap();
            seen.meter.read(&server.stats());
        }
        watch.pass(659);
        assert!(lab.next(Kind::Usage).is_none());
        server.gate.measured(3 * 1024 * 1024, 0, 1, Duration::ZERO);
        watch.pass(660);
        let body = lab.next(Kind::Usage).unwrap();
        assert_eq!(
            body["samples"],
            json!([{
                "server": uuid, "at": 600, "state": "running", "cpuPct": 15.0, "cpuPeak": 20.0,
                "memMiB": 5, "diskMiB": 3, "rxBytes": 300, "txBytes": 0
            }])
        );
    }

    #[tokio::test]
    async fn stopped_servers_are_told_every_ten_minutes() {
        let lab = lab().await;
        let server = lab.server().await;
        let mut watch = lab.watch();
        watch.look(600);
        for minute in 11..=21 {
            watch.pass(minute * 60);
        }
        let body = lab.next(Kind::Usage).unwrap();
        assert_eq!(
            body["samples"],
            json!([
                {"server": server.uuid, "at": 600, "state": "offline"},
                {"server": server.uuid, "at": 1200, "state": "offline"}
            ])
        );
    }

    #[tokio::test]
    async fn a_full_disk_is_told_once() {
        let lab = lab().await;
        let server = lab.server().await;
        let mut watch = lab.watch();
        watch.look(600);
        server.gate.measured(11 * 1024 * 1024, 0, 1, Duration::ZERO);
        watch.pass(660);
        let body = lab.next(Kind::Activity).unwrap();
        assert_eq!(body["events"][0]["event"], "server.disk_full");
        assert_eq!(
            body["events"][0]["properties"],
            json!({"usedMiB": 11, "limitMiB": 10})
        );
        watch.pass(720);
        assert!(lab.next(Kind::Activity).is_none());
    }

    #[tokio::test]
    async fn a_deleted_server_is_forgotten() {
        let lab = lab().await;
        let server = lab.server().await;
        let mut watch = lab.watch();
        watch.look(600);
        assert!(watch.marks.contains_key(&server.uuid));
        lab.manager.store.remove(server.uuid, true).unwrap();
        let empty = Manager::new(lab.manager.store.clone(), lab.manager.runtime.clone(), None);
        watch.manager = empty;
        watch.look(601);
        assert!(watch.seen.is_empty());
        assert!(watch.marks.is_empty());
    }
}
