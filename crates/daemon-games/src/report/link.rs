use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::Notify;
use tracing::{debug, info, warn};
use uuid::Uuid;

use super::events::Groups;
use super::panel::Panel;
use super::queue::{Kind, Limits, Queue};
use crate::Result;
use crate::model::ServerState;

const STATE_PATH: &str = "/api/daemon/state";
const MODERN: &str = "panel-knows-states";
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
const LOOK_AGAIN: Duration = Duration::from_secs(60);
const FIRST_WAIT_SECS: u64 = 5;
const LONGEST_WAIT_SECS: u64 = 300;
const LOST_AFTER: Duration = Duration::from_secs(180);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Sent,
    Refused,
    Later,
    Stop,
}

pub fn judge(status: u16) -> Verdict {
    match status {
        200..=299 => Verdict::Sent,
        401 | 408 | 429 => Verdict::Stop,
        400..=499 => Verdict::Refused,
        _ => Verdict::Later,
    }
}

pub fn wait_after(tries: u32, asked_secs: Option<u64>, jitter: f64) -> Duration {
    let wait = FIRST_WAIT_SECS
        .saturating_mul(1 << tries.min(10))
        .min(LONGEST_WAIT_SECS);
    let spread = wait as f64 * (0.8 + 0.4 * jitter.clamp(0.0, 1.0));
    let asked = asked_secs.unwrap_or(0).min(LONGEST_WAIT_SECS);
    Duration::from_secs_f64(spread.max(asked as f64))
}

#[derive(Default)]
struct States {
    now: HashMap<Uuid, (ServerState, u64)>,
    changed: HashSet<Uuid>,
    full: bool,
}

#[derive(Default)]
struct Holds {
    tries: HashMap<Option<Kind>, u32>,
    until: HashMap<Option<Kind>, Instant>,
}

impl Holds {
    fn held(&self, what: Option<Kind>, now: Instant) -> bool {
        self.until.get(&what).is_some_and(|until| *until > now)
    }

    fn hold(&mut self, what: Option<Kind>, asked: Option<u64>, now: Instant) {
        let tries = self.tries.entry(what).or_insert(0);
        let wait = wait_after(*tries, asked, rand::random());
        *tries += 1;
        self.until.insert(what, now + wait);
    }

    fn free(&mut self, what: Option<Kind>) {
        self.tries.remove(&what);
        self.until.remove(&what);
    }

    fn next(&self, now: Instant) -> Duration {
        self.until
            .values()
            .map(|until| until.saturating_duration_since(now))
            .filter(|wait| !wait.is_zero())
            .min()
            .unwrap_or(LOOK_AGAIN)
            .min(LOOK_AGAIN)
    }
}

#[derive(Default)]
struct Health {
    worked: bool,
    failing: Option<Instant>,
}

pub struct Link {
    pub panel: Arc<Panel>,
    pub queue: Queue,
    pub groups: Groups,
    dir: PathBuf,
    wake: Notify,
    states: Mutex<States>,
    holds: Mutex<Holds>,
    health: Mutex<Health>,
    modern: Arc<AtomicBool>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Link {
    pub fn open(dir: PathBuf, panel: Arc<Panel>) -> Result<Self> {
        let queue = Queue::open(dir.join("queue"), Limits::default())?;
        let modern = dir.join(MODERN).exists();
        Ok(Link {
            panel,
            queue,
            groups: Groups::default(),
            dir,
            wake: Notify::new(),
            states: Mutex::new(States {
                full: true,
                ..States::default()
            }),
            holds: Mutex::default(),
            health: Mutex::default(),
            modern: Arc::new(AtomicBool::new(modern)),
        })
    }

    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    pub fn modern(&self) -> bool {
        self.modern.load(Ordering::Relaxed)
    }

    pub fn follow_modern(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.modern)
    }

    fn set_modern(&self, on: bool) {
        if self.modern.swap(on, Ordering::Relaxed) == on {
            return;
        }
        let mark = self.dir.join(MODERN);
        let kept = match on {
            true => std::fs::write(&mark, b""),
            false => std::fs::remove_file(&mark),
        };
        if let Err(e) = kept {
            warn!(error = %e, "couldn't remember what the panel can do");
        }
    }

    pub fn add(&self, kind: Kind, items: &[Value]) {
        if items.is_empty() {
            return;
        }
        if let Err(e) = self.queue.add(kind, items, crate::crash::now()) {
            warn!(error = %e, "couldn't keep a report for the panel");
        }
        self.wake.notify_one();
    }

    pub fn tell(&self, kind: Kind, server: Uuid, body: &Value) {
        if let Err(e) = self.queue.tell(kind, server, body, crate::crash::now()) {
            warn!(%server, error = %e, "couldn't keep a report for the panel");
        }
        self.wake.notify_one();
    }

    pub fn state(&self, server: Uuid, state: ServerState, since: u64) {
        let mut states = lock(&self.states);
        states.now.insert(server, (state, since));
        states.changed.insert(server);
        drop(states);
        self.wake.notify_one();
    }

    pub fn gone(&self, server: Uuid) {
        let mut states = lock(&self.states);
        states.now.remove(&server);
        states.changed.remove(&server);
    }

    fn tell_all_states(&self) {
        lock(&self.states).full = true;
    }

    fn take_states(&self) -> Option<Value> {
        let mut states = lock(&self.states);
        if !states.full && states.changed.is_empty() {
            return None;
        }
        let full = std::mem::take(&mut states.full);
        let changed = std::mem::take(&mut states.changed);
        let mut servers: Vec<Value> = states
            .now
            .iter()
            .filter(|(server, _)| full || changed.contains(server))
            .map(|(server, (state, since))| {
                json!({"server": server, "state": state, "since": since})
            })
            .collect();
        servers.sort_by_key(|s| s["server"].to_string());
        Some(json!({"full": full, "servers": servers}))
    }

    async fn post(&self, path: &str, body: &Value) -> (Verdict, Option<u64>, u16) {
        match self.panel.post(path, body, SEND_TIMEOUT).await {
            Ok(reply) => {
                let verdict = judge(reply.status);
                if reply.status == 404 {
                    debug!(path, "the panel doesn't know this report");
                } else if verdict != Verdict::Sent {
                    warn!(
                        path,
                        status = reply.status,
                        reason = %reply.message(),
                        "the panel didn't take a report"
                    );
                }
                (verdict, reply.wait_secs, reply.status)
            }
            Err(e) => {
                if lock(&self.health).failing.is_none() {
                    warn!(error = %e, "reports wait until the panel answers");
                }
                (Verdict::Stop, None, 0)
            }
        }
    }

    fn note(&self, worked: bool, now: Instant) {
        let mut health = lock(&self.health);
        if worked {
            let back = health.failing.take().is_some();
            health.worked = true;
            drop(health);
            if back {
                info!("the panel takes reports again");
                self.tell_all_states();
            }
            return;
        }
        health.failing.get_or_insert(now);
    }

    pub fn reporting(&self, now: Instant) -> bool {
        let health = lock(&self.health);
        let lost = |since: Instant| now.saturating_duration_since(since) >= LOST_AFTER;
        health.worked && !health.failing.is_some_and(lost)
    }

    pub async fn round(&self, now: Instant) {
        if lock(&self.holds).held(None, now) {
            return;
        }
        if !self.send_states(now).await {
            return;
        }
        for kind in Kind::ALL {
            if lock(&self.holds).held(Some(kind), now) {
                continue;
            }
            if !self.send_kind(kind, now).await {
                return;
            }
        }
        lock(&self.holds).free(None);
        if lock(&self.states).full {
            self.send_states(now).await;
        }
    }

    async fn send_states(&self, now: Instant) -> bool {
        let Some(body) = self.take_states() else {
            return true;
        };
        let (verdict, asked, status) = self.post(STATE_PATH, &body).await;
        match verdict {
            Verdict::Sent => {
                self.set_modern(true);
                self.note(true, now);
                true
            }
            Verdict::Refused => {
                if status == 404 {
                    self.set_modern(false);
                }
                true
            }
            Verdict::Later | Verdict::Stop => {
                self.tell_all_states();
                self.note(false, now);
                lock(&self.holds).hold(None, asked, now);
                false
            }
        }
    }

    async fn send_kind(&self, kind: Kind, now: Instant) -> bool {
        while let Some(batch) = self.queue.next(kind) {
            let (verdict, asked, _) = self.post(&batch.path, &batch.body).await;
            match verdict {
                Verdict::Sent => {
                    self.queue.sent(&batch);
                    self.note(true, now);
                }
                Verdict::Refused => self.queue.sent(&batch),
                Verdict::Later => {
                    self.note(false, now);
                    lock(&self.holds).hold(Some(kind), asked, now);
                    return true;
                }
                Verdict::Stop => {
                    self.note(false, now);
                    lock(&self.holds).hold(None, asked, now);
                    return false;
                }
            }
        }
        lock(&self.holds).free(Some(kind));
        true
    }

    pub async fn run(self: Arc<Self>) {
        loop {
            let now = Instant::now();
            self.round(now).await;
            let (wait, held) = {
                let holds = lock(&self.holds);
                let now = Instant::now();
                (holds.next(now), holds.held(None, now))
            };
            if held {
                tokio::time::sleep(wait).await;
                continue;
            }
            let _ = tokio::time::timeout(wait, self.wake.notified()).await;
        }
    }

    pub async fn close(&self) {
        let rest = self.groups.rest();
        self.add(Kind::Activity, &rest);
        let last = self.round(Instant::now());
        let _ = tokio::time::timeout(Duration::from_secs(3), last).await;
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::FakePanel;
    use super::*;

    async fn link(dir: &std::path::Path) -> (FakePanel, Link) {
        let panel = FakePanel::start().await;
        let link = Link::open(dir.to_path_buf(), Arc::new(panel.client())).unwrap();
        (panel, link)
    }

    #[test]
    fn answers_are_judged_like_the_contract_says() {
        assert_eq!(judge(200), Verdict::Sent);
        assert_eq!(judge(201), Verdict::Sent);
        for status in [400, 403, 404, 422] {
            assert_eq!(judge(status), Verdict::Refused);
        }
        for status in [401, 408, 429] {
            assert_eq!(judge(status), Verdict::Stop);
        }
        for status in [302, 500, 502, 503] {
            assert_eq!(judge(status), Verdict::Later);
        }
    }

    #[test]
    fn waits_grow_and_have_an_end() {
        let secs = |tries, asked| wait_after(tries, asked, 0.5).as_secs();
        assert_eq!(secs(0, None), 5);
        assert_eq!(secs(1, None), 10);
        assert_eq!(secs(3, None), 40);
        assert_eq!(secs(50, None), 300);
        assert_eq!(secs(0, Some(60)), 60);
        assert_eq!(secs(0, Some(100_000)), 300);
        assert!(wait_after(2, None, 0.0) < wait_after(2, None, 1.0));
    }

    #[tokio::test]
    async fn the_first_round_tells_every_state_and_then_only_changes() {
        let dir = tempfile::tempdir().unwrap();
        let (panel, link) = link(dir.path()).await;
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        link.state(a, ServerState::Running, 10);
        link.state(b, ServerState::Offline, 11);
        let now = Instant::now();
        assert!(!link.modern());
        link.round(now).await;
        assert!(link.modern());
        link.round(now).await;
        link.state(b, ServerState::Crashed, 12);
        link.round(now).await;
        let sent = panel.taken(STATE_PATH);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0]["full"], true);
        assert_eq!(sent[0]["servers"].as_array().unwrap().len(), 2);
        assert_eq!(
            sent[1],
            json!({"full": false, "servers": [{"server": b, "state": "crashed", "since": 12}]})
        );
        let again = Link::open(dir.path().to_path_buf(), Arc::new(panel.client())).unwrap();
        assert!(again.modern());
    }

    #[tokio::test]
    async fn an_outage_keeps_reports_and_a_reconnect_tells_every_state() {
        let dir = tempfile::tempdir().unwrap();
        let (panel, link) = link(dir.path()).await;
        link.state(Uuid::from_u128(1), ServerState::Running, 10);
        let start = Instant::now();
        link.round(start).await;
        panel.answer(503);
        link.add(Kind::Usage, &[json!({"at": 1})]);
        link.round(start).await;
        assert_eq!(link.queue.waiting(), 1);
        link.round(start).await;
        assert_eq!(panel.asked("/api/daemon/usage"), 1);
        panel.answer(200);
        link.round(start + Duration::from_secs(60)).await;
        assert_eq!(link.queue.waiting(), 0);
        assert_eq!(
            panel.taken("/api/daemon/usage"),
            [json!({"samples": [{"at": 1}]})]
        );
        let states = panel.taken(STATE_PATH);
        assert_eq!(states.len(), 2);
        assert_eq!(states[1]["full"], true);
    }

    #[tokio::test]
    async fn reporting_is_only_announced_while_the_panel_takes_it() {
        let dir = tempfile::tempdir().unwrap();
        let (panel, link) = link(dir.path()).await;
        let start = Instant::now();
        assert!(!link.reporting(start));
        link.round(start).await;
        assert!(link.reporting(start));
        panel.answer(500);
        link.add(Kind::Usage, &[json!({"at": 1})]);
        link.round(start).await;
        assert!(link.reporting(start + Duration::from_secs(60)));
        let later = start + LOST_AFTER;
        assert!(!link.reporting(later));
        panel.answer(200);
        link.round(later).await;
        assert!(link.reporting(later));
    }

    #[tokio::test]
    async fn a_wrong_key_keeps_everything_and_a_refusal_drops_it() {
        let dir = tempfile::tempdir().unwrap();
        let (panel, link) = link(dir.path()).await;
        let start = Instant::now();
        panel.answer(401);
        link.add(Kind::Crashes, &[json!({"at": 1})]);
        link.add(Kind::Usage, &[json!({"at": 1})]);
        link.round(start).await;
        assert_eq!(link.queue.waiting(), 2);
        assert_eq!(panel.asked("/api/daemon/crashes"), 0);
        panel.answer(404);
        link.round(start + Duration::from_secs(60)).await;
        assert_eq!(link.queue.waiting(), 0);
        assert!(!link.modern());
    }

    #[tokio::test]
    async fn one_kind_that_fails_does_not_stop_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let (panel, link) = link(dir.path()).await;
        panel.answer_at("/api/daemon/crashes", 500);
        link.add(Kind::Crashes, &[json!({"at": 1})]);
        link.add(Kind::Usage, &[json!({"at": 1})]);
        link.round(Instant::now()).await;
        assert_eq!(panel.taken("/api/daemon/usage").len(), 1);
        assert_eq!(link.queue.waiting(), 1);
    }
}
