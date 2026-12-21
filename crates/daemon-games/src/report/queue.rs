use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use serde_json::{Value, json};
use uuid::Uuid;

use crate::Result;

const DAY: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Usage,
    Activity,
    Schedules,
    Crashes,
    Transfer,
    Install,
}

impl Kind {
    pub const ALL: [Kind; 6] = [
        Kind::Install,
        Kind::Transfer,
        Kind::Crashes,
        Kind::Schedules,
        Kind::Activity,
        Kind::Usage,
    ];

    fn name(self) -> &'static str {
        match self {
            Kind::Usage => "usage",
            Kind::Activity => "activity",
            Kind::Schedules => "schedules",
            Kind::Crashes => "crashes",
            Kind::Transfer => "transfer",
            Kind::Install => "install",
        }
    }

    fn list(self) -> Option<&'static str> {
        match self {
            Kind::Usage => Some("samples"),
            Kind::Activity => Some("events"),
            Kind::Schedules => Some("runs"),
            Kind::Crashes => Some("crashes"),
            Kind::Transfer | Kind::Install => None,
        }
    }

    pub fn at_once(self) -> usize {
        match self {
            Kind::Usage => 2000,
            Kind::Activity | Kind::Schedules => 500,
            Kind::Crashes => 20,
            Kind::Transfer | Kind::Install => 1,
        }
    }

    fn keep_secs(self) -> u64 {
        match self {
            Kind::Usage => 2 * DAY,
            _ => 14 * DAY,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    seq: u64,
    kind: Kind,
    id: Uuid,
    count: usize,
    made_at: u64,
    bytes: u64,
}

impl Entry {
    fn file(&self) -> String {
        format!(
            "{:016x}.{}.{}.{}.{}.json",
            self.seq,
            self.kind.name(),
            self.id,
            self.count,
            self.made_at
        )
    }

    fn read(name: &str, bytes: u64) -> Option<Entry> {
        let mut parts = name.strip_suffix(".json")?.split('.');
        let entry = Entry {
            seq: u64::from_str_radix(parts.next()?, 16).ok()?,
            kind: {
                let name = parts.next()?;
                Kind::ALL.into_iter().find(|k| k.name() == name)?
            },
            id: Uuid::parse_str(parts.next()?).ok()?,
            count: parts.next()?.parse().ok()?,
            made_at: parts.next()?.parse().ok()?,
            bytes,
        };
        parts.next().is_none().then_some(entry)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub bytes: u64,
    pub files: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            bytes: 32 * 1024 * 1024,
            files: 6000,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Batch {
    pub path: String,
    pub body: Value,
    seqs: Vec<u64>,
}

#[derive(Default)]
struct State {
    entries: Vec<Entry>,
    next: u64,
}

pub struct Queue {
    dir: PathBuf,
    limits: Limits,
    state: Mutex<State>,
}

impl Queue {
    pub fn open(dir: impl Into<PathBuf>, limits: Limits) -> Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        let mut entries = Vec::new();
        for found in std::fs::read_dir(&dir)?.flatten() {
            let name = found.file_name().to_string_lossy().into_owned();
            let bytes = found.metadata().map(|m| m.len()).unwrap_or(0);
            match Entry::read(&name, bytes) {
                Some(entry) => entries.push(entry),
                None if name.ends_with(".partial") => {
                    let _ = std::fs::remove_file(found.path());
                }
                None => {}
            }
        }
        entries.sort_by_key(|e| e.seq);
        let next = entries.last().map_or(0, |e| e.seq + 1);
        Ok(Queue {
            dir,
            limits,
            state: Mutex::new(State { entries, next }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn drop_file(&self, entry: &Entry) {
        let _ = std::fs::remove_file(self.dir.join(entry.file()));
    }

    pub fn add(&self, kind: Kind, items: &[Value], now: u64) -> Result<()> {
        for part in items.chunks(kind.at_once()) {
            self.put(kind, Uuid::new_v4(), part.len(), &json!(part), now)?;
        }
        Ok(())
    }

    pub fn tell(&self, kind: Kind, server: Uuid, body: &Value, now: u64) -> Result<()> {
        self.forget(kind, server);
        self.put(kind, server, 1, body, now)
    }

    pub fn forget(&self, kind: Kind, server: Uuid) {
        let mut state = self.lock();
        state.entries.retain(|e| {
            let gone = e.kind == kind && e.id == server;
            if gone {
                self.drop_file(e);
            }
            !gone
        });
    }

    fn put(&self, kind: Kind, id: Uuid, count: usize, body: &Value, now: u64) -> Result<()> {
        let bytes = serde_json::to_vec(body)?;
        let mut state = self.lock();
        let entry = Entry {
            seq: state.next,
            kind,
            id,
            count,
            made_at: now,
            bytes: bytes.len() as u64,
        };
        state.next += 1;
        write(&self.dir, &entry.file(), &bytes, kind != Kind::Usage)?;
        state.entries.push(entry);
        self.trim(&mut state, now);
        Ok(())
    }

    fn trim(&self, state: &mut State, now: u64) {
        state.entries.retain(|e| {
            let old = now.saturating_sub(e.made_at) > e.kind.keep_secs();
            if old {
                self.drop_file(e);
            }
            !old
        });
        let mut bytes: u64 = state.entries.iter().map(|e| e.bytes).sum();
        let mut dropped = 0;
        while state.entries.len() > self.limits.files || bytes > self.limits.bytes {
            let Some(at) = state
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| (e.kind, e.seq))
                .map(|(at, _)| at)
            else {
                break;
            };
            let entry = state.entries.remove(at);
            bytes = bytes.saturating_sub(entry.bytes);
            self.drop_file(&entry);
            dropped += 1;
        }
        if dropped > 0 {
            tracing::warn!(
                dropped,
                "too many reports wait for the panel, the oldest were dropped"
            );
        }
    }

    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn next(&self, kind: Kind) -> Option<Batch> {
        loop {
            let first = self.lock().entries.iter().find(|e| e.kind == kind)?.clone();
            let Some(body) = self.load(&first) else {
                self.done(&[first.seq]);
                continue;
            };
            let Some(list) = kind.list() else {
                return Some(Batch {
                    path: format!("/api/daemon/servers/{}/{}", first.id, kind.name()),
                    body,
                    seqs: vec![first.seq],
                });
            };
            let Value::Array(mut items) = body else {
                self.done(&[first.seq]);
                continue;
            };
            let mut seqs = vec![first.seq];
            if kind != Kind::Activity {
                self.fill(kind, &mut items, &mut seqs);
            }
            let mut body = json!({ list: items });
            if kind == Kind::Activity {
                body["batch"] = json!(first.id);
            }
            return Some(Batch {
                path: format!("/api/daemon/{}", kind.name()),
                body,
                seqs,
            });
        }
    }

    fn fill(&self, kind: Kind, items: &mut Vec<Value>, seqs: &mut Vec<u64>) {
        let more: Vec<Entry> = self
            .lock()
            .entries
            .iter()
            .filter(|e| e.kind == kind)
            .skip(1)
            .cloned()
            .collect();
        for entry in more {
            if items.len() + entry.count > kind.at_once() {
                return;
            }
            if let Some(Value::Array(found)) = self.load(&entry) {
                items.extend(found);
            }
            seqs.push(entry.seq);
        }
    }

    fn load(&self, entry: &Entry) -> Option<Value> {
        let bytes = std::fs::read(self.dir.join(entry.file())).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    fn done(&self, seqs: &[u64]) {
        self.lock().entries.retain(|e| {
            let sent = seqs.contains(&e.seq);
            if sent {
                self.drop_file(e);
            }
            !sent
        });
    }

    pub fn sent(&self, batch: &Batch) {
        self.done(&batch.seqs);
    }
}

pub fn write(dir: &Path, name: &str, bytes: &[u8], safely: bool) -> Result<()> {
    let partial = dir.join(format!("{name}.partial"));
    let written = std::fs::File::create(&partial).and_then(|mut file| {
        file.write_all(bytes)?;
        if safely {
            file.sync_all()?;
        }
        std::fs::rename(&partial, dir.join(name))
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
    Ok(written?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(at: u64) -> Value {
        json!({"at": at})
    }

    fn open(dir: &Path) -> Queue {
        Queue::open(dir, Limits::default()).unwrap()
    }

    #[test]
    fn reports_survive_a_restart_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let queue = open(dir.path());
        for at in 0..3 {
            queue.add(Kind::Usage, &[sample(at)], 100).unwrap();
        }
        std::fs::write(dir.path().join("half.partial"), b"[").unwrap();
        drop(queue);
        let queue = open(dir.path());
        assert!(!dir.path().join("half.partial").exists());
        let batch = queue.next(Kind::Usage).unwrap();
        assert_eq!(batch.path, "/api/daemon/usage");
        assert_eq!(
            batch.body,
            json!({"samples": [sample(0), sample(1), sample(2)]})
        );
        assert_eq!(queue.next(Kind::Usage).unwrap(), batch);
        queue.add(Kind::Usage, &[sample(9)], 100).unwrap();
        queue.sent(&batch);
        assert_eq!(
            queue.next(Kind::Usage).unwrap().body,
            json!({"samples": [sample(9)]})
        );
        assert_eq!(open(dir.path()).waiting(), 1);
    }

    #[test]
    fn an_activity_batch_keeps_its_name_when_it_is_sent_again() {
        let dir = tempfile::tempdir().unwrap();
        let queue = open(dir.path());
        queue.add(Kind::Activity, &[sample(1)], 1).unwrap();
        queue.add(Kind::Activity, &[sample(2)], 1).unwrap();
        let first = queue.next(Kind::Activity).unwrap();
        assert_eq!(first.body["events"], json!([sample(1)]));
        let again = open(dir.path()).next(Kind::Activity).unwrap();
        assert_eq!(again.body["batch"], first.body["batch"]);
        queue.sent(&first);
        let second = queue.next(Kind::Activity).unwrap();
        assert_ne!(second.body["batch"], first.body["batch"]);
    }

    #[test]
    fn batches_have_a_limit() {
        let dir = tempfile::tempdir().unwrap();
        let queue = open(dir.path());
        let many: Vec<Value> = (0..1500).map(sample).collect();
        queue.add(Kind::Usage, &many, 1).unwrap();
        queue.add(Kind::Usage, &many, 1).unwrap();
        let batch = queue.next(Kind::Usage).unwrap();
        assert_eq!(batch.body["samples"].as_array().unwrap().len(), 1500);
        queue.add(Kind::Schedules, &many, 1).unwrap();
        assert_eq!(queue.waiting(), 5);
    }

    #[test]
    fn a_full_queue_drops_old_usage_before_anything_else() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            bytes: 1024 * 1024,
            files: 3,
        };
        let queue = Queue::open(dir.path(), limits).unwrap();
        queue.add(Kind::Crashes, &[sample(1)], 1).unwrap();
        for at in 2..7 {
            queue.add(Kind::Usage, &[sample(at)], 1).unwrap();
        }
        assert_eq!(queue.waiting(), 3);
        assert_eq!(
            queue.next(Kind::Usage).unwrap().body["samples"],
            json!([sample(5), sample(6)])
        );
        assert!(queue.next(Kind::Crashes).is_some());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    #[test]
    fn the_size_limit_counts_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            bytes: 100,
            files: 100,
        };
        let queue = Queue::open(dir.path(), limits).unwrap();
        for _ in 0..5 {
            queue.add(Kind::Usage, &[json!("x".repeat(40))], 1).unwrap();
        }
        assert_eq!(queue.waiting(), 2);
    }

    #[test]
    fn old_reports_run_out() {
        let dir = tempfile::tempdir().unwrap();
        let queue = open(dir.path());
        queue.add(Kind::Usage, &[sample(1)], 0).unwrap();
        queue.add(Kind::Crashes, &[sample(1)], 0).unwrap();
        queue.add(Kind::Usage, &[sample(2)], 3 * DAY).unwrap();
        assert_eq!(
            queue.next(Kind::Usage).unwrap().body["samples"],
            json!([sample(2)])
        );
        assert!(queue.next(Kind::Crashes).is_some());
        queue.add(Kind::Usage, &[sample(3)], 15 * DAY).unwrap();
        assert!(queue.next(Kind::Crashes).is_none());
    }

    #[test]
    fn a_newer_install_result_replaces_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let queue = open(dir.path());
        let server = Uuid::new_v4();
        queue
            .tell(Kind::Install, server, &json!({"ok": false}), 1)
            .unwrap();
        queue
            .tell(Kind::Install, server, &json!({"ok": true}), 2)
            .unwrap();
        queue
            .tell(Kind::Install, Uuid::new_v4(), &json!({"ok": true}), 2)
            .unwrap();
        assert_eq!(queue.waiting(), 2);
        let batch = queue.next(Kind::Install).unwrap();
        assert_eq!(batch.path, format!("/api/daemon/servers/{server}/install"));
        assert_eq!(batch.body, json!({"ok": true}));
        queue.forget(Kind::Install, server);
        assert_eq!(queue.waiting(), 1);
    }

    #[test]
    fn a_damaged_file_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let queue = open(dir.path());
        queue.add(Kind::Crashes, &[sample(1)], 1).unwrap();
        let file = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .next()
            .unwrap();
        std::fs::write(file.path(), b"[{").unwrap();
        assert!(queue.next(Kind::Crashes).is_none());
        assert_eq!(queue.waiting(), 0);
        queue.add(Kind::Crashes, &[sample(2)], 1).unwrap();
        assert!(queue.next(Kind::Crashes).is_some());
    }
}
