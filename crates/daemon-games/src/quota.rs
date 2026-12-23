use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use daemon_core::safefs::{Dir, Stat};
use serde::Serialize;
use uuid::Uuid;

use crate::line::Space;
use crate::trash::Trash;
use crate::within::{Order, walk};
use crate::{Error, Result};

pub const KEEP_FREE: u64 = 64 * 1024 * 1024;
pub const GRACE_SECS: u64 = 60;
pub const REMIND_SECS: u64 = 60 * 60;
const BREATHER_EVERY: u32 = 512;
const BREATHER: Duration = Duration::from_millis(2);

#[derive(Debug, Default)]
pub struct Gate {
    limit: AtomicU64,
    used: AtomicU64,
    trash: AtomicU64,
    measured_at: AtomicU64,
    took_ms: AtomicU64,
    suspended: AtomicBool,
    held: AtomicBool,
    stale: AtomicBool,
    lenient: AtomicBool,
    freed: AtomicU64,
}

fn change(atom: &AtomicU64, next: impl Fn(u64) -> Option<u64>) -> std::result::Result<u64, u64> {
    let mut now = atom.load(Ordering::Relaxed);
    loop {
        let Some(then) = next(now) else {
            return Err(now);
        };
        match atom.compare_exchange_weak(now, then, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(before) => return Ok(before),
            Err(other) => now = other,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    pub limit_bytes: u64,
    pub used_bytes: u64,
    pub trash_bytes: u64,
    pub measured_at: Option<u64>,
    pub over: bool,
}

impl Gate {
    pub fn set_limit(&self, bytes: u64) {
        self.limit.store(bytes, Ordering::Relaxed);
    }

    pub fn limit(&self) -> u64 {
        self.limit.load(Ordering::Relaxed)
    }

    pub fn set_suspended(&self, on: bool) {
        self.suspended.store(on, Ordering::Relaxed);
    }

    pub fn suspended(&self) -> bool {
        self.suspended.load(Ordering::Relaxed)
    }

    pub fn set_held(&self, on: bool) {
        self.held.store(on, Ordering::Relaxed);
    }

    pub fn held(&self) -> bool {
        self.held.load(Ordering::Relaxed)
    }

    pub fn set_lenient(&self, on: bool) {
        self.lenient.store(on, Ordering::Relaxed);
    }

    pub fn full(&self) -> bool {
        self.usage().over && !self.lenient.load(Ordering::Relaxed)
    }

    pub fn take_freed(&self) -> u64 {
        self.freed.swap(0, Ordering::Relaxed)
    }

    fn trash_gone(&self, bytes: u64) {
        self.untrashed(bytes);
        self.give(bytes);
        self.freed.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn measured(&self, files: u64, trash: u64, at: u64, took: Duration) {
        self.used
            .store(files.saturating_add(trash), Ordering::Relaxed);
        self.trash.store(trash, Ordering::Relaxed);
        self.took_ms.store(
            u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.measured_at.store(at.max(1), Ordering::Relaxed);
        self.stale.store(false, Ordering::Relaxed);
    }

    pub fn known(&self) -> bool {
        self.measured_at.load(Ordering::Relaxed) > 0
    }

    pub fn forget(&self) {
        self.stale.store(true, Ordering::Relaxed);
    }

    pub fn due(&self, now: u64, every_secs: u64) -> bool {
        let at = self.measured_at.load(Ordering::Relaxed);
        let slow = self.took_ms.load(Ordering::Relaxed) / 1000 * 20;
        at == 0
            || now < at
            || self.stale.load(Ordering::Relaxed)
            || now.saturating_sub(at) >= every_secs.max(slow)
    }

    pub fn usage(&self) -> Usage {
        let used = self.used.load(Ordering::Relaxed);
        let trash = self.trash.load(Ordering::Relaxed).min(used);
        let limit = self.limit();
        Usage {
            limit_bytes: limit,
            used_bytes: used - trash,
            trash_bytes: trash,
            measured_at: Some(self.measured_at.load(Ordering::Relaxed)).filter(|at| *at > 0),
            over: self.known() && limit > 0 && used >= limit,
        }
    }

    fn counts(&self) -> bool {
        self.limit() > 0 && self.known() && !self.lenient.load(Ordering::Relaxed)
    }

    fn short(&self, bytes: u64) -> u64 {
        match self.counts() {
            true => {
                let after = self.used.load(Ordering::Relaxed).saturating_add(bytes);
                after.saturating_sub(self.limit())
            }
            false => 0,
        }
    }

    fn take(&self, bytes: u64) -> std::result::Result<(), u64> {
        let limit = self.limit();
        let counts = self.counts();
        let result = change(&self.used, |used| {
            let after = used.saturating_add(bytes);
            (bytes == 0 || !counts || after <= limit).then_some(after)
        });
        result
            .map(|_| ())
            .map_err(|used| used.saturating_add(bytes).saturating_sub(limit))
    }

    pub fn give(&self, bytes: u64) {
        let _ = change(&self.used, |used| Some(used.saturating_sub(bytes)));
    }

    pub fn add(&self, bytes: u64) {
        let _ = change(&self.used, |used| Some(used.saturating_add(bytes)));
    }

    pub fn trashed(&self, bytes: u64) {
        self.trash.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn untrashed(&self, bytes: u64) {
        let _ = change(&self.trash, |t| Some(t.saturating_sub(bytes)));
    }
}

#[derive(Debug, Default)]
pub struct Gates {
    all: RwLock<HashMap<Uuid, Arc<Gate>>>,
}

impl Gates {
    pub fn get(&self, uuid: Uuid) -> Arc<Gate> {
        if let Some(gate) = self
            .all
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&uuid)
        {
            return Arc::clone(gate);
        }
        let mut all = self.all.write().unwrap_or_else(|p| p.into_inner());
        Arc::clone(all.entry(uuid).or_default())
    }

    pub fn forget(&self, uuid: Uuid) {
        self.all
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&uuid);
    }
}

#[derive(Debug, Clone)]
pub struct Room {
    pub gate: Arc<Gate>,
    pub trash: Trash,
    pub volume: PathBuf,
}

impl Room {
    pub fn writable(&self) -> Result<()> {
        if self.gate.held() {
            return Err(Error::Conflict(
                "the server is being moved or restored, so its files can't change right now".into(),
            ));
        }
        Ok(())
    }

    fn on_disk(&self, bytes: u64) -> Result<()> {
        if free(&self.volume).is_some_and(|free| free < bytes.saturating_add(KEEP_FREE)) {
            return Err(Error::Full("this node's disk is full".into()));
        }
        Ok(())
    }

    pub fn fits(&self, bytes: u64) -> Result<()> {
        self.writable()?;
        if bytes == 0 {
            return Ok(());
        }
        self.on_disk(bytes)?;
        let short = self.gate.short(bytes);
        match short > 0 && self.trash.bytes() < short {
            true => Err(self.full()),
            false => Ok(()),
        }
    }

    pub fn free_trash(&self, bytes: u64) -> u64 {
        let freed = self.trash.free(bytes);
        self.gate.trash_gone(freed);
        freed
    }

    pub fn take(&self, bytes: u64) -> Result<()> {
        self.writable()?;
        if bytes == 0 {
            return Ok(());
        }
        self.on_disk(bytes)?;
        let Err(short) = self.gate.take(bytes) else {
            return Ok(());
        };
        if self.trash.bytes() < short {
            return Err(self.full());
        }
        self.free_trash(short);
        self.gate.take(bytes).map_err(|_| self.full())
    }

    pub fn give(&self, bytes: u64) {
        self.gate.give(bytes);
    }

    pub fn full(&self) -> Error {
        Error::Full(format!(
            "the server is at its disk limit of {}. Delete some files first",
            crate::images::size(self.gate.limit())
        ))
    }
}

pub struct Metered<'a, W> {
    pub inner: W,
    pub room: Option<&'a Room>,
    pub taken: u64,
}

impl<'a, W> Metered<'a, W> {
    pub fn new(inner: W, room: Option<&'a Room>) -> Self {
        Metered {
            inner,
            room,
            taken: 0,
        }
    }
}

impl<W: Write> Write for Metered<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(room) = self.room {
            room.take(buf.len() as u64)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::QuotaExceeded, e))?;
            self.taken += buf.len() as u64;
        }
        self.inner.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl<W: std::io::Seek> std::io::Seek for Metered<'_, W> {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(to)
    }
}

pub fn free(path: &Path) -> Option<u64> {
    space(path).map(|space| space.free)
}

#[allow(clippy::unnecessary_cast)]
pub fn space(path: &Path) -> Option<Space> {
    let s = nix::sys::statvfs::statvfs(path).ok()?;
    let bytes = |blocks: u64| blocks.saturating_mul(s.fragment_size() as u64);
    Some(Space {
        total: bytes(s.blocks() as u64),
        free: bytes(s.blocks_available() as u64),
    })
}

const LEAST: u64 = 4096;

fn has_holes(size: u64, blocks: u64) -> bool {
    size > 1024 * 1024 && blocks.saturating_mul(512) < size / 2
}

pub(crate) fn sparse(meta: &std::fs::Metadata) -> bool {
    has_holes(meta.len(), meta.blocks())
}

pub(crate) fn weight(stat: &Stat) -> u64 {
    let taken = stat.blocks.saturating_mul(512).max(LEAST);
    match stat.is_file() && !has_holes(stat.size, stat.blocks) {
        true => taken.max(stat.size),
        false => taken,
    }
}

pub(crate) fn given_back(stat: &Stat) -> u64 {
    if stat.is_dir() || stat.links > 1 {
        return 0;
    }
    stat.size.min(stat.blocks.saturating_mul(512))
}

pub fn measure(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut linked = HashSet::new();
    let mut seen = 0u32;
    let Ok(top) = Dir::open(root) else {
        return 0;
    };
    let _ = walk(&top, Order::Any, &mut |found| {
        seen = seen.wrapping_add(1);
        if seen.is_multiple_of(BREATHER_EVERY) {
            std::thread::sleep(BREATHER);
        }
        let stat = &found.stat;
        if stat.is_dir() || stat.links < 2 || linked.insert((stat.device, stat.inode)) {
            total = total.saturating_add(weight(stat));
        }
        Ok(true)
    });
    total
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Notice {
    pub close: bool,
    pub over_since: Option<u64>,
    pub reminded_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Quiet,
    Close,
    StopSoon,
    Remind,
    StopNow,
}

pub fn judge(usage: &Usage, stops: bool, notice: &mut Notice, now: u64) -> Verdict {
    if usage.limit_bytes == 0 || usage.measured_at.is_none() {
        *notice = Notice::default();
        return Verdict::Quiet;
    }
    let used = usage.used_bytes.saturating_add(usage.trash_bytes);
    if used >= usage.limit_bytes {
        notice.close = true;
        if !stops {
            if notice
                .reminded_at
                .is_some_and(|at| now.saturating_sub(at) < REMIND_SECS)
            {
                return Verdict::Quiet;
            }
            notice.reminded_at = Some(now);
            return Verdict::Remind;
        }
        return match notice.over_since {
            None => {
                notice.over_since = Some(now);
                Verdict::StopSoon
            }
            Some(at) if now.saturating_sub(at) >= GRACE_SECS => {
                notice.over_since = None;
                Verdict::StopNow
            }
            Some(_) => Verdict::Quiet,
        };
    }
    notice.over_since = None;
    notice.reminded_at = None;
    let percent = used.saturating_mul(100) / usage.limit_bytes;
    if percent >= 90 && !notice.close {
        notice.close = true;
        return Verdict::Close;
    }
    if percent < 85 {
        notice.close = false;
    }
    Verdict::Quiet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn room(dir: &Path, limit: u64) -> Room {
        let volume = dir.join("vol");
        std::fs::create_dir_all(&volume).unwrap();
        let gate = Arc::new(Gate::default());
        gate.set_limit(limit);
        Room {
            gate,
            trash: Trash::new(dir.join("trash")),
            volume,
        }
    }

    #[test]
    fn writes_stop_at_the_limit_once_the_size_is_known() {
        let dir = tempfile::tempdir().unwrap();
        let room = room(dir.path(), 100);
        room.take(500).unwrap();
        room.gate.measured(80, 0, 5, Duration::ZERO);
        room.take(20).unwrap();
        assert!(matches!(room.take(1), Err(Error::Full(_))));
        room.give(10);
        room.take(10).unwrap();
        assert!(room.gate.usage().over);
        room.gate.set_limit(0);
        room.take(1000).unwrap();
    }

    const KB: u64 = 1024;

    #[test]
    fn old_trash_makes_room_before_a_write_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let room = room(dir.path(), 100 * KB);
        std::fs::write(room.volume.join("old"), vec![0u8; 60 * 1024]).unwrap();
        let files = crate::files::VolumeFiles::new(room.volume.canonicalize().unwrap());
        room.trash.put(&files, "/", &["old".into()]).unwrap();
        room.gate.measured(30 * KB, 60 * KB, 5, Duration::ZERO);
        room.take(50 * KB).unwrap();
        assert!(room.trash.list().is_empty());
        let usage = room.gate.usage();
        assert_eq!((usage.used_bytes, usage.trash_bytes), (80 * KB, 0));
    }

    #[test]
    fn trash_stays_when_it_would_not_make_enough_room() {
        let dir = tempfile::tempdir().unwrap();
        let room = room(dir.path(), 100 * KB);
        let files = crate::files::VolumeFiles::new(room.volume.canonicalize().unwrap());
        for name in ["one", "two"] {
            std::fs::write(room.volume.join(name), vec![0u8; 20 * 1024]).unwrap();
            room.trash.put(&files, "/", &[name.into()]).unwrap();
        }
        room.gate.measured(50 * KB, 40 * KB, 5, Duration::ZERO);
        assert!(matches!(room.take(500 * KB), Err(Error::Full(_))));
        assert!(matches!(room.fits(51 * KB), Err(Error::Full(_))));
        room.fits(50 * KB).unwrap();
        assert_eq!(room.trash.list().len(), 2);
        assert_eq!(room.gate.usage().trash_bytes, 40 * KB);
        room.take(25 * KB).unwrap();
        assert_eq!(room.trash.list().len(), 1);
        assert_eq!(room.gate.take_freed(), 20 * KB);
        assert_eq!(room.gate.take_freed(), 0);
    }

    #[test]
    fn a_lenient_limit_refuses_nothing_and_keeps_the_trash() {
        let dir = tempfile::tempdir().unwrap();
        let room = room(dir.path(), 100 * KB);
        std::fs::write(room.volume.join("old"), vec![0u8; 60 * 1024]).unwrap();
        let files = crate::files::VolumeFiles::new(room.volume.canonicalize().unwrap());
        room.trash.put(&files, "/", &["old".into()]).unwrap();
        room.gate.measured(150 * KB, 60 * KB, 5, Duration::ZERO);
        room.gate.set_lenient(true);
        room.fits(500 * KB).unwrap();
        room.take(500 * KB).unwrap();
        assert!(room.gate.usage().over && !room.gate.full());
        assert_eq!(room.trash.list().len(), 1);
        room.gate.set_lenient(false);
        assert!(room.gate.full());
        assert!(room.take(KB).is_err());
    }

    #[test]
    fn what_a_delete_gives_back_is_never_more_than_was_there() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let hole = std::fs::File::create(root.join("hole")).unwrap();
        hole.set_len(1 << 40).unwrap();
        std::fs::write(root.join("one"), vec![1u8; 100_000]).unwrap();
        std::fs::hard_link(root.join("one"), root.join("two")).unwrap();
        let mut room = room(dir.path(), 0);
        room.volume = root.clone();
        room.gate.measured(500_000, 0, 5, Duration::ZERO);
        let files = crate::files::VolumeFiles::new(root).with_room(room.clone());
        for (name, left) in [("hole", 500_000), ("one", 500_000), ("two", 400_000)] {
            files.delete_all("/", &[name.into()]).unwrap();
            assert_eq!(room.gate.usage().used_bytes, left, "{name}");
        }
    }

    #[test]
    fn a_clock_that_was_set_back_does_not_stop_measuring() {
        let gate = Gate::default();
        gate.measured(1, 0, 5000, Duration::ZERO);
        assert!(!gate.due(5001, 150));
        assert!(gate.due(1000, 150));
    }

    #[test]
    fn nothing_is_written_while_a_server_moves() {
        let dir = tempfile::tempdir().unwrap();
        let room = room(dir.path(), 0);
        room.gate.set_held(true);
        assert!(matches!(room.take(1), Err(Error::Conflict(_))));
        assert!(matches!(room.take(0), Err(Error::Conflict(_))));
        room.gate.set_held(false);
        room.take(1).unwrap();
    }

    #[test]
    fn metered_writers_count_and_stop() {
        let dir = tempfile::tempdir().unwrap();
        let room = room(dir.path(), 10);
        room.gate.measured(0, 0, 1, Duration::ZERO);
        let mut out = Metered::new(Vec::new(), Some(&room));
        out.write_all(b"12345678").unwrap();
        assert!(out.write_all(b"12345678").is_err());
        assert_eq!((out.taken, out.inner.len()), (8, 8));
    }

    #[test]
    fn hard_links_count_once_and_holes_do_not_count() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a")).unwrap();
        std::fs::write(dir.path().join("a/x"), vec![1u8; 1000]).unwrap();
        std::fs::hard_link(dir.path().join("a/x"), dir.path().join("y")).unwrap();
        assert_eq!(measure(dir.path()), 2 * LEAST);
        let hole = std::fs::File::create(dir.path().join("hole")).unwrap();
        hole.set_len(64 * 1024 * 1024).unwrap();
        assert!(measure(dir.path()) < 1024 * 1024);
        assert_eq!(measure(&dir.path().join("missing")), 0);
    }

    #[test]
    fn reserved_blocks_small_files_and_folders_count() {
        use nix::fcntl::{FallocateFlags, fallocate};
        use std::os::fd::AsRawFd;

        let dir = tempfile::tempdir().unwrap();
        for n in 0..100 {
            std::fs::write(dir.path().join(format!("{n}")), b"x").unwrap();
            std::fs::create_dir(dir.path().join(format!("d{n}"))).unwrap();
        }
        assert!(measure(dir.path()) >= 200 * LEAST);
        let before = measure(dir.path());
        let mut at = Dir::open(dir.path()).unwrap();
        for _ in 0..5000 {
            at.make_dir("d".as_ref(), 0o755).unwrap();
            at = at.sub("d".as_ref()).unwrap();
        }
        at.create_new("deep".as_ref(), 0o644).unwrap();
        assert!(measure(dir.path()) >= before + 5001 * LEAST);
        Dir::open(dir.path())
            .unwrap()
            .remove_all("d".as_ref())
            .unwrap();
        let kept = std::fs::File::create(dir.path().join("reserved")).unwrap();
        let (keep, size) = (FallocateFlags::FALLOC_FL_KEEP_SIZE, 16 * 1024 * 1024);
        if fallocate(kept.as_raw_fd(), keep, 0, size).is_ok() {
            assert_eq!(kept.metadata().unwrap().len(), 0);
            assert!(measure(dir.path()) >= before + size as u64);
        }
    }

    #[test]
    fn big_folders_are_measured_less_often() {
        let gate = Gate::default();
        assert!(gate.due(1000, 150));
        gate.measured(1, 0, 1000, Duration::from_secs(1));
        assert!(!gate.due(1100, 150));
        assert!(gate.due(1150, 150));
        gate.measured(1, 0, 1000, Duration::from_secs(60));
        assert!(!gate.due(2000, 150));
        assert!(gate.due(2200, 150));
        gate.forget();
        assert!(gate.due(1000, 150));
        assert!(gate.known());
    }

    fn usage(used: u64) -> Usage {
        Usage {
            limit_bytes: 100,
            used_bytes: used,
            trash_bytes: 0,
            measured_at: Some(1),
            over: used >= 100,
        }
    }

    #[test]
    fn a_warning_comes_before_the_stop() {
        let mut notice = Notice::default();
        assert_eq!(judge(&usage(50), true, &mut notice, 0), Verdict::Quiet);
        assert_eq!(judge(&usage(92), true, &mut notice, 0), Verdict::Close);
        assert_eq!(judge(&usage(93), true, &mut notice, 0), Verdict::Quiet);
        assert_eq!(judge(&usage(100), true, &mut notice, 10), Verdict::StopSoon);
        assert_eq!(judge(&usage(100), true, &mut notice, 40), Verdict::Quiet);
        assert_eq!(judge(&usage(100), true, &mut notice, 70), Verdict::StopNow);
        assert_eq!(judge(&usage(100), true, &mut notice, 80), Verdict::StopSoon);
        assert_eq!(judge(&usage(80), true, &mut notice, 90), Verdict::Quiet);
        assert_eq!(notice, Notice::default());
    }

    #[test]
    fn a_node_can_warn_only() {
        let mut notice = Notice::default();
        assert_eq!(judge(&usage(120), false, &mut notice, 10), Verdict::Remind);
        assert_eq!(judge(&usage(120), false, &mut notice, 90), Verdict::Quiet);
        assert_eq!(
            judge(&usage(120), false, &mut notice, 10 + REMIND_SECS),
            Verdict::Remind
        );
        let mut free = usage(500);
        free.limit_bytes = 0;
        assert_eq!(judge(&free, true, &mut notice, 0), Verdict::Quiet);
    }
}
