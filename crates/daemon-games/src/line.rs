use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::Notify;
use uuid::Uuid;

use crate::jobs::{self, Turns};
use crate::{Error, Result};

pub const BUSY: &str = "a backup of this server is already waiting or running";
const AT_ONCE: usize = 3;
const MOST_IN_LINE: usize = 4;
const GIB: u64 = 1024 * 1024 * 1024;
const LEAST_SPARE: u64 = GIB;
const MOST_SPARE: u64 = 20 * GIB;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    pub total: u64,
    pub free: u64,
}

impl Space {
    fn spare(self) -> u64 {
        (self.total / 20).clamp(LEAST_SPARE, MOST_SPARE)
    }
}

type Look = Box<dyn Fn(&Path) -> Option<Space> + Send + Sync>;

struct Promise {
    bytes: u64,
    file: Option<PathBuf>,
}

impl Promise {
    fn left(&self) -> u64 {
        let file = self.file.as_deref();
        let written = file.and_then(|file| std::fs::metadata(file).ok());
        self.bytes.saturating_sub(written.map_or(0, |m| m.len()))
    }
}

#[derive(Default)]
struct Promises {
    last: u64,
    all: HashMap<u64, Promise>,
}

struct Inner {
    turns: Turns<AT_ONCE>,
    waiting: Mutex<HashMap<Uuid, usize>>,
    promises: Mutex<Promises>,
    changed: Notify,
    look: Look,
}

#[derive(Clone)]
pub struct Line(Arc<Inner>);

pub struct Place {
    line: Line,
    server: Uuid,
}

pub struct Turn {
    _turn: jobs::Turn,
    place: Place,
}

pub struct Room {
    turn: Arc<Turn>,
    id: u64,
    bytes: u64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn on_disk(path: &Path) -> Option<Space> {
    path.ancestors().find_map(crate::quota::space)
}

impl Default for Line {
    fn default() -> Self {
        Line::looking_with(Box::new(on_disk))
    }
}

impl std::fmt::Debug for Line {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Line").finish_non_exhaustive()
    }
}

impl Line {
    fn looking_with(look: Look) -> Self {
        Line(Arc::new(Inner {
            turns: Turns::default(),
            waiting: Mutex::default(),
            promises: Mutex::default(),
            changed: Notify::new(),
            look,
        }))
    }

    #[cfg(test)]
    pub(crate) fn with_space(
        look: impl Fn(&Path) -> Option<Space> + Send + Sync + 'static,
    ) -> Self {
        Line::looking_with(Box::new(look))
    }

    pub fn busy(&self, server: Uuid) -> bool {
        lock(&self.0.waiting).contains_key(&server)
    }

    fn join(&self, server: Uuid, most: usize, full: &str) -> Result<Place> {
        let mut waiting = lock(&self.0.waiting);
        let here = waiting.entry(server).or_default();
        if *here >= most {
            return Err(Error::Conflict(full.into()));
        }
        *here += 1;
        Ok(Place {
            line: self.clone(),
            server,
        })
    }

    pub fn place(&self, server: Uuid) -> Result<Place> {
        let full = "too many backups of this server are waiting already, try again later";
        self.join(server, MOST_IN_LINE, full)
    }

    pub fn only_place(&self, server: Uuid) -> Result<Place> {
        self.join(server, 1, BUSY)
    }

    fn promise(&self, disk: &Path, file: Option<&Path>, bytes: u64) -> Result<Option<u64>> {
        let mut promises = lock(&self.0.promises);
        let others: u64 = promises.all.values().map(Promise::left).sum();
        if let Some(space) = (self.0.look)(disk) {
            let wanted = bytes.saturating_add(space.spare());
            if space.free < wanted.saturating_add(others) {
                if !promises.all.is_empty() {
                    return Ok(None);
                }
                tracing::warn!(disk = %disk.display(), needed = bytes, free = space.free, spare = space.spare(), "no room for a backup");
                return Err(Error::Full(format!(
                    "this node's disk has too little free space for this backup. It could need up to {}",
                    crate::images::size(bytes)
                )));
            }
        }
        promises.last += 1;
        let id = promises.last;
        let file = file.map(Path::to_path_buf);
        promises.all.insert(id, Promise { bytes, file });
        Ok(Some(id))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut waiting = lock(&self.line.0.waiting);
        if let Some(here) = waiting.get_mut(&self.server) {
            *here -= 1;
            if *here == 0 {
                waiting.remove(&self.server);
            }
        }
    }
}

impl Place {
    pub async fn turn(self) -> Result<Arc<Turn>> {
        let turn = self.line.0.turns.turn(self.server).await?;
        Ok(Arc::new(Turn {
            _turn: turn,
            place: self,
        }))
    }
}

impl Turn {
    pub async fn room(
        self: &Arc<Self>,
        disk: &Path,
        file: Option<&Path>,
        bytes: u64,
    ) -> Result<Arc<Room>> {
        let line = &self.place.line;
        loop {
            let mut changed = std::pin::pin!(line.0.changed.notified());
            changed.as_mut().enable();
            if let Some(id) = line.promise(disk, file, bytes)? {
                return Ok(Arc::new(Room {
                    turn: Arc::clone(self),
                    id,
                    bytes,
                }));
            }
            changed.await;
        }
    }
}

impl Room {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn written(&self) {
        let inner = &self.turn.place.line.0;
        if let Some(promise) = lock(&inner.promises).all.get_mut(&self.id) {
            promise.bytes = 0;
        }
        inner.changed.notify_waiters();
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        let inner = &self.turn.place.line.0;
        lock(&inner.promises).all.remove(&self.id);
        inner.changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const SOON: Duration = Duration::from_millis(100);

    fn server(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    async fn soon<T>(work: impl Future<Output = T>) -> Option<T> {
        tokio::time::timeout(SOON, work).await.ok()
    }

    async fn turn(line: &Line, n: u128) -> Arc<Turn> {
        line.place(server(n)).unwrap().turn().await.unwrap()
    }

    #[tokio::test]
    async fn a_server_gets_one_turn_and_a_node_a_few() {
        let line = Line::default();
        let first = turn(&line, 0).await;
        assert!(soon(turn(&line, 0)).await.is_none());
        let mut others = Vec::new();
        for n in 1..AT_ONCE as u128 {
            others.push(turn(&line, n).await);
        }
        assert!(soon(turn(&line, 99)).await.is_none());
        drop(first);
        assert!(soon(turn(&line, 99)).await.is_some());
        drop(others);
        assert!(!line.busy(server(99)) && lock(&line.0.waiting).is_empty());
    }

    #[test]
    fn the_line_of_a_server_ends_somewhere() {
        let line = Line::default();
        let one = line.only_place(server(1)).unwrap();
        assert!(line.busy(server(1)) && !line.busy(server(2)));
        let e = line.only_place(server(1)).err().unwrap();
        assert_eq!(e.to_string(), BUSY);
        let more: Vec<_> = (1..MOST_IN_LINE)
            .map(|_| line.place(server(1)).unwrap())
            .collect();
        assert!(matches!(line.place(server(1)), Err(Error::Conflict(_))));
        assert!(line.only_place(server(2)).is_ok());
        drop((one, more));
        assert!(line.only_place(server(1)).is_ok());
    }

    #[test]
    fn what_is_kept_free_follows_the_size_of_the_disk() {
        let spare = |gib: u64| {
            let total = gib * GIB;
            Space { total, free: 0 }.spare() / GIB
        };
        assert_eq!([spare(10), spare(100), spare(4000)], [1, 5, 20]);
    }

    #[tokio::test]
    async fn a_backup_waits_for_room_others_hold_and_is_refused_without_them() {
        let line = Line::with_space(|_| {
            Some(Space {
                total: 100 * GIB,
                free: 45 * GIB,
            })
        });
        let disk = Path::new("/");
        let (one, two) = (turn(&line, 1).await, turn(&line, 2).await);
        let e = one.room(disk, None, 41 * GIB).await.err().unwrap();
        assert!(matches!(&e, Error::Full(_)), "{e}");
        assert!(e.to_string().contains("41.0 GB"), "{e}");
        let first = one.room(disk, None, 30 * GIB).await.unwrap();
        assert!(soon(two.room(disk, None, 30 * GIB)).await.is_none());
        let small = two.room(disk, None, 10 * GIB).await.unwrap();
        drop(small);
        let waiting = tokio::spawn(async move { two.room(disk, None, 30 * GIB).await.is_ok() });
        tokio::time::sleep(SOON).await;
        assert!(!waiting.is_finished());
        first.written();
        assert!(waiting.await.unwrap());
    }

    #[tokio::test]
    async fn what_is_written_already_is_not_counted_twice() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("part");
        std::fs::File::create(&file)
            .unwrap()
            .set_len(20 * GIB)
            .unwrap();
        let line = Line::with_space(|_| {
            Some(Space {
                total: 100 * GIB,
                free: 45 * GIB,
            })
        });
        let (one, two) = (turn(&line, 1).await, turn(&line, 2).await);
        let _first = one.room(dir.path(), Some(&file), 30 * GIB).await.unwrap();
        assert!(two.room(dir.path(), None, 30 * GIB).await.is_ok());
    }
}
