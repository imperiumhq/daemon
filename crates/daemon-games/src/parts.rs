use std::collections::HashSet;
use std::io::Write;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::api::{Api, Reply, Shared, blocking, volume};
use crate::files::VolumeFiles;
use crate::{Error, Result, Store};

pub const LARGEST_PART: usize = 32 * 1024 * 1024;
const LARGEST_FILE: u64 = 1024 * 1024 * 1024 * 1024;
const MOST_OPEN: usize = 20;
pub const KEEP_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Default)]
pub struct Busy(Mutex<HashSet<Uuid>>);

struct Turn<'a>(&'a Busy, Uuid);

impl Busy {
    fn turn(&self, id: Uuid) -> Result<Turn<'_>> {
        let mut busy = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !busy.insert(id) {
            return Err(Error::Conflict(
                "the last part of this upload is still being saved".into(),
            ));
        }
        Ok(Turn(self, id))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut busy = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        busy.remove(&self.1);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Note {
    path: String,
    size: u64,
    at: u64,
}

struct Upload<'a> {
    files: &'a VolumeFiles,
    note: Note,
    note_path: PathBuf,
    partial: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
struct Put {
    offset: u64,
    done: bool,
}

fn folder(root: &FsPath, server: Uuid) -> PathBuf {
    root.join("uploads").join(server.to_string())
}

fn missing() -> Error {
    Error::Invalid("this upload is over or was never started".into())
}

impl<'a> Upload<'a> {
    fn begin(
        files: &'a VolumeFiles,
        notes: &FsPath,
        id: Uuid,
        path: &str,
        size: u64,
        now: u64,
    ) -> Result<Self> {
        if size > LARGEST_FILE {
            return Err(Error::Invalid("that file is over 1 TiB".into()));
        }
        files.writable()?;
        if files.suspended() {
            return Err(Error::Conflict("this server is suspended".into()));
        }
        std::fs::create_dir_all(notes)?;
        if std::fs::read_dir(notes)?.count() >= MOST_OPEN {
            return Err(Error::Conflict(
                "too many uploads are waiting to be finished on this server".into(),
            ));
        }
        let target = files.real_new(path)?;
        if target == files.root() || std::fs::symlink_metadata(&target).is_ok_and(|m| m.is_dir()) {
            return Err(Error::Conflict(format!(
                "{} is a folder",
                files.inside(&target)
            )));
        }
        if let Some(room) = files.room() {
            room.take(size)?;
            room.give(size);
        }
        let parent = target.parent().unwrap_or(files.root());
        files.make_dirs(parent)?;
        let partial = parent.join(format!(".{id}.upload"));
        let made = partial.strip_prefix(files.root()).unwrap_or(&partial);
        crate::within::create(files.root(), made, 0o644)?;
        files.hand_over(&partial);
        let upload = Upload {
            files,
            note: Note {
                path: files.inside(&target),
                size,
                at: now,
            },
            note_path: notes.join(format!("{id}.json")),
            partial,
        };
        if let Err(e) = upload.keep(now) {
            let _ = std::fs::remove_file(&upload.partial);
            return Err(e);
        }
        Ok(upload)
    }

    fn open(files: &'a VolumeFiles, notes: &FsPath, id: Uuid) -> Result<Self> {
        let note_path = notes.join(format!("{id}.json"));
        let note: Note = std::fs::read(&note_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or_else(missing)?;
        let target = files.real_new(&note.path)?;
        let partial = target.with_file_name(format!(".{id}.upload"));
        Ok(Upload {
            files,
            note,
            note_path,
            partial,
        })
    }

    fn keep(&self, now: u64) -> Result<()> {
        let note = Note {
            at: now,
            ..self.note.clone()
        };
        crate::settings::write_private(&self.note_path, &serde_json::to_string(&note)?)
    }

    fn inside(&self) -> &FsPath {
        self.partial
            .strip_prefix(self.files.root())
            .unwrap_or(&self.partial)
    }

    fn offset(&self) -> Result<u64> {
        match std::fs::symlink_metadata(&self.partial) {
            Ok(meta) if meta.is_file() => Ok(meta.len()),
            _ => {
                let _ = std::fs::remove_file(&self.note_path);
                Err(missing())
            }
        }
    }

    fn put(&self, offset: u64, bytes: &[u8], now: u64) -> Result<Put> {
        self.files.writable()?;
        if self.files.suspended() {
            return Err(Error::Conflict("this server is suspended".into()));
        }
        let have = self.offset()?;
        if have != offset {
            return Ok(Put {
                offset: have,
                done: false,
            });
        }
        let after = have + bytes.len() as u64;
        if after > self.note.size {
            return Err(Error::Invalid(
                "that is more than the file was said to hold".into(),
            ));
        }
        self.files.grow(bytes.len() as u64)?;
        let written = crate::within::append(self.files.root(), self.inside())
            .and_then(|mut file| file.write_all(bytes));
        if let Err(e) = written {
            let kept = self.offset().unwrap_or(have);
            self.files.shrink(after.saturating_sub(kept));
            return Err(match e.kind() {
                std::io::ErrorKind::StorageFull => Error::Full("this node's disk is full".into()),
                _ => e.into(),
            });
        }
        let done = after == self.note.size;
        if done {
            self.finish()?;
        } else {
            self.keep(now)?;
        }
        Ok(Put {
            offset: after,
            done,
        })
    }

    fn finish(&self) -> Result<()> {
        let target = self.files.real_new(&self.note.path)?;
        let there = std::fs::symlink_metadata(&target);
        if there.as_ref().is_ok_and(|meta| meta.is_dir()) {
            return Err(Error::Conflict(format!("{} is a folder", self.note.path)));
        }
        std::fs::rename(&self.partial, &target)?;
        self.files.shrink(there.map_or(0, |meta| meta.len()));
        self.files.hand_over(&target);
        let _ = std::fs::remove_file(&self.note_path);
        Ok(())
    }

    fn drop_it(&self) {
        if let Ok(have) = self.offset()
            && std::fs::remove_file(&self.partial).is_ok()
        {
            self.files.shrink(have);
        }
        let _ = std::fs::remove_file(&self.note_path);
    }
}

pub fn expire(store: &Store, files: &VolumeFiles, server: Uuid, now: u64) -> usize {
    let notes = folder(store.root(), server);
    let Ok(entries) = std::fs::read_dir(&notes) else {
        return 0;
    };
    let mut gone = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let id = name
            .strip_suffix(".json")
            .and_then(|id| Uuid::parse_str(id).ok());
        let Some(id) = id else { continue };
        match Upload::open(files, &notes, id) {
            Ok(upload) if now.saturating_sub(upload.note.at) > KEEP_SECS => upload.drop_it(),
            Ok(_) => continue,
            Err(_) => {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        gone += 1;
    }
    gone
}

pub fn forget_server(store: &Store, server: Uuid) {
    let _ = std::fs::remove_dir_all(folder(store.root(), server));
}

#[derive(Deserialize)]
struct Begin {
    path: String,
    size: u64,
}

async fn begin(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<Begin>,
) -> Reply<(StatusCode, Json<Value>)> {
    let files = volume(&api, uuid)?;
    let store = api.manager.store.clone();
    let id = Uuid::new_v4();
    let answer = blocking(move || {
        let now = crate::crash::now();
        expire(&store, &files, uuid, now);
        let notes = folder(store.root(), uuid);
        let upload = Upload::begin(&files, &notes, id, &body.path, body.size, now)?;
        let done = body.size == 0;
        if done {
            upload.finish()?;
        }
        Ok(json!({"id": id, "offset": 0, "size": body.size, "done": done}))
    })
    .await?;
    Ok((StatusCode::CREATED, Json(answer)))
}

async fn look(State(api): Shared, Path((uuid, id)): Path<(Uuid, Uuid)>) -> Reply<Json<Value>> {
    let files = volume(&api, uuid)?;
    let notes = folder(api.manager.store.root(), uuid);
    let answer = blocking(move || {
        let upload = Upload::open(&files, &notes, id)?;
        let offset = upload.offset()?;
        Ok(json!({"id": id, "offset": offset, "size": upload.note.size, "done": false}))
    })
    .await?;
    Ok(Json(answer))
}

#[derive(Deserialize)]
struct At {
    offset: u64,
}

async fn part(
    State(api): Shared,
    Path((uuid, id)): Path<(Uuid, Uuid)>,
    Query(at): Query<At>,
    bytes: Bytes,
) -> Reply<Json<Value>> {
    let files = volume(&api, uuid)?;
    let notes = folder(api.manager.store.root(), uuid);
    let jobs = Arc::clone(&api.jobs);
    let put = blocking(move || {
        let _turn = jobs.uploads.turn(id)?;
        Upload::open(&files, &notes, id)?.put(at.offset, &bytes, crate::crash::now())
    })
    .await?;
    Ok(Json(
        json!({"id": id, "offset": put.offset, "done": put.done}),
    ))
}

async fn stop(State(api): Shared, Path((uuid, id)): Path<(Uuid, Uuid)>) -> Reply<StatusCode> {
    let files = volume(&api, uuid)?;
    let notes = folder(api.manager.store.root(), uuid);
    let jobs = Arc::clone(&api.jobs);
    blocking(move || {
        let _turn = jobs.uploads.turn(id)?;
        if let Ok(upload) = Upload::open(&files, &notes, id) {
            upload.drop_it();
        }
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub fn routes() -> Router<Arc<Api>> {
    Router::new()
        .route("/api/servers/{uuid}/uploads", post(begin))
        .route(
            "/api/servers/{uuid}/uploads/{id}",
            get(look)
                .post(part)
                .delete(stop)
                .layer(DefaultBodyLimit::max(LARGEST_PART)),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Place {
        _dir: tempfile::TempDir,
        store: Store,
        server: Uuid,
        files: VolumeFiles,
        notes: PathBuf,
    }

    fn place() -> Place {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("games")).unwrap();
        let spec: crate::ServerSpec = serde_json::from_value(json!({
            "uuid": Uuid::new_v4(), "image": "a", "startup": "x"
        }))
        .unwrap();
        let files = store.files(&spec).unwrap();
        let notes = folder(store.root(), spec.uuid);
        Place {
            _dir: dir,
            store,
            server: spec.uuid,
            files,
            notes,
        }
    }

    impl Place {
        fn begin(&self, path: &str, size: u64) -> Result<Uuid> {
            let id = Uuid::new_v4();
            Upload::begin(&self.files, &self.notes, id, path, size, 100)?;
            Ok(id)
        }

        fn put(&self, id: Uuid, offset: u64, bytes: &[u8]) -> Result<Put> {
            Upload::open(&self.files, &self.notes, id)?.put(offset, bytes, 200)
        }

        fn hidden(&self) -> usize {
            let hidden = |e: &std::fs::DirEntry| e.file_name().to_string_lossy().starts_with('.');
            let entries = std::fs::read_dir(self.files.root()).unwrap().flatten();
            entries.filter(hidden).count()
        }
    }

    #[test]
    fn a_file_arrives_in_parts_and_goes_on_where_it_stopped() {
        let place = place();
        place.files.write("world.zip", b"old").unwrap();
        let id = place.begin("/world.zip", 10).unwrap();
        let next = |offset, done| Put { offset, done };
        assert_eq!(place.put(id, 0, b"0123").unwrap(), next(4, false));
        assert_eq!(place.put(id, 0, b"0123").unwrap(), next(4, false));
        assert_eq!(place.put(id, 8, b"89").unwrap(), next(4, false));
        assert_eq!(place.files.read("world.zip").unwrap(), b"old");
        assert!(place.put(id, 4, b"4567890").is_err());
        assert_eq!(place.put(id, 4, b"456789").unwrap(), next(10, true));
        assert_eq!(place.files.read("world.zip").unwrap(), b"0123456789");
        assert!(place.put(id, 10, b"").is_err());
        assert_eq!(place.hidden(), 0);
        assert_eq!(std::fs::read_dir(&place.notes).unwrap().count(), 0);
    }

    #[test]
    fn uploads_stay_inside_and_do_not_replace_folders() {
        let place = place();
        std::fs::create_dir_all(place.files.root().join("world")).unwrap();
        assert!(place.begin("/world", 5).is_err());
        assert!(place.begin("/../x", 5).is_err());
        assert!(place.begin("/", 5).is_err());
        let id = place.begin("/new/deep/file", 1).unwrap();
        assert!(place.put(id, 0, b"x").unwrap().done);
        assert_eq!(place.files.read("new/deep/file").unwrap(), b"x");
        for n in 0..MOST_OPEN {
            place.begin(&format!("/f{n}"), 5).unwrap();
        }
        assert!(matches!(place.begin("/more", 5), Err(Error::Conflict(_))));
    }

    #[test]
    fn a_stopped_or_forgotten_upload_leaves_nothing() {
        let place = place();
        let id = place.begin("/a", 5).unwrap();
        place.put(id, 0, b"12").unwrap();
        Upload::open(&place.files, &place.notes, id)
            .unwrap()
            .drop_it();
        assert_eq!(place.hidden(), 0);
        assert!(place.put(id, 2, b"3").is_err());

        let id = place.begin("/b", 5).unwrap();
        place.put(id, 0, b"12").unwrap();
        let gone = |now| expire(&place.store, &place.files, place.server, now);
        assert_eq!(gone(200 + KEEP_SECS), 0);
        assert_eq!(gone(201 + KEEP_SECS), 1);
        assert_eq!(place.hidden(), 0);
        assert!(!place.files.root().join("b").exists());
    }

    #[test]
    fn two_parts_at_once_take_turns() {
        let busy = Busy::default();
        let id = Uuid::new_v4();
        let first = busy.turn(id).unwrap();
        assert!(busy.turn(id).is_err());
        assert!(busy.turn(Uuid::new_v4()).is_ok());
        drop(first);
        assert!(busy.turn(id).is_ok());
    }
}
