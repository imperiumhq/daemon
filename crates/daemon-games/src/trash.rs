use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::files::VolumeFiles;
use crate::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Trashed {
    pub id: String,
    pub path: String,
    pub deleted_at: u64,
    pub bytes: u64,
    pub directory: bool,
}

#[derive(Debug, Clone)]
pub struct Trash {
    dir: PathBuf,
}

pub fn size_of(path: &Path) -> u64 {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::read_dir(path)
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok())
                    .map(|e| size_of(&e.path()))
                    .sum()
            })
            .unwrap_or(0),
        Ok(meta) => meta.len(),
        Err(_) => 0,
    }
}

impl Trash {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Trash { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn meta(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn item(&self, id: &str) -> PathBuf {
        self.dir.join(id)
    }

    fn checked(id: &str) -> Result<()> {
        Uuid::parse_str(id)
            .map(|_| ())
            .map_err(|_| Error::Invalid(format!("no trashed file {id}")))
    }

    pub fn put(&self, files: &VolumeFiles, root: &str, names: &[String]) -> Result<Vec<Trashed>> {
        files.writable()?;
        std::fs::create_dir_all(&self.dir)?;
        let mut out = Vec::new();
        for name in names {
            if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                return Err(Error::Invalid(format!("bad file name {name:?}")));
            }
            let path = files.real(&format!("{}/{name}", root.trim_end_matches('/')))?;
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|_| Error::Invalid(format!("{} does not exist", files.inside(&path))))?;
            let id = Uuid::new_v4().to_string();
            let entry = Trashed {
                id: id.clone(),
                path: files.inside(&path),
                deleted_at: crate::crash::now(),
                bytes: size_of(&path),
                directory: meta.is_dir(),
            };
            move_path(&path, &self.item(&id))?;
            std::fs::write(self.meta(&id), serde_json::to_vec(&entry)?)?;
            if let Some(room) = files.room() {
                room.gate.trashed(entry.bytes);
            }
            out.push(entry);
        }
        Ok(out)
    }

    #[allow(clippy::unnecessary_cast)]
    pub fn has_room(&self, spare: u64) -> bool {
        if std::fs::create_dir_all(&self.dir).is_err() {
            return false;
        }
        nix::sys::statvfs::statvfs(&self.dir).is_ok_and(|s| {
            (s.blocks_available() as u64).saturating_mul(s.fragment_size() as u64) >= spare
        })
    }

    pub fn list(&self) -> Vec<Trashed> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut all: Vec<Trashed> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| std::fs::read(e.path()).ok())
            .filter_map(|bytes| serde_json::from_slice(&bytes).ok())
            .collect();
        all.sort_by_key(|t| std::cmp::Reverse(t.deleted_at));
        all
    }

    pub fn bytes(&self) -> u64 {
        self.list().iter().map(|t| t.bytes).sum()
    }

    pub fn restore(&self, files: &VolumeFiles, id: &str) -> Result<String> {
        Self::checked(id)?;
        files.writable()?;
        let entry: Trashed = std::fs::read(self.meta(id))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(|| Error::Invalid(format!("no trashed file {id}")))?;
        let target = files.real_new(&entry.path)?;
        if std::fs::symlink_metadata(&target).is_ok() {
            return Err(Error::Conflict(format!("{} is back already", entry.path)));
        }
        if let Some(parent) = target.parent() {
            files.make_dirs(parent)?;
        }
        move_path(&self.item(id), &target)?;
        std::fs::remove_file(self.meta(id))?;
        if let Some(room) = files.room() {
            room.gate.untrashed(entry.bytes);
        }
        Ok(entry.path)
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        Self::checked(id)?;
        let item = self.item(id);
        match std::fs::symlink_metadata(&item) {
            Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(&item)?,
            Ok(_) => std::fs::remove_file(&item)?,
            Err(_) => return Err(Error::Invalid(format!("no trashed file {id}"))),
        }
        let _ = std::fs::remove_file(self.meta(id));
        Ok(())
    }

    pub fn free(&self, bytes: u64) -> u64 {
        let mut freed = 0;
        for entry in self.list().iter().rev() {
            if freed >= bytes {
                break;
            }
            if self.delete(&entry.id).is_ok() {
                freed += entry.bytes;
            }
        }
        freed
    }

    pub fn expire(&self, before: u64) -> u64 {
        let old = |t: &&Trashed| t.deleted_at < before;
        let mut freed = 0;
        for entry in self.list().iter().filter(old) {
            if self.delete(&entry.id).is_ok() {
                freed += entry.bytes;
            }
        }
        freed
    }

    pub fn empty(&self) -> Result<usize> {
        let all = self.list();
        for entry in &all {
            self.delete(&entry.id)?;
        }
        Ok(all.len())
    }
}

fn move_path(from: &Path, to: &Path) -> Result<()> {
    match std::fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(18) => {
            copy_all(from, to)?;
            if std::fs::symlink_metadata(from)?.is_dir() {
                std::fs::remove_dir_all(from)?;
            } else {
                std::fs::remove_file(from)?;
            }
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn copy_all(from: &Path, to: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::symlink_metadata(from)?;
    if meta.is_dir() {
        std::fs::create_dir_all(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            copy_all(&entry.path(), &to.join(entry.file_name()))?;
        }
    } else if meta.file_type().is_symlink() {
        std::os::unix::fs::symlink(std::fs::read_link(from)?, to)?;
    } else {
        std::fs::copy(from, to)?;
    }
    if crate::owner::running_as_root() {
        std::os::unix::fs::lchown(to, Some(meta.uid()), Some(meta.gid()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_is_measured_on_the_disk_that_holds_the_trash() {
        let dir = tempfile::tempdir().unwrap();
        let trash = Trash::new(dir.path().join("trash"));
        assert!(trash.has_room(0));
        assert!(!trash.has_room(u64::MAX));
    }

    #[test]
    fn the_oldest_goes_first() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let root = base.join("vol");
        std::fs::create_dir_all(&root).unwrap();
        let files = VolumeFiles::new(root.clone());
        let trash = Trash::new(base.join("trash"));
        for (n, name) in ["a", "b", "c"].into_iter().enumerate() {
            std::fs::write(root.join(name), vec![0u8; 10]).unwrap();
            let mut put = trash.put(&files, "/", &[name.into()]).unwrap().remove(0);
            put.deleted_at = 100 + n as u64;
            std::fs::write(trash.meta(&put.id), serde_json::to_vec(&put).unwrap()).unwrap();
        }
        assert_eq!(trash.expire(101), 10);
        assert_eq!(trash.free(5), 10);
        let left: Vec<String> = trash.list().into_iter().map(|t| t.path).collect();
        assert_eq!(left, ["/c"]);
        assert_eq!(trash.free(500), 10);
    }

    #[test]
    fn deleted_files_can_come_back() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let root = base.join("vol");
        std::fs::create_dir_all(root.join("world")).unwrap();
        std::fs::write(root.join("world/level.dat"), b"level").unwrap();
        std::fs::write(root.join("ops.json"), b"[]").unwrap();
        let files = VolumeFiles::new(root.clone());
        let trash = Trash::new(base.join("trash"));

        let put = trash
            .put(&files, "/", &["world".into(), "ops.json".into()])
            .unwrap();
        assert_eq!(put.len(), 2);
        assert!(!root.join("world").exists());
        assert_eq!(trash.bytes(), 7);
        assert_eq!(trash.list().len(), 2);

        let world = put.iter().find(|t| t.directory).unwrap();
        assert_eq!(trash.restore(&files, &world.id).unwrap(), "/world");
        assert_eq!(
            std::fs::read(root.join("world/level.dat")).unwrap(),
            b"level"
        );

        assert_eq!(trash.empty().unwrap(), 1);
        assert!(trash.list().is_empty());
        assert!(trash.restore(&files, "../../etc").is_err());
    }
}
