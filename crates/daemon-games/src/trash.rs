use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::files::VolumeFiles;
use crate::within::{self, Spot};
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

    fn item(&self, id: &str) -> std::io::Result<Spot> {
        within::spot(&self.dir, Path::new(id))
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
            files.writable()?;
            if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                return Err(Error::Invalid(format!("bad file name {name:?}")));
            }
            let path = files.real(&format!("{}/{name}", root.trim_end_matches('/')))?;
            let spot = files.at(&path)?;
            let stat = spot
                .stat()
                .map_err(|_| Error::Invalid(format!("{} does not exist", files.inside(&path))))?;
            let id = Uuid::new_v4().to_string();
            let counted = spot.sum(crate::quota::given_back);
            let entry = Trashed {
                id: id.clone(),
                path: files.inside(&path),
                deleted_at: crate::crash::now(),
                bytes: spot.sum(crate::quota::weight),
                directory: stat.is_dir(),
            };
            std::fs::write(self.meta(&id), serde_json::to_vec(&entry)?)?;
            let item = self.item(&id)?;
            if let Err(e) = move_to(&spot, &item) {
                if !item.exists() {
                    let _ = std::fs::remove_file(self.meta(&id));
                }
                return Err(e.into());
            }
            if let Some(room) = files.room() {
                room.gate.add(entry.bytes.saturating_sub(counted));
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
        if files.there(&target) {
            return Err(Error::Conflict(format!("{} is back already", entry.path)));
        }
        if let Some(parent) = target.parent() {
            files.make_dirs(parent)?;
        }
        move_to(&self.item(id)?, &files.at(&target)?)?;
        std::fs::remove_file(self.meta(id))?;
        if let Some(room) = files.room() {
            room.gate.untrashed(entry.bytes);
        }
        Ok(entry.path)
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        Self::checked(id)?;
        if !self.meta(id).exists() {
            return Err(Error::Invalid(format!("no trashed file {id}")));
        }
        self.item(id)?.remove_all()?;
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

fn move_to(from: &Spot, to: &Spot) -> std::io::Result<()> {
    match from.rename(to) {
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {}
        done => return done,
    }
    copy_then_remove(from, to)
}

fn copy_then_remove(from: &Spot, to: &Spot) -> std::io::Result<()> {
    if let Err(e) = from.copy_to(to, crate::owner::running_as_root()) {
        let _ = to.remove_all();
        return Err(e);
    }
    from.remove_all()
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
    fn a_trash_on_another_disk_gets_a_copy() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(base.join("vol/world/deep")).unwrap();
        std::fs::create_dir_all(base.join("other")).unwrap();
        std::fs::write(base.join("secret"), b"s").unwrap();
        std::fs::write(base.join("vol/world/deep/run.sh"), b"go").unwrap();
        let mode = std::fs::Permissions::from_mode(0o750);
        std::fs::set_permissions(base.join("vol/world/deep/run.sh"), mode).unwrap();
        std::os::unix::fs::symlink(base.join("secret"), base.join("vol/world/link")).unwrap();
        let from = within::spot(&base, Path::new("vol/world")).unwrap();
        let to = within::spot(&base, Path::new("other/world")).unwrap();
        copy_then_remove(&from, &to).unwrap();
        assert!(!base.join("vol/world").exists());
        let run = base.join("other/world/deep/run.sh");
        assert_eq!(std::fs::read(&run).unwrap(), b"go");
        let mode = std::fs::metadata(&run).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o750);
        let link = std::fs::read_link(base.join("other/world/link")).unwrap();
        assert_eq!(link, base.join("secret"));
        assert_eq!(std::fs::read(base.join("secret")).unwrap(), b"s");
    }

    #[test]
    fn a_note_without_its_files_can_be_removed() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap().join("vol");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a"), b"a").unwrap();
        let trash = Trash::new(dir.path().join("trash"));
        let files = VolumeFiles::new(root);
        let put = trash.put(&files, "/", &["a".into()]).unwrap();
        std::fs::remove_file(trash.dir().join(&put[0].id)).unwrap();
        trash.delete(&put[0].id).unwrap();
        assert!(trash.list().is_empty());
        assert!(trash.delete(&put[0].id).is_err());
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
        assert_eq!(trash.expire(101), 4096);
        assert_eq!(trash.free(5), 4096);
        let left: Vec<String> = trash.list().into_iter().map(|t| t.path).collect();
        assert_eq!(left, ["/c"]);
        assert_eq!(trash.free(500), 4096);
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
        assert_eq!(trash.bytes(), 3 * 4096);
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
