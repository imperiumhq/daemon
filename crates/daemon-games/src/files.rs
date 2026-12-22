use std::path::{Path, PathBuf};

use daemon_capability::PermittedRoots;
use daemon_files::{Entry, FileError, Files};

use crate::within::{self, Last, Spot};
use crate::{Error, Result};

pub struct VolumeFiles {
    root: PathBuf,
    files: Files,
    deny: Option<ignore::gitignore::Gitignore>,
    room: Option<crate::quota::Room>,
}

impl VolumeFiles {
    pub fn new(volume: PathBuf) -> Self {
        let files = Files::new(PermittedRoots::new([volume.clone()]));
        VolumeFiles {
            root: volume,
            files,
            deny: None,
            room: None,
        }
    }

    pub fn with_room(mut self, room: crate::quota::Room) -> Self {
        self.room = Some(room);
        self
    }

    pub fn room(&self) -> Option<&crate::quota::Room> {
        self.room.as_ref()
    }

    pub fn suspended(&self) -> bool {
        self.room.as_ref().is_some_and(|r| r.gate.suspended())
    }

    pub fn grow(&self, bytes: u64) -> Result<()> {
        match &self.room {
            Some(room) => room.take(bytes),
            None => Ok(()),
        }
    }

    pub fn shrink(&self, bytes: u64) {
        if let Some(room) = &self.room {
            room.give(bytes);
        }
    }

    pub fn writable(&self) -> Result<()> {
        match &self.room {
            Some(room) => room.writable(),
            None => Ok(()),
        }
    }

    pub fn hand_over(&self, path: &Path) {
        crate::owner::hand_over(&self.root, path);
    }

    pub fn make_dirs(&self, dir: &Path) -> Result<()> {
        Ok(crate::owner::make_dirs(&self.root, dir)?)
    }

    pub fn with_denylist(mut self, patterns: &[String]) -> Self {
        let mut builder = ignore::gitignore::GitignoreBuilder::new(&self.root);
        let mut any = false;
        for pattern in patterns {
            let pattern = pattern.trim();
            if !pattern.is_empty() && builder.add_line(None, pattern).is_ok() {
                any = true;
            }
        }
        if any {
            self.deny = builder.build().ok();
        }
        self
    }

    pub fn at(&self, real: &Path) -> std::io::Result<Spot> {
        let inside = real
            .strip_prefix(&self.root)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        within::spot(&self.root, inside)
    }

    pub fn folder(&self, real: &Path) -> std::io::Result<daemon_core::safefs::Dir> {
        let inside = real
            .strip_prefix(&self.root)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        within::folder(&self.root, inside)
    }

    pub fn there(&self, real: &Path) -> bool {
        self.at(real).is_ok_and(|spot| spot.exists())
    }

    pub fn find(&self, requested: &str, last: Last) -> Result<PathBuf> {
        let path = self.path(requested)?;
        let asked = path.strip_prefix(&self.root).unwrap_or(Path::new(""));
        let inside = within::resolve(&self.root, asked, last).map_err(|e| {
            Error::Invalid(match e.kind() {
                std::io::ErrorKind::PermissionDenied => {
                    format!("{requested} is outside the server's files")
                }
                _ => format!("{requested} does not exist"),
            })
        })?;
        let real = match inside.as_os_str().is_empty() {
            true => self.root.clone(),
            false => self.root.join(inside),
        };
        if self.denied(&real) {
            return Err(Error::Invalid(format!(
                "{requested} is locked on this server"
            )));
        }
        Ok(real)
    }

    pub fn denied(&self, path: &Path) -> bool {
        let Some(deny) = &self.deny else {
            return false;
        };
        if path == self.root {
            return false;
        }
        deny.matched_path_or_any_parents(path, path.is_dir())
            .is_ignore()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn path(&self, requested: &str) -> Result<PathBuf> {
        if requested.contains('\0') {
            return Err(Error::Invalid("bad path".into()));
        }
        if requested.len() > within::LONGEST_PATH {
            return Err(Error::Invalid("that path is too long".into()));
        }
        let joined = self.root.join(requested.trim_start_matches('/'));
        let normalized = daemon_capability::roots::normalize(&joined);
        if !normalized.starts_with(&self.root) {
            return Err(Error::Invalid(format!(
                "{requested} is outside the server's files"
            )));
        }
        if self.denied(&normalized) {
            return Err(Error::Invalid(format!(
                "{requested} is locked on this server"
            )));
        }
        Ok(normalized)
    }

    fn shown(&self, path: &Path) -> String {
        let rel = path.strip_prefix(&self.root).unwrap_or(Path::new(""));
        format!("/{}", rel.display())
    }

    fn error(&self, e: FileError) -> Error {
        match e {
            FileError::NotFound(p) => Error::Invalid(format!("{} does not exist", self.shown(&p))),
            FileError::OutsideRoots(p) | FileError::SymlinkEscape(p) => {
                Error::Invalid(format!("{} is outside the server's files", self.shown(&p)))
            }
            FileError::DiskFull { .. } => Error::Full("this node's disk is full".into()),
            FileError::IsDirectory(p) => {
                Error::Invalid(format!("{} is a directory", self.shown(&p)))
            }
            FileError::TooLarge { path, limit, .. } => Error::Invalid(format!(
                "{} is over the {limit} byte limit",
                self.shown(&path)
            )),
            other => Error::Invalid(
                other
                    .to_string()
                    .replace(&self.root.display().to_string(), ""),
            ),
        }
    }

    pub fn list(&self, dir: &str) -> Result<Vec<Entry>> {
        let path = self.find(dir, Last::Follow)?;
        let mut entries = self.files.list(&path).map_err(|e| self.error(e))?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    pub fn read(&self, file: &str) -> Result<Vec<u8>> {
        let path = self.find(file, Last::Follow)?;
        self.files.read(&path).map_err(|e| self.error(e))
    }

    pub fn read_range(&self, file: &str, offset: u64, length: u64) -> Result<(u64, Vec<u8>)> {
        let path = self.find(file, Last::Follow)?;
        self.files
            .read_range(&path, offset, length)
            .map_err(|e| self.error(e))
    }

    pub fn write(&self, file: &str, content: &[u8]) -> Result<()> {
        let path = self.find(file, Last::Follow)?;
        if path == self.root {
            return Err(Error::Invalid(
                "can't write over the server's folder".into(),
            ));
        }
        if let Some(parent) = path.parent() {
            self.make_dirs(parent)?;
        }
        let spot = self.at(&path)?;
        let before = spot.bytes();
        let size = content.len() as u64;
        self.grow(size.saturating_sub(before))?;
        let written = self
            .files
            .write(&path, content, None)
            .map_err(|e| self.error(e));
        if written.is_err() {
            self.shrink(size.saturating_sub(before));
        }
        if let Some(copy) = written? {
            let _ = self.at(&copy).and_then(|copy| copy.remove_file());
        }
        self.shrink(before.saturating_sub(size));
        self.hand_over(&path);
        Ok(())
    }

    pub fn delete(&self, root: &str, names: &[String]) -> Result<()> {
        self.writable()?;
        for name in names {
            if name.contains('/') || name == ".." || name == "." || name.is_empty() {
                return Err(Error::Invalid(format!("bad file name {name:?}")));
            }
            let path = self.real(&format!("{}/{name}", root.trim_end_matches('/')))?;
            self.files.delete(&path).map_err(|e| self.error(e))?;
        }
        Ok(())
    }

    pub fn create_directory(&self, parent: &str, name: &str) -> Result<()> {
        if name.contains('/') || name == ".." || name == "." || name.is_empty() {
            return Err(Error::Invalid(format!("bad folder name {name:?}")));
        }
        let real = self.real(&format!("{}/{name}", parent.trim_end_matches('/')))?;
        self.writable()?;
        self.at(&real)?.make_dir(0o755)?;
        self.hand_over(&real);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn volume() -> (tempfile::TempDir, VolumeFiles) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap().join("vol");
        std::fs::create_dir_all(&root).unwrap();
        (dir, VolumeFiles::new(root))
    }

    #[test]
    fn denylisted_files_are_locked() {
        let (_dir, files) = volume();
        let files = VolumeFiles::new(files.root().to_path_buf())
            .with_denylist(&["server.jar".into(), "config/*.secret".into()]);
        files.write("server.jar", b"x").unwrap_err();
        files.write("config/a.secret", b"x").unwrap_err();
        files.write("config/a.yml", b"x").unwrap();
        assert!(files.read("/config/a.yml").is_ok());
        assert_eq!(
            files.read_range("/config/a.yml", 0, 9).unwrap(),
            (1, b"x".to_vec())
        );
        assert!(files.read_range("/server.jar", 0, 1).is_err());
        assert!(files.list("/").is_ok());
        let open = VolumeFiles::new(files.root().to_path_buf()).with_denylist(&[]);
        open.write("server.jar", b"x").unwrap();
    }

    #[test]
    fn writes_reads_and_lists_inside_the_volume() {
        let (_dir, files) = volume();
        files.create_directory("/", "plugins").unwrap();
        files.write("/server.properties", b"motd=hi\n").unwrap();
        files.write("plugins/a.yml", b"a: 1").unwrap();
        files.write("config/deep/b.yml", b"b: 1").unwrap();
        assert_eq!(files.read("config/deep/b.yml").unwrap(), b"b: 1");
        files.delete_all("/", &["config".into()]).unwrap();
        files.write("/server.properties", b"motd=hello\n").unwrap();

        assert_eq!(files.read("server.properties").unwrap(), b"motd=hello\n");
        let names: Vec<String> = files
            .list("/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, vec!["plugins", "server.properties"]);

        files.delete("/plugins", &["a.yml".into()]).unwrap();
        files.delete("/", &["plugins".into()]).unwrap();
        assert_eq!(files.list("/").unwrap().len(), 1);
    }

    #[test]
    fn never_leaves_the_volume() {
        let (dir, files) = volume();
        std::fs::write(dir.path().join("secret"), b"x").unwrap();

        assert!(files.read("../secret").is_err());
        assert!(files.read("/../../secret").is_err());
        assert!(files.write("../escape", b"x").is_err());
        assert!(files.delete("/", &["../secret".into()]).is_err());
        assert!(files.create_directory("/..", "out").is_err());
        assert!(dir.path().join("secret").exists());
        assert!(!dir.path().join("escape").exists());
    }

    #[test]
    fn symlinks_out_of_the_volume_are_refused() {
        let (dir, files) = volume();
        std::fs::write(dir.path().join("secret"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.path().join("secret"), dir.path().join("vol/link")).unwrap();
        std::os::unix::fs::symlink(dir.path(), dir.path().join("vol/up")).unwrap();

        assert!(files.read("link").is_err());
        assert!(files.read("up/secret").is_err());
        assert!(files.write("up/new", b"x").is_err());
        assert!(!dir.path().join("new").exists());
    }

    #[test]
    fn writes_are_held_to_the_disk_limit() {
        let (dir, files) = volume();
        let gate = std::sync::Arc::new(crate::quota::Gate::default());
        gate.set_limit(10);
        gate.measured(0, 0, 1, std::time::Duration::ZERO);
        let files = VolumeFiles::new(files.root().to_path_buf()).with_room(crate::quota::Room {
            gate: std::sync::Arc::clone(&gate),
            trash: crate::trash::Trash::new(dir.path().join("trash")),
            volume: files.root().to_path_buf(),
        });
        files.write("a", b"12345678").unwrap();
        assert!(matches!(files.write("b", b"123"), Err(Error::Full(_))));
        files.write("a", b"1234").unwrap();
        files.write("b", b"123456").unwrap();
        assert_eq!(gate.usage().used_bytes, 10);
        files.delete_all("/", &["a".into()]).unwrap();
        assert_eq!(gate.usage().used_bytes, 6);
        assert!(files.copy("/b").is_err());
        gate.set_held(true);
        assert!(files.delete_all("/", &["b".into()]).is_err());
        assert!(files.create_directory("/", "x").is_err());
        assert!(files.read("b").is_ok());
    }

    #[test]
    fn errors_show_paths_inside_the_server() {
        let (_dir, files) = volume();
        let e = files.read("/missing.txt").unwrap_err().to_string();
        assert_eq!(e, "/missing.txt does not exist");
    }
}
