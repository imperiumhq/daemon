use std::path::{Path, PathBuf};

use daemon_capability::PermittedRoots;
use daemon_files::{Entry, FileError, Files};

use crate::{Error, Result};

pub struct VolumeFiles {
    root: PathBuf,
    files: Files,
    deny: Option<ignore::gitignore::Gitignore>,
}

impl VolumeFiles {
    pub fn new(volume: PathBuf) -> Self {
        let files = Files::new(PermittedRoots::new([volume.clone()]));
        VolumeFiles {
            root: volume,
            files,
            deny: None,
        }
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
        let path = self.path(dir)?;
        let mut entries = self.files.list(&path).map_err(|e| self.error(e))?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    pub fn read(&self, file: &str) -> Result<Vec<u8>> {
        let path = self.path(file)?;
        self.files.read(&path).map_err(|e| self.error(e))
    }

    pub fn read_range(&self, file: &str, offset: u64, length: u64) -> Result<(u64, Vec<u8>)> {
        let path = self.path(file)?;
        self.files
            .read_range(&path, offset, length)
            .map_err(|e| self.error(e))
    }

    pub fn write(&self, file: &str, content: &[u8]) -> Result<()> {
        let path = self.path(file)?;
        if path == self.root {
            return Err(Error::Invalid(
                "can't write over the server's folder".into(),
            ));
        }
        if let Some(parent) = path.parent()
            && parent != self.root
            && std::fs::symlink_metadata(parent).is_err()
        {
            let shown = self.shown(parent);
            let real = self.real_new(&shown)?;
            std::fs::create_dir_all(real)?;
        }
        let copy = self
            .files
            .write(&path, content, None)
            .map_err(|e| self.error(e))?;
        if let Some(copy) = copy {
            let _ = std::fs::remove_file(copy);
        }
        Ok(())
    }

    pub fn delete(&self, root: &str, names: &[String]) -> Result<()> {
        for name in names {
            if name.contains('/') || name == ".." || name == "." || name.is_empty() {
                return Err(Error::Invalid(format!("bad file name {name:?}")));
            }
            let path = self.path(&format!("{}/{name}", root.trim_end_matches('/')))?;
            self.files.delete(&path).map_err(|e| self.error(e))?;
        }
        Ok(())
    }

    pub fn create_directory(&self, parent: &str, name: &str) -> Result<()> {
        if name.contains('/') || name == ".." || name == "." || name.is_empty() {
            return Err(Error::Invalid(format!("bad folder name {name:?}")));
        }
        let parent = self.path(parent)?;
        let real = self
            .files
            .resolve(&parent.join(name))
            .map_err(|e| self.error(e))?;
        std::fs::create_dir(&real)?;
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
    fn errors_show_paths_inside_the_server() {
        let (_dir, files) = volume();
        let e = files.read("/missing.txt").unwrap_err().to_string();
        assert_eq!(e, "/missing.txt does not exist");
    }
}
