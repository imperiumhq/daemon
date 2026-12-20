use std::path::{Path, PathBuf};

use daemon_capability::PermittedRoots;
use daemon_files::{Entry, FileError, Files};

use crate::{Error, Result};

pub struct VolumeFiles {
    root: PathBuf,
    files: Files,
}

impl VolumeFiles {
    pub fn new(volume: PathBuf) -> Self {
        let files = Files::new(PermittedRoots::new([volume.clone()]));
        VolumeFiles {
            root: volume,
            files,
        }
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

    pub fn write(&self, file: &str, content: &[u8]) -> Result<()> {
        let path = self.path(file)?;
        if path == self.root {
            return Err(Error::Invalid(
                "can't write over the server's folder".into(),
            ));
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
    fn writes_reads_and_lists_inside_the_volume() {
        let (_dir, files) = volume();
        files.create_directory("/", "plugins").unwrap();
        files.write("/server.properties", b"motd=hi\n").unwrap();
        files.write("plugins/a.yml", b"a: 1").unwrap();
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
