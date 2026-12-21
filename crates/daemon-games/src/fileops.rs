use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::files::VolumeFiles;
use crate::{Error, Result};

#[derive(Debug, Clone, Deserialize)]
pub struct Rename {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Chmod {
    pub file: String,
    pub mode: String,
}

fn plain_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(Error::Invalid(format!("bad file name {name:?}")));
    }
    Ok(())
}

fn join(root: &str, name: &str) -> String {
    format!(
        "{}/{}",
        root.trim_end_matches('/'),
        name.trim_start_matches('/')
    )
}

pub fn fresh(path: &Path) -> std::io::Result<std::fs::File> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    std::fs::File::create_new(path)
}

impl VolumeFiles {
    pub fn real(&self, requested: &str) -> Result<PathBuf> {
        let path = self.path(requested)?;
        let parent = path
            .parent()
            .ok_or_else(|| Error::Invalid("can't use the server's folder itself".into()))?;
        let real_parent = std::fs::canonicalize(parent)
            .map_err(|_| Error::Invalid(format!("{} does not exist", self.inside(parent))))?;
        if !real_parent.starts_with(self.root()) {
            return Err(Error::Invalid(format!(
                "{requested} is outside the server's files"
            )));
        }
        let name = path
            .file_name()
            .ok_or_else(|| Error::Invalid("bad path".into()))?;
        Ok(real_parent.join(name))
    }

    pub fn real_dir(&self, requested: &str) -> Result<PathBuf> {
        let path = self.path(requested)?;
        let real = std::fs::canonicalize(&path)
            .map_err(|_| Error::Invalid(format!("{requested} does not exist")))?;
        if !real.starts_with(self.root()) {
            return Err(Error::Invalid(format!(
                "{requested} is outside the server's files"
            )));
        }
        if !real.is_dir() {
            return Err(Error::Invalid(format!("{requested} isn't a folder")));
        }
        Ok(real)
    }

    pub fn real_new(&self, requested: &str) -> Result<PathBuf> {
        let path = self.path(requested)?;
        let mut existing = path.clone();
        let mut rest = Vec::new();
        while std::fs::symlink_metadata(&existing).is_err() {
            let Some(name) = existing.file_name() else {
                break;
            };
            rest.push(name.to_os_string());
            if !existing.pop() {
                break;
            }
        }
        if rest.is_empty() {
            return self.real(requested);
        }
        let mut real = std::fs::canonicalize(&existing)
            .map_err(|_| Error::Invalid(format!("{requested} is outside the server's files")))?;
        if !real.starts_with(self.root()) {
            return Err(Error::Invalid(format!(
                "{requested} is outside the server's files"
            )));
        }
        for name in rest.into_iter().rev() {
            real.push(name);
        }
        Ok(real)
    }

    pub fn inside(&self, path: &Path) -> String {
        let rel = path.strip_prefix(self.root()).unwrap_or(Path::new(""));
        format!("/{}", rel.display())
    }

    pub fn rename(&self, root: &str, moves: &[Rename]) -> Result<usize> {
        self.writable()?;
        let mut done = 0;
        for item in moves {
            let from = self.real(&join(root, &item.from))?;
            let to = self.real_new(&join(root, &item.to))?;
            if from == self.root() || to == self.root() {
                return Err(Error::Invalid("can't move the server's folder".into()));
            }
            if std::fs::symlink_metadata(&from).is_err() {
                return Err(Error::Invalid(format!(
                    "{} does not exist",
                    self.inside(&from)
                )));
            }
            if std::fs::symlink_metadata(&to).is_ok() {
                return Err(Error::Conflict(format!(
                    "{} already exists",
                    self.inside(&to)
                )));
            }
            if let Some(parent) = to.parent() {
                self.make_dirs(parent)?;
            }
            std::fs::rename(&from, &to)?;
            done += 1;
        }
        Ok(done)
    }

    pub fn copy(&self, location: &str) -> Result<String> {
        self.writable()?;
        let from = self.real(location)?;
        let meta = std::fs::symlink_metadata(&from)
            .map_err(|_| Error::Invalid(format!("{location} does not exist")))?;
        if !meta.is_file() && !meta.is_dir() {
            return Err(Error::Invalid(format!(
                "{location} isn't a file or a folder"
            )));
        }
        let name = from
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (stem, ext) = match name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && meta.is_file() => {
                (stem.to_string(), format!(".{ext}"))
            }
            _ => (name.clone(), String::new()),
        };
        let parent = from.parent().unwrap_or(self.root()).to_path_buf();
        let mut n = 0;
        let target = loop {
            let candidate = match n {
                0 => format!("{stem} copy{ext}"),
                n => format!("{stem} copy {n}{ext}"),
            };
            let path = parent.join(&candidate);
            if std::fs::symlink_metadata(&path).is_err() {
                break path;
            }
            n += 1;
            if n > 50 {
                return Err(Error::Conflict("too many copies already".into()));
            }
        };
        let size = crate::trash::size_of(&from);
        self.grow(size)?;
        if let Err(e) = self.copy_tree(&from, &target) {
            let _ = match meta.is_dir() {
                true => std::fs::remove_dir_all(&target),
                false => std::fs::remove_file(&target),
            };
            self.shrink(size);
            return Err(e);
        }
        Ok(self.inside(&target))
    }

    fn copy_tree(&self, from: &Path, to: &Path) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let within = |path: &Path| {
            path.strip_prefix(self.root())
                .map(Path::to_path_buf)
                .map_err(|_| Error::Invalid("bad path".into()))
        };
        let mut todo = vec![(from.to_path_buf(), to.to_path_buf())];
        while let Some((from, to)) = todo.pop() {
            if self.denied(&from) {
                continue;
            }
            self.writable()?;
            let meta = std::fs::symlink_metadata(&from)?;
            let mode = meta.permissions().mode() & 0o777;
            let made = within(&to)?;
            if meta.is_dir() {
                crate::within::make_dir(self.root(), &made, mode | 0o700)?;
                for entry in std::fs::read_dir(&from)? {
                    let entry = entry?;
                    todo.push((entry.path(), to.join(entry.file_name())));
                }
            } else if meta.file_type().is_symlink() {
                crate::within::link(self.root(), &made, &std::fs::read_link(&from)?)?;
            } else if meta.is_file() {
                let mut source = crate::within::read(self.root(), &within(&from)?)?;
                if !source.metadata()?.is_file() {
                    continue;
                }
                let mut copy = crate::within::create(self.root(), &made, mode | 0o600)?;
                std::io::copy(&mut source, &mut copy)?;
            } else {
                continue;
            }
            self.hand_over(&to);
        }
        Ok(())
    }

    pub fn delete_all(&self, root: &str, names: &[String]) -> Result<usize> {
        self.writable()?;
        let mut done = 0;
        for name in names {
            plain_name(name)?;
            let path = self.real(&join(root, name))?;
            let bytes = match self.room() {
                Some(_) => crate::trash::size_of(&path),
                None => 0,
            };
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(&path)?,
                Ok(_) => std::fs::remove_file(&path)?,
                Err(_) => {
                    return Err(Error::Invalid(format!(
                        "{} does not exist",
                        self.inside(&path)
                    )));
                }
            }
            self.shrink(bytes);
            done += 1;
        }
        Ok(done)
    }

    pub fn chmod(&self, root: &str, changes: &[Chmod]) -> Result<usize> {
        use std::os::unix::fs::PermissionsExt;

        self.writable()?;
        let mut done = 0;
        for change in changes {
            let mode = u32::from_str_radix(change.mode.trim(), 8)
                .ok()
                .filter(|m| *m <= 0o777)
                .ok_or_else(|| Error::Invalid(format!("bad mode {:?}", change.mode)))?;
            let path = self.real(&join(root, &change.file))?;
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|_| Error::Invalid(format!("{} does not exist", self.inside(&path))))?;
            if meta.file_type().is_symlink() {
                return Err(Error::Invalid(format!("{} is a link", self.inside(&path))));
            }
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            done += 1;
        }
        Ok(done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn volume() -> (tempfile::TempDir, VolumeFiles) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap().join("vol");
        std::fs::create_dir_all(root.join("plugins/a")).unwrap();
        std::fs::write(root.join("server.jar"), b"jar").unwrap();
        std::fs::write(root.join("plugins/a/x.yml"), b"x").unwrap();
        (dir, VolumeFiles::new(root))
    }

    #[test]
    fn renames_and_moves_into_new_folders() {
        let (_dir, files) = volume();
        let moves = vec![Rename {
            from: "server.jar".into(),
            to: "old/server.jar".into(),
        }];
        assert_eq!(files.rename("/", &moves).unwrap(), 1);
        assert!(files.root().join("old/server.jar").exists());
        let back = vec![Rename {
            from: "old/server.jar".into(),
            to: "plugins".into(),
        }];
        assert!(matches!(files.rename("/", &back), Err(Error::Conflict(_))));
    }

    #[test]
    fn copies_next_to_the_original() {
        let (_dir, files) = volume();
        assert_eq!(files.copy("/server.jar").unwrap(), "/server copy.jar");
        assert_eq!(files.copy("/server.jar").unwrap(), "/server copy 1.jar");
        assert!(files.copy("/").is_err());
        assert!(files.copy("/missing").is_err());
    }

    #[test]
    fn copies_a_folder_with_everything_in_it() {
        let (dir, files) = volume();
        std::fs::write(dir.path().join("secret"), b"s").unwrap();
        std::fs::create_dir_all(files.root().join("plugins/my.pack/empty")).unwrap();
        std::fs::write(files.root().join("plugins/keys.yml"), b"locked").unwrap();
        std::os::unix::fs::symlink("a/x.yml", files.root().join("plugins/link")).unwrap();
        let files = files.with_denylist(&["keys.yml".into()]);
        assert_eq!(files.copy("/plugins").unwrap(), "/plugins copy");
        let made = files.root().join("plugins copy");
        assert_eq!(std::fs::read(made.join("a/x.yml")).unwrap(), b"x");
        assert_eq!(
            std::fs::read_link(made.join("link")).unwrap(),
            Path::new("a/x.yml")
        );
        assert!(made.join("my.pack/empty").is_dir());
        assert!(!made.join("keys.yml").exists());
        assert_eq!(
            files.copy("/plugins/my.pack").unwrap(),
            "/plugins/my.pack copy"
        );
        assert!(!dir.path().join("vol copy").exists());
    }

    #[test]
    fn a_folder_that_does_not_fit_is_not_half_copied() {
        let (dir, files) = volume();
        let gate = std::sync::Arc::new(crate::quota::Gate::default());
        gate.set_limit(1000);
        gate.measured(900, 0, 1, std::time::Duration::ZERO);
        std::fs::write(files.root().join("plugins/big"), vec![0; 500]).unwrap();
        let files = files.with_room(crate::quota::Room {
            gate: std::sync::Arc::clone(&gate),
            trash: crate::trash::Trash::new(dir.path().join("trash")),
            volume: dir.path().to_path_buf(),
        });
        assert!(matches!(files.copy("/plugins"), Err(Error::Full(_))));
        assert!(!files.root().join("plugins copy").exists());
        assert_eq!(gate.usage().used_bytes, 900);
    }

    #[test]
    fn a_fresh_file_takes_the_place_of_a_link() {
        let (dir, files) = volume();
        let elsewhere = dir.path().join("elsewhere");
        let name = files.root().join(".a.upload");
        std::os::unix::fs::symlink(&elsewhere, &name).unwrap();
        fresh(&name).unwrap();
        assert!(!elsewhere.exists());
        assert!(std::fs::symlink_metadata(&name).unwrap().is_file());
        std::fs::write(&name, b"old").unwrap();
        assert_eq!(fresh(&name).unwrap().metadata().unwrap().len(), 0);
    }

    #[test]
    fn deletes_folders_with_everything_in_them() {
        let (_dir, files) = volume();
        assert_eq!(files.delete_all("/", &["plugins".into()]).unwrap(), 1);
        assert!(!files.root().join("plugins").exists());
        assert!(files.delete_all("/", &["../vol".into()]).is_err());
    }

    #[test]
    fn changes_modes() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, files) = volume();
        let changes = vec![Chmod {
            file: "server.jar".into(),
            mode: "750".into(),
        }];
        files.chmod("/", &changes).unwrap();
        let mode = std::fs::metadata(files.root().join("server.jar"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o750);
        let bad = vec![Chmod {
            file: "server.jar".into(),
            mode: "9999".into(),
        }];
        assert!(files.chmod("/", &bad).is_err());
    }

    #[test]
    fn nothing_leaves_the_volume() {
        let (dir, files) = volume();
        std::fs::write(dir.path().join("secret"), b"s").unwrap();
        std::os::unix::fs::symlink(dir.path(), files.root().join("up")).unwrap();
        let out = vec![Rename {
            from: "server.jar".into(),
            to: "../server.jar".into(),
        }];
        assert!(files.rename("/", &out).is_err());
        let through_link = vec![Rename {
            from: "up/secret".into(),
            to: "stolen".into(),
        }];
        assert!(files.rename("/", &through_link).is_err());
        assert!(files.copy("up/secret").is_err());
        assert!(files.delete_all("up", &["secret".into()]).is_err());
        assert!(dir.path().join("secret").exists());
    }
}
