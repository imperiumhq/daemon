use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::files::VolumeFiles;
use crate::within::{Last, Order, Spot, walk};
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
        let path = self.find(requested, Last::Keep)?;
        let Some(parent) = path.parent().filter(|_| path != self.root()) else {
            return Err(Error::Invalid(
                "can't use the server's folder itself".into(),
            ));
        };
        self.folder(parent)
            .map_err(|_| Error::Invalid(format!("{} does not exist", self.inside(parent))))?;
        Ok(path)
    }

    pub fn real_dir(&self, requested: &str) -> Result<PathBuf> {
        let real = self.find(requested, Last::Follow)?;
        if self.folder(&real).is_ok() {
            return Ok(real);
        }
        Err(Error::Invalid(match self.there(&real) {
            true => format!("{requested} isn't a folder"),
            false => format!("{requested} does not exist"),
        }))
    }

    pub fn real_new(&self, requested: &str) -> Result<PathBuf> {
        self.find(requested, Last::Keep)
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
            if !self.there(&from) {
                return Err(Error::Invalid(format!(
                    "{} does not exist",
                    self.inside(&from)
                )));
            }
            if self.there(&to) {
                return Err(Error::Conflict(format!(
                    "{} already exists",
                    self.inside(&to)
                )));
            }
            if let Some(parent) = to.parent() {
                self.make_dirs(parent)?;
            }
            self.at(&from)?.rename(&self.at(&to)?)?;
            done += 1;
        }
        Ok(done)
    }

    pub fn copy(&self, location: &str) -> Result<String> {
        self.writable()?;
        let from = self.real(location)?;
        let spot = self.at(&from)?;
        let stat = spot
            .stat()
            .map_err(|_| Error::Invalid(format!("{location} does not exist")))?;
        if !stat.is_file() && !stat.is_dir() {
            return Err(Error::Invalid(format!(
                "{location} isn't a file or a folder"
            )));
        }
        let name = spot.name.to_string_lossy().into_owned();
        let (stem, ext) = match name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && stat.is_file() => {
                (stem.to_string(), format!(".{ext}"))
            }
            _ => (name.clone(), String::new()),
        };
        let mut n = 0;
        let target = loop {
            let candidate = match n {
                0 => format!("{stem} copy{ext}"),
                n => format!("{stem} copy {n}{ext}"),
            };
            let target = spot.beside(candidate)?;
            if !target.exists() {
                break target;
            }
            n += 1;
            if n > 50 {
                return Err(Error::Conflict("too many copies already".into()));
            }
        };
        let size = spot.size();
        self.grow(size)?;
        if let Err(e) = self.copy_tree(&from, &spot, &target) {
            let _ = target.remove_all();
            self.shrink(size);
            return Err(e);
        }
        Ok(self.inside(&from.with_file_name(&target.name)))
    }

    fn copy_tree(&self, path: &Path, from: &Spot, to: &Spot) -> Result<()> {
        let owner = crate::owner::for_new(self.root());
        if self.denied(path) {
            return Ok(());
        }
        copy_one(from, to, owner)?;
        if !from.is_dir() {
            return Ok(());
        }
        let (source, into) = (from.folder()?, to.folder()?);
        let mut trouble = None;
        walk(&source, Order::Any, &mut |seen| {
            if self.denied(&path.join(seen.inside)) {
                return Ok(false);
            }
            if let Err(e) = self.writable() {
                trouble = Some(e);
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let one = Spot {
                dir: seen.dir.try_clone()?,
                name: seen.name.to_os_string(),
            };
            copy_one(&one, &Spot::below(&into, seen.inside)?, owner)?;
            Ok(true)
        })
        .map_err(|e| trouble.unwrap_or(Error::Io(e)))
    }

    pub fn delete_all(&self, root: &str, names: &[String]) -> Result<usize> {
        self.writable()?;
        let mut done = 0;
        for name in names {
            plain_name(name)?;
            let path = self.real(&join(root, name))?;
            let spot = self.at(&path)?;
            if !spot.exists() {
                return Err(Error::Invalid(format!(
                    "{} does not exist",
                    self.inside(&path)
                )));
            }
            let bytes = match self.room() {
                Some(_) => spot.size(),
                None => 0,
            };
            spot.remove_all()?;
            self.shrink(bytes);
            done += 1;
        }
        Ok(done)
    }

    pub fn chmod(&self, root: &str, changes: &[Chmod]) -> Result<usize> {
        self.writable()?;
        let mut done = 0;
        for change in changes {
            let mode = u32::from_str_radix(change.mode.trim(), 8)
                .ok()
                .filter(|m| *m <= 0o777)
                .ok_or_else(|| Error::Invalid(format!("bad mode {:?}", change.mode)))?;
            let path = self.real(&join(root, &change.file))?;
            let spot = self.at(&path)?;
            let stat = spot
                .stat()
                .map_err(|_| Error::Invalid(format!("{} does not exist", self.inside(&path))))?;
            if stat.is_symlink() {
                return Err(Error::Invalid(format!("{} is a link", self.inside(&path))));
            }
            spot.chmod(mode)?;
            done += 1;
        }
        Ok(done)
    }
}

fn copy_one(from: &Spot, to: &Spot, owner: Option<(u32, u32)>) -> std::io::Result<()> {
    from.copy_one(to)?;
    match owner {
        Some(owner) if to.exists() => to.chown(owner),
        _ => Ok(()),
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
    fn links_inside_the_server_lead_to_its_own_files() {
        let (_dir, files) = volume();
        let link = |to: &str, name: &str| {
            std::os::unix::fs::symlink(to, files.root().join(name)).unwrap();
        };
        link("plugins/a", "rel");
        link("/home/container/plugins/a", "game");
        link("plugins/a/new.yml", "later");
        for folder in ["rel", "game"] {
            assert_eq!(files.read(&format!("{folder}/x.yml")).unwrap(), b"x");
            assert_eq!(files.list(folder).unwrap().len(), 1);
        }
        files.write("later", b"now").unwrap();
        let there = files.root().join("plugins/a/new.yml");
        assert_eq!(std::fs::read(&there).unwrap(), b"now");
        assert_eq!(files.delete_all("/", &["rel".into()]).unwrap(), 1);
        assert_eq!(files.delete_all("/game", &["x.yml".into()]).unwrap(), 1);
        assert!(there.exists() && !files.root().join("plugins/a/x.yml").exists());
    }

    #[test]
    fn a_locked_file_is_locked_behind_a_link_too() {
        let (_dir, files) = volume();
        std::os::unix::fs::symlink("server.jar", files.root().join("other")).unwrap();
        let files = files.with_denylist(&["server.jar".into()]);
        assert!(files.read("other").is_err());
        assert!(files.write("other", b"x").is_err());
        assert!(files.list("/").is_ok());
    }

    #[test]
    fn a_path_that_was_looked_up_is_opened_without_links() {
        let (dir, files) = volume();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir(base.join("outside")).unwrap();
        std::fs::write(base.join("outside/x.yml"), b"host").unwrap();
        let path = files.real("plugins/a/x.yml").unwrap();
        std::fs::rename(files.root().join("plugins/a"), files.root().join("b")).unwrap();
        std::os::unix::fs::symlink(base.join("outside"), files.root().join("plugins/a")).unwrap();
        assert!(files.at(&path).is_err());
        assert!(files.folder(path.parent().unwrap()).is_err());
        assert!(files.make_dirs(path.parent().unwrap()).is_err());
        assert_eq!(std::fs::read(base.join("outside/x.yml")).unwrap(), b"host");
    }

    #[test]
    fn only_the_link_itself_is_moved_or_deleted() {
        let (dir, files) = volume();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, b"s").unwrap();
        std::os::unix::fs::symlink(&secret, files.root().join("link")).unwrap();
        let moves = vec![Rename {
            from: "link".into(),
            to: "moved".into(),
        }];
        files.rename("/", &moves).unwrap();
        let mode = Chmod {
            file: "moved".into(),
            mode: "777".into(),
        };
        assert!(files.chmod("/", &[mode]).is_err());
        assert!(files.copy("moved").is_err());
        files.delete_all("/", &["moved".into()]).unwrap();
        assert_eq!(std::fs::read(&secret).unwrap(), b"s");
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
