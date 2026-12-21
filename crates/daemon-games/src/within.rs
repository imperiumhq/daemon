use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata, Permissions};
use std::io::{Error, ErrorKind, Result};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use daemon_core::safefs::{Dir, Stat};
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, OpenHow, ResolveFlag, openat, openat2};
use nix::sys::stat::Mode;
use nix::unistd::linkat;

pub const HOME: &str = "/home/container";
const MOST_LINKS: usize = 40;
const DEEPEST: usize = 2048;

fn outside() -> Error {
    Error::new(
        ErrorKind::PermissionDenied,
        "it leads outside the server's files",
    )
}

fn too_deep() -> Error {
    Error::other("the folders are nested too deeply")
}

fn owned(fd: RawFd) -> OwnedFd {
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn below(top: &Dir, inside: &Path) -> Result<Dir> {
    if inside.as_os_str().is_empty() {
        return top.try_clone();
    }
    let how = OpenHow::new()
        .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC)
        .resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_SYMLINKS
                | ResolveFlag::RESOLVE_NO_MAGICLINKS,
        );
    match openat2(top.as_fd().as_raw_fd(), inside, how) {
        Ok(fd) => Ok(owned(fd).into()),
        Err(Errno::ENOSYS | Errno::EPERM | Errno::EAGAIN) => top.descend(inside),
        Err(e) => Err(e.into()),
    }
}

pub fn folder(root: &Path, inside: &Path) -> Result<Dir> {
    below(&Dir::open(root)?, inside)
}

pub fn about(dir: &Dir) -> Result<Metadata> {
    File::from(OwnedFd::from(dir.try_clone()?)).metadata()
}

#[derive(Debug)]
pub struct Spot {
    pub dir: Dir,
    pub name: OsString,
}

pub fn spot(root: &Path, inside: &Path) -> Result<Spot> {
    Spot::below(&Dir::open(root)?, inside)
}

impl Spot {
    pub fn below(top: &Dir, inside: &Path) -> Result<Self> {
        let name = inside
            .file_name()
            .ok_or_else(|| Error::from(ErrorKind::InvalidInput))?;
        Ok(Spot {
            dir: below(top, inside.parent().unwrap_or(Path::new("")))?,
            name: name.to_os_string(),
        })
    }

    pub fn beside(&self, name: impl Into<OsString>) -> Result<Self> {
        Ok(Spot {
            dir: self.dir.try_clone()?,
            name: name.into(),
        })
    }

    pub fn stat(&self) -> Result<Stat> {
        self.dir.stat(&self.name)
    }

    pub fn exists(&self) -> bool {
        self.dir.has(&self.name)
    }

    pub fn is_dir(&self) -> bool {
        self.stat().is_ok_and(|s| s.is_dir())
    }

    pub fn bytes(&self) -> u64 {
        self.stat().map_or(0, |s| s.size)
    }

    fn raw(&self, flags: OFlag, mode: u32) -> Result<File> {
        if self.name.is_empty()
            || self.name == "."
            || self.name == ".."
            || self.name.as_encoded_bytes().contains(&b'/')
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        let fd = openat(
            Some(self.dir.as_fd().as_raw_fd()),
            self.name.as_os_str(),
            flags | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK | OFlag::O_NOCTTY,
            Mode::from_bits_truncate(mode),
        )?;
        Ok(owned(fd).into())
    }

    pub fn open(&self, flags: OFlag, mode: u32) -> Result<File> {
        let plain = |ok: bool| match ok {
            true => Ok(()),
            false => Err(Error::new(ErrorKind::InvalidInput, "it isn't a plain file")),
        };
        match self.stat() {
            Ok(stat) => plain(stat.is_file())?,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let file = self.raw(flags - OFlag::O_TRUNC, mode)?;
        plain(file.metadata()?.is_file())?;
        if flags.contains(OFlag::O_TRUNC) {
            file.set_len(0)?;
        }
        Ok(file)
    }

    pub fn about(&self) -> Result<Metadata> {
        self.raw(OFlag::O_PATH, 0)?.metadata()
    }

    pub fn read(&self) -> Result<File> {
        self.open(OFlag::O_RDONLY, 0)
    }

    pub fn create(&self, mode: u32) -> Result<File> {
        self.raw(OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL, mode)
    }

    pub fn fresh(&self, mode: u32) -> Result<File> {
        match self.dir.remove_file(&self.name) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        self.create(mode)
    }

    pub fn append(&self) -> Result<File> {
        self.open(OFlag::O_WRONLY | OFlag::O_APPEND, 0)
    }

    pub fn overwrite(&self, mode: u32) -> Result<File> {
        self.open(OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_TRUNC, mode)
    }

    pub fn folder(&self) -> Result<Dir> {
        self.dir.sub(&self.name)
    }

    pub fn make_dir(&self, mode: u32) -> Result<()> {
        self.dir.make_dir(&self.name, mode)
    }

    pub fn link_to(&self, target: &Path) -> Result<()> {
        self.dir.symlink(target, &self.name)
    }

    pub fn same_as(&self, other: &Spot) -> Result<()> {
        Ok(linkat(
            Some(other.dir.as_fd().as_raw_fd()),
            other.name.as_os_str(),
            Some(self.dir.as_fd().as_raw_fd()),
            self.name.as_os_str(),
            AtFlags::empty(),
        )?)
    }

    pub fn read_link(&self) -> Result<PathBuf> {
        self.dir.read_link(&self.name)
    }

    pub fn chmod(&self, mode: u32) -> Result<()> {
        self.dir.chmod(&self.name, mode)
    }

    pub fn chown(&self, owner: (u32, u32)) -> Result<()> {
        self.dir.chown(&self.name, owner.0, owner.1)
    }

    pub fn rename(&self, to: &Spot) -> Result<()> {
        self.dir.rename(&self.name, &to.dir, &to.name)
    }

    pub fn remove_file(&self) -> Result<()> {
        self.dir.remove_file(&self.name)
    }

    pub fn remove_dir(&self) -> Result<()> {
        self.dir.remove_dir(&self.name)
    }

    pub fn remove_all(&self) -> Result<()> {
        let gone = |done: Result<()>| match done {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            done => done,
        };
        match self.stat() {
            Err(e) => return gone(Err(e)),
            Ok(stat) if !stat.is_dir() => return self.remove_file(),
            Ok(_) => {}
        }
        let open = |dir: Dir| dir.names().map(|names| (dir, names));
        let mut stack = vec![open(self.folder()?)?];
        let mut path = vec![self.name.clone()];
        loop {
            let deep = stack.len();
            let Some((dir, names)) = stack.last_mut() else {
                break;
            };
            if let Some(name) = names.pop() {
                if dir.stat(&name).is_ok_and(|s| s.is_dir()) {
                    if deep >= DEEPEST {
                        return Err(too_deep());
                    }
                    let next = open(dir.sub(&name)?)?;
                    stack.push(next);
                    path.push(name);
                } else {
                    gone(dir.remove_file(&name))?;
                }
                continue;
            }
            stack.pop();
            let Some(name) = path.pop() else { break };
            let parent = stack.last().map_or(&self.dir, |(dir, _)| dir);
            gone(parent.remove_dir(&name))?;
        }
        Ok(())
    }

    pub fn size(&self) -> u64 {
        match self.stat() {
            Ok(stat) if stat.is_dir() => {
                let mut total = 0;
                if let Ok(dir) = self.folder() {
                    let _ = walk(&dir, Order::Any, &mut |seen| {
                        if !seen.stat.is_dir() {
                            total += seen.stat.size;
                        }
                        Ok(true)
                    });
                }
                total
            }
            Ok(stat) => stat.size,
            Err(_) => 0,
        }
    }

    pub fn copy_to(&self, to: &Spot, owners: bool) -> Result<()> {
        self.copy_owned(to, owners)?;
        if !self.is_dir() {
            return Ok(());
        }
        let (from, into) = (self.folder()?, to.folder()?);
        walk(&from, Order::Any, &mut |seen| {
            let one = Spot {
                dir: seen.dir.try_clone()?,
                name: seen.name.to_os_string(),
            };
            one.copy_owned(&Spot::below(&into, seen.inside)?, owners)?;
            Ok(true)
        })
    }

    fn copy_owned(&self, to: &Spot, owners: bool) -> Result<()> {
        self.copy_one(to)?;
        let stat = self.stat()?;
        match owners && to.exists() {
            true => to.chown((stat.uid, stat.gid)),
            false => Ok(()),
        }
    }

    pub fn copy_one(&self, to: &Spot) -> Result<()> {
        let meta = self.about()?;
        let mode = meta.permissions().mode() & 0o777;
        if meta.is_dir() {
            to.make_dir(mode | 0o700)?;
            to.chmod(mode | 0o700)
        } else if meta.file_type().is_symlink() {
            to.link_to(&self.read_link()?)
        } else if meta.is_file() {
            let mut copy = to.create(0o600)?;
            std::io::copy(&mut self.read()?, &mut copy)?;
            copy.set_permissions(Permissions::from_mode(mode))?;
            copy.set_modified(meta.modified()?)
        } else {
            Ok(())
        }
    }
}

pub struct Seen<'a> {
    pub dir: &'a Dir,
    pub name: &'a OsStr,
    pub inside: &'a Path,
    pub stat: Stat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    Any,
    Names,
}

pub fn walk(
    top: &Dir,
    order: Order,
    visit: &mut dyn FnMut(&Seen<'_>) -> Result<bool>,
) -> Result<()> {
    let names = |dir: &Dir| -> Result<Vec<OsString>> {
        let mut names = dir.names()?;
        if order == Order::Names {
            names.sort_by(|a, b| b.cmp(a));
        }
        Ok(names)
    };
    let first = names(top)?;
    let mut stack = vec![(top.try_clone()?, PathBuf::new(), first)];
    while let Some((dir, at, left)) = stack.last_mut() {
        let Some(name) = left.pop() else {
            stack.pop();
            continue;
        };
        let Ok(stat) = dir.stat(&name) else { continue };
        let inside = at.join(&name);
        let enter = visit(&Seen {
            dir,
            name: &name,
            inside: &inside,
            stat,
        })?;
        if !enter || !stat.is_dir() || stack.len() >= DEEPEST {
            continue;
        }
        let Some((dir, _, _)) = stack.last() else {
            break;
        };
        let Ok(next) = dir.sub(&name) else { continue };
        let Ok(found) = names(&next) else { continue };
        stack.push((next, inside, found));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Last {
    Keep,
    Follow,
}

fn parts(path: &Path) -> Vec<OsString> {
    path.components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect()
}

fn from_the_top(root: &Path, top: &Dir, target: &Path) -> Result<PathBuf> {
    for base in [root, Path::new(HOME)] {
        if let Ok(rest) = target.strip_prefix(base) {
            return Ok(rest.to_path_buf());
        }
    }
    let ours = top.identity()?;
    target
        .ancestors()
        .filter(|a| a.file_name() == root.file_name())
        .find(|a| std::fs::metadata(a).is_ok_and(|m| (m.dev(), m.ino()) == ours))
        .and_then(|a| target.strip_prefix(a).ok())
        .map(Path::to_path_buf)
        .ok_or_else(outside)
}

pub fn resolve(root: &Path, asked: &Path, last: Last) -> Result<PathBuf> {
    let top = Dir::open(root)?;
    let mut todo: VecDeque<OsString> = parts(asked).into();
    let mut at: Vec<(OsString, Option<Dir>)> = Vec::new();
    let mut links = 0;
    while let Some(name) = todo.pop_front() {
        if name == ".." {
            at.pop().ok_or_else(outside)?;
            continue;
        }
        let here = match at.last() {
            None => &top,
            Some((_, Some(dir))) => dir,
            Some((_, None)) => {
                at.push((name, None));
                continue;
            }
        };
        let stat = match here.stat(&name) {
            Ok(stat) => stat,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                at.push((name, None));
                continue;
            }
            Err(e) => return Err(e),
        };
        if stat.is_symlink() && (last == Last::Follow || !todo.is_empty()) {
            links += 1;
            if links > MOST_LINKS {
                return Err(Errno::ELOOP.into());
            }
            let mut target = here.read_link(&name)?;
            if target.is_absolute() {
                target = from_the_top(root, &top, &target)?;
                at.clear();
            }
            for part in parts(&target).into_iter().rev() {
                todo.push_front(part);
            }
        } else if todo.is_empty() {
            at.push((name, None));
        } else if stat.is_dir() {
            let next = here.sub(&name)?;
            at.push((name, Some(next)));
        } else {
            return Err(Errno::ENOTDIR.into());
        }
    }
    Ok(at.into_iter().map(|(name, _)| name).collect())
}

pub fn read(root: &Path, inside: &Path) -> Result<File> {
    spot(root, inside)?.read()
}

pub fn create(root: &Path, inside: &Path, mode: u32) -> Result<File> {
    spot(root, inside)?.create(mode)
}

pub fn append(root: &Path, inside: &Path) -> Result<File> {
    spot(root, inside)?.append()
}

pub fn make_dir(root: &Path, inside: &Path, mode: u32) -> Result<()> {
    spot(root, inside)?.make_dir(mode)
}

pub fn link(root: &Path, inside: &Path, target: &Path) -> Result<()> {
    spot(root, inside)?.link_to(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::symlink;

    fn lab() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let root = base.join("vol");
        std::fs::create_dir_all(root.join("a/deep")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        std::fs::write(base.join("outside/x"), "host").unwrap();
        std::fs::write(root.join("a/x"), "hello").unwrap();
        (dir, base, root)
    }

    fn text(mut file: File) -> String {
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        text
    }

    fn swap(base: &Path, root: &Path) {
        std::fs::rename(root.join("a"), root.join("was-a")).unwrap();
        symlink(base.join("outside"), root.join("a")).unwrap();
    }

    #[test]
    fn files_are_only_opened_inside_the_folder() {
        let (_dir, base, root) = lab();
        symlink(&base, root.join("out")).unwrap();
        symlink("x", root.join("a/alias")).unwrap();
        let at = |path: &str| spot(&root, Path::new(path));
        assert_eq!(text(at("a/x").unwrap().read().unwrap()), "hello");
        assert!(at("a/alias").unwrap().read().is_err());
        assert!(at("a/none").unwrap().read().is_err());
        for bad in ["out/outside", "../outside/x", "/etc/passwd", ""] {
            assert!(at(bad).is_err(), "{bad}");
        }

        let new = at("a/new").unwrap();
        new.create(0o640).unwrap().write_all(b"n").unwrap();
        assert!(new.create(0o640).is_err());
        new.append().unwrap().write_all(b"m").unwrap();
        assert_eq!(text(new.read().unwrap()), "nm");
        new.overwrite(0o644).unwrap().write_all(b"o").unwrap();
        assert_eq!(text(new.read().unwrap()), "o");
        at("a/b").unwrap().make_dir(0o755).unwrap();
        at("a/b/back").unwrap().link_to(Path::new("../x")).unwrap();
        assert_eq!(std::fs::read(root.join("a/b/back")).unwrap(), b"hello");
    }

    #[test]
    fn a_folder_that_became_a_link_is_not_entered() {
        let (_dir, base, root) = lab();
        let top = Dir::open(&root).unwrap();
        assert!(top.descend(Path::new("a/deep")).is_ok());
        swap(&base, &root);
        assert!(folder(&root, Path::new("a")).is_err());
        assert!(spot(&root, Path::new("a/x")).is_err());
        assert!(top.descend(Path::new("a")).is_err());
    }

    #[test]
    fn an_open_folder_stays_the_same_folder() {
        let (_dir, base, root) = lab();
        let x = spot(&root, Path::new("a/x")).unwrap();
        let new = spot(&root, Path::new("a/new")).unwrap();
        swap(&base, &root);
        assert_eq!(text(x.read().unwrap()), "hello");
        new.create(0o600).unwrap();
        x.chmod(0o600).unwrap();
        x.rename(&new.beside("moved").unwrap()).unwrap();
        assert!(root.join("was-a/new").exists() && root.join("was-a/moved").exists());
        assert_eq!(std::fs::read(base.join("outside/x")).unwrap(), b"host");
        assert_eq!(std::fs::read_dir(base.join("outside")).unwrap().count(), 1);
    }

    #[test]
    fn a_name_that_became_a_link_is_refused_or_replaced() {
        let (_dir, base, root) = lab();
        let host = base.join("outside/x");
        let new = base.join("outside/new");
        for target in [&host, &new] {
            let _ = std::fs::remove_file(root.join("a/x"));
            symlink(target, root.join("a/x")).unwrap();
            let x = spot(&root, Path::new("a/x")).unwrap();
            assert!(x.read().is_err());
            assert!(x.append().is_err());
            assert!(x.overwrite(0o644).is_err());
            assert!(x.create(0o644).is_err());
            assert!(x.chmod(0o777).is_err());
            assert!(x.folder().is_err());
            assert!(x.stat().unwrap().is_symlink());
            x.fresh(0o644).unwrap().write_all(b"mine").unwrap();
            assert_eq!(std::fs::read(root.join("a/x")).unwrap(), b"mine");
        }
        assert_eq!(std::fs::read(host).unwrap(), b"host");
        assert!(!new.exists());
    }

    #[test]
    fn pipes_and_devices_are_not_opened() {
        let (_dir, _base, root) = lab();
        let pipe = root.join("a/pipe");
        nix::unistd::mkfifo(&pipe, Mode::from_bits_truncate(0o666)).unwrap();
        let _held = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pipe)
            .unwrap();
        let pipe = spot(&root, Path::new("a/pipe")).unwrap();
        assert!(pipe.read().is_err());
        assert!(pipe.append().is_err());
        assert!(pipe.overwrite(0o644).is_err());
        assert_eq!(pipe.size(), 0);
        let null = spot(Path::new("/dev"), Path::new("null")).unwrap();
        assert!(null.read().is_err() && null.append().is_err());

        spot(&root, Path::new("a"))
            .unwrap()
            .copy_to(&spot(&root, Path::new("b")).unwrap(), false)
            .unwrap();
        assert!(root.join("b/x").is_file() && !root.join("b/pipe").exists());
    }

    #[test]
    fn links_lead_to_places_inside_the_folder() {
        let (_dir, base, root) = lab();
        symlink("a", root.join("rel")).unwrap();
        symlink("/home/container/a", root.join("game")).unwrap();
        symlink(root.join("a"), root.join("host")).unwrap();
        symlink("rel/x", root.join("two")).unwrap();
        symlink("a/later", root.join("later")).unwrap();
        symlink(".", root.join("a/here")).unwrap();
        let follow = |path: &str| resolve(&root, Path::new(path), Last::Follow);
        for path in [
            "a/x",
            "rel/x",
            "game/x",
            "host/x",
            "two",
            "a/deep/../x",
            "a/here/x",
        ] {
            assert_eq!(follow(path).unwrap(), Path::new("a/x"), "{path}");
        }
        assert_eq!(follow("later").unwrap(), Path::new("a/later"));
        assert_eq!(follow("none/at/all").unwrap(), Path::new("none/at/all"));
        assert_eq!(follow("/").unwrap(), Path::new(""));
        let kept = resolve(&root, Path::new("rel"), Last::Keep).unwrap();
        assert_eq!(kept, Path::new("rel"));

        let link = base.join("volumes");
        symlink(&base, &link).unwrap();
        symlink(link.join("vol/a"), root.join("other-way")).unwrap();
        assert_eq!(follow("other-way/x").unwrap(), Path::new("a/x"));
        let seen = resolve(&link.join("vol"), Path::new("rel/x"), Last::Follow);
        assert_eq!(seen.unwrap(), Path::new("a/x"));
        assert!(
            spot(&link.join("vol"), Path::new("a/x"))
                .unwrap()
                .read()
                .is_ok()
        );
    }

    #[test]
    fn links_that_lead_out_are_refused() {
        let (_dir, base, root) = lab();
        symlink(base.join("outside"), root.join("abs")).unwrap();
        symlink("../outside", root.join("up")).unwrap();
        symlink("/home/container/../outside", root.join("game")).unwrap();
        symlink(base.join("outside/new"), root.join("dangling")).unwrap();
        symlink("/", root.join("host")).unwrap();
        symlink("loop", root.join("loop")).unwrap();
        for path in [
            "abs",
            "abs/x",
            "up",
            "up/x",
            "game/x",
            "dangling",
            "host",
            "host/etc",
            "loop",
            "../outside/x",
            "a/x/y",
        ] {
            assert!(
                resolve(&root, Path::new(path), Last::Follow).is_err(),
                "{path}"
            );
        }
        for path in ["abs", "up", "dangling"] {
            let kept = resolve(&root, Path::new(path), Last::Keep).unwrap();
            assert_eq!(kept, Path::new(path));
        }
    }

    #[test]
    fn removing_a_tree_leaves_what_its_links_lead_to() {
        let (_dir, base, root) = lab();
        symlink(base.join("outside"), root.join("a/deep/out")).unwrap();
        std::fs::hard_link(root.join("a/x"), root.join("same")).unwrap();
        let a = spot(&root, Path::new("a")).unwrap();
        a.remove_all().unwrap();
        a.remove_all().unwrap();
        assert!(!root.join("a").exists());
        assert_eq!(std::fs::read(root.join("same")).unwrap(), b"hello");
        assert_eq!(std::fs::read(base.join("outside/x")).unwrap(), b"host");
    }

    #[test]
    fn walking_does_not_enter_links() {
        let (_dir, base, root) = lab();
        symlink(base.join("outside"), root.join("a/out")).unwrap();
        let mut seen = Vec::new();
        walk(&Dir::open(&root).unwrap(), Order::Names, &mut |found| {
            seen.push(found.inside.to_path_buf());
            Ok(true)
        })
        .unwrap();
        let expected = ["a", "a/deep", "a/out", "a/x"].map(PathBuf::from);
        assert_eq!(seen, expected);
        assert_eq!(
            spot(&root, Path::new("a")).unwrap().size(),
            5 + base.join("outside").as_os_str().len() as u64
        );
    }

    #[test]
    fn a_folder_swapped_while_walking_is_skipped() {
        let (_dir, base, root) = lab();
        let mut seen = Vec::new();
        walk(&Dir::open(&root).unwrap(), Order::Names, &mut |found| {
            seen.push(found.inside.to_path_buf());
            if found.inside == Path::new("a") {
                swap(&base, &root);
            }
            Ok(true)
        })
        .unwrap();
        assert_eq!(seen, [PathBuf::from("a")]);
    }
}
