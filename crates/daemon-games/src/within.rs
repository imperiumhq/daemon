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
const HELD_OPEN: usize = 256;
const HELD_ON_THE_WAY: usize = 32;
pub const LONGEST_PATH: usize = 4096;
const MOST_PARTS: usize = 2048;

fn outside() -> Error {
    Error::new(
        ErrorKind::PermissionDenied,
        "it leads outside the server's files",
    )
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
        self.stat().map_or(0, |s| crate::quota::given_back(&s))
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
        self.dir.remove_all(&self.name)
    }

    pub fn size(&self) -> u64 {
        self.sum(|stat| match stat.is_dir() {
            true => 0,
            false => stat.size,
        })
    }

    pub fn sum(&self, count: impl Fn(&Stat) -> u64) -> u64 {
        let Ok(stat) = self.stat() else {
            return 0;
        };
        let mut total = count(&stat);
        if stat.is_dir()
            && let Ok(dir) = self.folder()
        {
            let _ = walk(&dir, Order::Any, &mut |seen| {
                total = total.saturating_add(count(&seen.stat));
                Ok(true)
            });
        }
        total
    }

    pub fn copy_to(&self, to: &Spot, owners: bool) -> Result<()> {
        self.copy_owned(to, owners)?;
        if !self.is_dir() {
            return Ok(());
        }
        let (from, into) = (self.folder()?, to.folder()?);
        walk_all(&from, Order::Any, &mut |seen| {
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

type Visit<'a> = dyn FnMut(&Seen<'_>) -> Result<bool> + 'a;
type Trouble<'a> = dyn FnMut(&Path, Error) -> Result<()> + 'a;

pub fn walk(top: &Dir, order: Order, visit: &mut Visit<'_>) -> Result<()> {
    walk_with(top, order, visit, &mut |_, _| Ok(()))
}

pub fn walk_all(top: &Dir, order: Order, visit: &mut Visit<'_>) -> Result<()> {
    walk_with(top, order, visit, &mut |at, e| Err(unread(at, &e)))
}

pub fn unread(at: &Path, e: &Error) -> Error {
    let shown = at.as_os_str().len().min(300);
    let shown = String::from_utf8_lossy(&at.as_os_str().as_encoded_bytes()[..shown]).into_owned();
    Error::new(e.kind(), format!("/{shown} can't be read: {e}"))
}

struct Level {
    dir: Option<Dir>,
    id: (u64, u64),
    names: Vec<OsString>,
}

impl Level {
    fn new(dir: Dir, order: Order) -> Result<Self> {
        let mut names = dir.names()?;
        if order == Order::Names {
            names.sort_by(|a, b| b.cmp(a));
        }
        Ok(Level {
            id: dir.identity()?,
            dir: Some(dir),
            names,
        })
    }

    fn reopen(&mut self, top: &Dir, at: &Path, below: Option<&Dir>) -> Result<()> {
        if self.dir.is_some() {
            return Ok(());
        }
        let same = |dir: &Dir| dir.identity().is_ok_and(|id| id == self.id);
        let near = below.and_then(|dir| dir.parent().ok()).filter(same);
        let dir = match near {
            Some(dir) => dir,
            None => Some(top.descend(at)?)
                .filter(same)
                .ok_or_else(|| Error::other("it was moved while it was read"))?,
        };
        self.dir = Some(dir);
        Ok(())
    }
}

fn walk_with(
    top: &Dir,
    order: Order,
    visit: &mut Visit<'_>,
    trouble: &mut Trouble<'_>,
) -> Result<()> {
    let mut trouble = |at: &Path, e: Error| match e.kind() {
        ErrorKind::NotFound => Ok(()),
        _ => trouble(at, e),
    };
    let mut at = PathBuf::new();
    let mut levels = match Level::new(top.try_clone()?, order) {
        Ok(first) => vec![first],
        Err(e) => return trouble(&at, e),
    };
    while let Some(level) = levels.last_mut() {
        let next = match &level.dir {
            Some(dir) => level.names.pop().map(|name| (dir, name)),
            None => None,
        };
        let Some((dir, name)) = next else {
            let done = levels.pop().and_then(|level| level.dir);
            if let Some(above) = levels.last_mut() {
                at.pop();
                if let Err(e) = above.reopen(top, &at, done.as_ref()) {
                    trouble(&at, e)?;
                }
            }
            continue;
        };
        at.push(&name);
        let entered = match dir.stat(&name) {
            Ok(stat) => {
                let enter = visit(&Seen {
                    dir,
                    name: &name,
                    inside: &at,
                    stat,
                })?;
                match enter && stat.is_dir() {
                    true => dir.sub(&name).and_then(|dir| Level::new(dir, order)),
                    false => Err(ErrorKind::NotFound.into()),
                }
            }
            Err(e) => Err(e),
        };
        match entered {
            Ok(next) => {
                levels.push(next);
                if let Some(far) = levels.len().checked_sub(HELD_OPEN + 1) {
                    levels[far].dir = None;
                }
            }
            Err(e) => {
                trouble(&at, e)?;
                at.pop();
            }
        }
    }
    Ok(())
}

pub fn settle_on_disk(path: &Path) -> Result<()> {
    let dir = Dir::open(path)?;
    #[cfg(target_os = "linux")]
    nix::unistd::syncfs(dir.as_fd().as_raw_fd())?;
    #[cfg(not(target_os = "linux"))]
    File::from(OwnedFd::from(dir)).sync_all()?;
    Ok(())
}

pub fn remove_folder(path: &Path) -> Result<()> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(ErrorKind::InvalidInput.into());
    };
    match Dir::open(parent) {
        Ok(dir) => dir.remove_all(name),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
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

enum Way {
    Open(Dir),
    Closed,
    Missing,
}

pub fn resolve(root: &Path, asked: &Path, last: Last) -> Result<PathBuf> {
    let top = Dir::open(root)?;
    if asked.as_os_str().len() > LONGEST_PATH {
        return Err(Errno::ENAMETOOLONG.into());
    }
    let mut todo: VecDeque<OsString> = parts(asked).into();
    let mut at: Vec<(OsString, Way)> = Vec::new();
    let mut links = 0;
    while let Some(name) = todo.pop_front() {
        if name == ".." {
            at.pop().ok_or_else(outside)?;
            continue;
        }
        if at.len() + todo.len() >= MOST_PARTS {
            return Err(Errno::ENAMETOOLONG.into());
        }
        if matches!(at.last(), Some((_, Way::Closed))) {
            let path: PathBuf = at.iter().map(|(name, _)| name).collect();
            let dir = top.descend(&path)?;
            if let Some((_, way)) = at.last_mut() {
                *way = Way::Open(dir);
            }
        }
        let here = match at.last() {
            None => &top,
            Some((_, Way::Open(dir))) => dir,
            Some(_) => {
                at.push((name, Way::Missing));
                continue;
            }
        };
        let stat = match here.stat(&name) {
            Ok(stat) => stat,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                at.push((name, Way::Missing));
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
            at.push((name, Way::Missing));
        } else if stat.is_dir() {
            let next = here.sub(&name)?;
            at.push((name, Way::Open(next)));
            if let Some(far) = at.len().checked_sub(HELD_ON_THE_WAY + 1) {
                at[far].1 = Way::Closed;
            }
        } else {
            return Err(Errno::ENOTDIR.into());
        }
    }
    Ok(at.into_iter().map(|(name, _)| name).collect())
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
    fn long_paths_are_found_with_few_open_files_or_refused() {
        let (_dir, _base, root) = lab();
        nested(&root, 300);
        let down = "d/".repeat(300);
        let there = resolve(&root, Path::new(&down), Last::Follow).unwrap();
        assert_eq!(there.components().count(), 300);
        let back = format!("{down}{}f", "../".repeat(200));
        let there = resolve(&root, Path::new(&back), Last::Follow).unwrap();
        assert_eq!(there, Path::new(&format!("{}f", "d/".repeat(100))));
        for bad in ["n".repeat(LONGEST_PATH + 1), "a/".repeat(MOST_PARTS + 1)] {
            assert!(resolve(&root, Path::new(&bad), Last::Follow).is_err());
        }
        symlink("./".repeat(10) + &"d/".repeat(300), root.join("far")).unwrap();
        assert!(resolve(&root, Path::new("far/f"), Last::Follow).is_ok());
        symlink("a/../".repeat(800) + "again", root.join("again")).unwrap();
        assert!(resolve(&root, Path::new("again"), Last::Follow).is_err());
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

    fn nested(root: &Path, levels: usize) {
        let mut dir = Dir::open(root).unwrap();
        for _ in 0..levels {
            dir.make_dir(OsStr::new("d"), 0o755).unwrap();
            dir = dir.sub(OsStr::new("d")).unwrap();
            dir.create_new(OsStr::new("f"), 0o644).unwrap();
        }
    }

    fn open_files() -> usize {
        std::fs::read_dir("/proc/self/fd").map_or(0, |all| all.count())
    }

    #[test]
    fn folders_of_any_depth_are_walked_and_removed() {
        let (_dir, base, _root) = lab();
        let root = base.join("deep");
        std::fs::create_dir(&root).unwrap();
        nested(&root, 20_000);
        let (mut folders, mut files, mut most) = (0, 0, 0);
        let top = Dir::open(&root).unwrap();
        let before = open_files();
        walk_all(&top, Order::Names, &mut |seen| {
            match seen.stat.is_dir() {
                true => folders += 1,
                false => files += 1,
            }
            if (folders + files) % 1000 == 0 {
                most = most.max(open_files());
            }
            Ok(true)
        })
        .unwrap();
        assert_eq!((folders, files), (20_000, 20_000));
        assert!(
            most < before + 2 * HELD_OPEN,
            "{most} open, {before} before"
        );
        remove_folder(&root).unwrap();
        remove_folder(&root).unwrap();
        remove_folder(&root.join("not/here")).unwrap();
        assert!(!root.exists());
        assert_eq!(std::fs::read(base.join("outside/x")).unwrap(), b"host");
    }

    #[test]
    fn a_deep_folder_that_moves_away_ends_that_part_of_the_walk() {
        let (_dir, base, _root) = lab();
        let root = base.join("deep");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("a"), b"a").unwrap();
        nested(&root, HELD_OPEN + 50);
        for strict in [false, true] {
            let mut seen_a = false;
            let mut count = 0;
            let mut visit = |seen: &Seen<'_>| {
                seen_a |= seen.inside == Path::new("a");
                count += 1;
                if count == HELD_OPEN + 40 {
                    let inner = "d/".repeat(40);
                    std::fs::rename(root.join(&inner), base.join("moved")).unwrap();
                    std::fs::create_dir(root.join(&inner)).unwrap();
                }
                Ok(true)
            };
            let top = Dir::open(&root).unwrap();
            let done = match strict {
                true => walk_all(&top, Order::Any, &mut visit),
                false => walk(&top, Order::Any, &mut visit),
            };
            assert_eq!(done.is_ok(), !strict || seen_a, "{done:?}");
            if base.join("moved").exists() {
                std::fs::remove_dir(root.join("d/".repeat(40))).unwrap();
                std::fs::rename(base.join("moved"), root.join("d/".repeat(40))).unwrap();
            }
        }
        remove_folder(&root).unwrap();
    }

    #[test]
    fn a_folder_that_can_not_be_read_is_told() {
        if crate::owner::running_as_root() {
            return;
        }
        let (_dir, _base, root) = lab();
        let closed = root.join("a/deep");
        std::fs::set_permissions(&closed, Permissions::from_mode(0o000)).unwrap();
        let top = Dir::open(&root).unwrap();
        walk(&top, Order::Any, &mut |_| Ok(true)).unwrap();
        let told = walk_all(&top, Order::Any, &mut |_| Ok(true)).unwrap_err();
        assert_eq!(told.kind(), ErrorKind::PermissionDenied);
        assert!(
            told.to_string().starts_with("/a/deep can't be read"),
            "{told}"
        );
        let copy = spot(&root, Path::new("a")).unwrap();
        assert!(
            copy.copy_to(&spot(&root, Path::new("b")).unwrap(), false)
                .is_err()
        );
        std::fs::set_permissions(&closed, Permissions::from_mode(0o755)).unwrap();
        walk_all(&top, Order::Any, &mut |_| Ok(true)).unwrap();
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
