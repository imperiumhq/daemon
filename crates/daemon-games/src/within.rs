use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use nix::errno::Errno;
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};
use nix::sys::stat::{Mode, mkdirat};
use nix::unistd::symlinkat;

fn open(root: &Path, inside: &Path, flags: OFlag, mode: u32) -> std::io::Result<File> {
    let top = File::open(root)?;
    let relative = if inside.as_os_str().is_empty() {
        Path::new(".")
    } else {
        inside
    };
    let how = OpenHow::new()
        .flags(flags | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
        .mode(Mode::from_bits_truncate(mode))
        .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS);
    match openat2(top.as_raw_fd(), relative, how) {
        Ok(fd) => Ok(unsafe { File::from_raw_fd(fd) }),
        Err(Errno::ENOSYS | Errno::EPERM) => by_path(root, inside, flags, mode),
        Err(e) => Err(e.into()),
    }
}

fn by_path(root: &Path, inside: &Path, flags: OFlag, mode: u32) -> std::io::Result<File> {
    let path = root.join(inside);
    if !inside.as_os_str().is_empty()
        && let Some(parent) = path.parent()
        && !std::fs::canonicalize(parent)?.starts_with(std::fs::canonicalize(root)?)
    {
        return Err(Errno::EXDEV.into());
    }
    let make = flags.contains(OFlag::O_CREAT);
    let write = flags.contains(OFlag::O_WRONLY);
    let mut options = std::fs::OpenOptions::new();
    options
        .read(!write)
        .write(write)
        .create_new(make)
        .custom_flags(
            (flags | OFlag::O_NOFOLLOW).bits() & !(OFlag::O_ACCMODE | OFlag::O_CREAT).bits(),
        );
    if make {
        options.mode(mode);
    }
    options.open(path)
}

pub fn read(root: &Path, inside: &Path) -> std::io::Result<File> {
    open(root, inside, OFlag::O_RDONLY | OFlag::O_NONBLOCK, 0)
}

pub fn create(root: &Path, inside: &Path, mode: u32) -> std::io::Result<File> {
    open(
        root,
        inside,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL,
        mode,
    )
}

pub fn append(root: &Path, inside: &Path) -> std::io::Result<File> {
    open(root, inside, OFlag::O_WRONLY | OFlag::O_APPEND, 0)
}

fn folder_of(root: &Path, inside: &Path) -> std::io::Result<File> {
    let parent = inside.parent().unwrap_or(Path::new(""));
    open(root, parent, OFlag::O_RDONLY | OFlag::O_DIRECTORY, 0)
}

fn name_of(inside: &Path) -> std::io::Result<&std::ffi::OsStr> {
    inside
        .file_name()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))
}

pub fn make_dir(root: &Path, inside: &Path, mode: u32) -> std::io::Result<()> {
    let folder = folder_of(root, inside)?;
    let mode = Mode::from_bits_truncate(mode);
    Ok(mkdirat(Some(folder.as_raw_fd()), name_of(inside)?, mode)?)
}

pub fn link(root: &Path, inside: &Path, target: &Path) -> std::io::Result<()> {
    let folder = folder_of(root, inside)?;
    Ok(symlinkat(
        target,
        Some(folder.as_raw_fd()),
        name_of(inside)?,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn files_are_only_opened_inside_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vol");
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::write(dir.path().join("secret"), "s").unwrap();
        std::fs::write(root.join("a/x"), "hello").unwrap();
        std::os::unix::fs::symlink(dir.path(), root.join("out")).unwrap();
        std::os::unix::fs::symlink("x", root.join("a/alias")).unwrap();

        let mut text = String::new();
        read(&root, Path::new("a/x"))
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "hello");
        for bad in ["out/secret", "../secret", "a/alias", "a/none"] {
            assert!(read(&root, Path::new(bad)).is_err(), "{bad}");
        }

        create(&root, Path::new("a/new"), 0o640)
            .unwrap()
            .write_all(b"n")
            .unwrap();
        assert_eq!(std::fs::read(root.join("a/new")).unwrap(), b"n");
        assert!(create(&root, Path::new("a/new"), 0o640).is_err());
        append(&root, Path::new("a/new"))
            .unwrap()
            .write_all(b"m")
            .unwrap();
        assert_eq!(std::fs::read(root.join("a/new")).unwrap(), b"nm");
        assert!(append(&root, Path::new("out/secret")).is_err());
        assert!(create(&root, Path::new("out/new"), 0o640).is_err());
        make_dir(&root, Path::new("a/b"), 0o755).unwrap();
        make_dir(&root, Path::new("top"), 0o755).unwrap();
        assert!(root.join("a/b").is_dir() && root.join("top").is_dir());
        assert!(make_dir(&root, Path::new("out/b"), 0o755).is_err());
        link(&root, Path::new("a/b/back"), Path::new("../x")).unwrap();
        assert_eq!(std::fs::read(root.join("a/b/back")).unwrap(), b"hello");
        assert!(link(&root, Path::new("out/l"), Path::new("x")).is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn a_host_without_the_new_call_is_as_careful() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vol");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(dir.path().join("secret"), "s").unwrap();
        std::os::unix::fs::symlink(dir.path(), root.join("out")).unwrap();
        let new = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL;
        by_path(&root, Path::new("x"), new, 0o600).unwrap();
        by_path(&root, Path::new("x"), OFlag::O_RDONLY, 0).unwrap();
        assert!(by_path(&root, Path::new("out/secret"), OFlag::O_RDONLY, 0).is_err());
        assert!(by_path(&root, Path::new("out/new"), new, 0o600).is_err());
    }
}
