use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use bollard::models::SystemInfo;
use nix::fcntl::{AtFlags, OFlag, OpenHow, ResolveFlag, openat2};
use nix::unistd::{Gid, Uid, fchownat};

pub const USUAL: (u32, u32) = (988, 988);
const LOOKED_AT: usize = 1000;

pub fn parse(user: &str) -> Option<(u32, u32)> {
    let (uid, gid) = match user.split_once(':') {
        Some((u, g)) => (u, g),
        None => (user, user),
    };
    Some((uid.trim().parse().ok()?, gid.trim().parse().ok()?))
}

pub fn running_as_root() -> bool {
    nix::unistd::geteuid().is_root()
}

pub fn me() -> (u32, u32) {
    (
        nix::unistd::geteuid().as_raw(),
        nix::unistd::getegid().as_raw(),
    )
}

pub fn of(path: &Path) -> Option<(u32, u32)> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.uid(), m.gid()))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Engine {
    pub rootless: bool,
    pub shifted: Option<(u32, u32)>,
    pub owner: (u32, u32),
}

impl Engine {
    pub fn read(info: &SystemInfo, socket: &str) -> Self {
        let has = |name: &str| {
            info.security_options
                .iter()
                .flatten()
                .any(|o| o.split(',').any(|part| part == format!("name={name}")))
        };
        let shifted = has("userns")
            .then(|| {
                let dir = info.docker_root_dir.as_deref()?;
                let (uid, gid) = dir
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()?
                    .split_once('.')?;
                Some((uid.parse().ok()?, gid.parse().ok()?))
            })
            .flatten();
        let path = socket.strip_prefix("unix://").unwrap_or(socket);
        Engine {
            rootless: has("rootless"),
            shifted,
            owner: std::fs::metadata(path)
                .map(|m| (m.uid(), m.gid()))
                .unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub container: String,
    pub host: Option<(u32, u32)>,
    pub root: bool,
}

pub fn identity(
    engine: &Engine,
    daemon: (u32, u32),
    asked: Option<&str>,
    usual: Option<&str>,
    volume: Option<(u32, u32)>,
) -> Identity {
    let as_root = daemon.0 == 0;
    if engine.rootless {
        return Identity {
            container: "0:0".into(),
            host: as_root.then_some(engine.owner),
            root: true,
        };
    }
    let asked = asked.map(str::trim).filter(|u| !u.is_empty());
    let (base_uid, base_gid) = engine.shifted.unwrap_or((0, 0));
    let ids = match asked {
        Some(user) => match parse(user) {
            Some(ids) => ids,
            None => {
                return Identity {
                    container: user.to_string(),
                    host: None,
                    root: user == "root" || user.starts_with("root:"),
                };
            }
        },
        None if !as_root => daemon,
        None => volume
            .filter(|(uid, gid)| *uid > base_uid && *gid >= base_gid)
            .map(|(uid, gid)| (uid - base_uid, gid - base_gid))
            .or_else(|| usual.and_then(parse))
            .unwrap_or(USUAL),
    };
    Identity {
        container: format!("{}:{}", ids.0, ids.1),
        host: as_root.then(|| {
            (
                base_uid.saturating_add(ids.0),
                base_gid.saturating_add(ids.1),
            )
        }),
        root: ids.0 == 0,
    }
}

fn give(root: &Path, inside: &Path, owner: (u32, u32), ours_only: bool) -> std::io::Result<bool> {
    let top = std::fs::File::open(root)?;
    let relative = if inside.as_os_str().is_empty() {
        Path::new(".")
    } else {
        inside
    };
    let how = OpenHow::new()
        .flags(OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
        .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS);
    let opened = match openat2(top.as_raw_fd(), relative, how) {
        Ok(fd) => unsafe { OwnedFd::from_raw_fd(fd) },
        Err(nix::errno::Errno::ENOSYS | nix::errno::Errno::EPERM) => {
            return give_by_path(root, inside, owner, ours_only);
        }
        Err(e) => return Err(e.into()),
    };
    let meta = std::fs::File::from(opened.try_clone()?).metadata()?;
    if !wrong(&meta, owner, ours_only) {
        return Ok(false);
    }
    fchownat(
        Some(opened.as_raw_fd()),
        "",
        Some(Uid::from_raw(owner.0)),
        Some(Gid::from_raw(owner.1)),
        AtFlags::AT_EMPTY_PATH,
    )?;
    Ok(true)
}

fn give_by_path(
    root: &Path,
    inside: &Path,
    owner: (u32, u32),
    ours_only: bool,
) -> std::io::Result<bool> {
    let path = root.join(inside);
    if !inside.as_os_str().is_empty()
        && let Some(parent) = path.parent()
        && !std::fs::canonicalize(parent)?.starts_with(std::fs::canonicalize(root)?)
    {
        return Err(std::io::Error::from_raw_os_error(18));
    }
    let meta = std::fs::symlink_metadata(&path)?;
    if !wrong(&meta, owner, ours_only) {
        return Ok(false);
    }
    std::os::unix::fs::lchown(&path, Some(owner.0), Some(owner.1))?;
    Ok(true)
}

fn wrong(meta: &std::fs::Metadata, owner: (u32, u32), ours_only: bool) -> bool {
    (meta.uid(), meta.gid()) != owner && (!ours_only || meta.uid() == me().0)
}

pub fn hand_over(root: &Path, path: &Path) {
    if !running_as_root() {
        return;
    }
    let Some(owner) = of(root).filter(|o| *o != (0, 0)) else {
        return;
    };
    let Ok(inside) = path.strip_prefix(root) else {
        return;
    };
    if let Err(e) = give(root, inside, owner, true) {
        tracing::debug!(path = %path.display(), error = %e, "couldn't hand a file over");
    }
}

pub fn make_dirs(root: &Path, dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut at = dir;
    while std::fs::symlink_metadata(at).is_err() {
        missing.push(at.to_path_buf());
        match at.parent() {
            Some(parent) => at = parent,
            None => break,
        }
    }
    std::fs::create_dir_all(dir)?;
    for made in missing.iter().rev() {
        hand_over(root, made);
    }
    Ok(())
}

pub fn looks_right(root: &Path, owner: (u32, u32)) -> bool {
    if of(root) != Some(owner) {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    entries
        .flatten()
        .take(LOOKED_AT)
        .all(|e| of(&e.path()) == Some(owner))
}

pub fn settle(root: &Path, owner: (u32, u32)) -> std::io::Result<usize> {
    let mut changed = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            let Ok(inside) = path.strip_prefix(root) else {
                continue;
            };
            match give(root, inside, owner, false) {
                Ok(did) => changed += usize::from(did),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
            if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                stack.push(path);
            }
        }
    }
    changed += usize::from(give(root, Path::new(""), owner, false)?);
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: (u32, u32) = (0, 0);

    #[test]
    fn users_parse_as_numbers_only() {
        assert_eq!(parse("988"), Some((988, 988)));
        assert_eq!(parse("988:1000"), Some((988, 1000)));
        assert_eq!(parse("container"), None);
        assert_eq!(parse("0"), Some((0, 0)));
    }

    #[test]
    fn a_root_daemon_uses_the_usual_game_user() {
        let engine = Engine::default();
        let fresh = identity(&engine, ROOT, None, None, Some(ROOT));
        assert_eq!(fresh.container, "988:988");
        assert_eq!(fresh.host, Some((988, 988)));
        assert!(!fresh.root);
        let chosen = identity(&engine, ROOT, None, Some("1500:1600"), None);
        assert_eq!(chosen.host, Some((1500, 1600)));
        let asked = identity(&engine, ROOT, Some("0"), None, Some((999, 999)));
        assert_eq!((asked.host, asked.root), (Some((0, 0)), true));
        let named = identity(&engine, ROOT, Some("container"), None, None);
        assert_eq!((named.container.as_str(), named.host), ("container", None));
    }

    #[test]
    fn files_that_already_have_an_owner_keep_it() {
        let wings = identity(&Engine::default(), ROOT, None, None, Some((999, 987)));
        assert_eq!(wings.container, "999:987");
        assert_eq!(wings.host, Some((999, 987)));
    }

    #[test]
    fn rootless_docker_maps_its_own_user_to_root() {
        let engine = Engine {
            rootless: true,
            shifted: None,
            owner: (1000, 1000),
        };
        let same = identity(&engine, (1000, 1000), Some("988"), None, Some((1000, 1000)));
        assert_eq!((same.container.as_str(), same.host), ("0:0", None));
        let root = identity(&engine, ROOT, None, None, Some(ROOT));
        assert_eq!(root.host, Some((1000, 1000)));
    }

    #[test]
    fn a_normal_user_with_rootful_docker_runs_servers_as_itself() {
        let id = identity(&Engine::default(), (1000, 1001), None, None, None);
        assert_eq!((id.container.as_str(), id.host), ("1000:1001", None));
    }

    #[test]
    fn user_namespaces_shift_the_owner_on_the_host() {
        let info: SystemInfo = serde_json::from_value(serde_json::json!({
            "SecurityOptions": ["name=seccomp,profile=builtin", "name=userns"],
            "DockerRootDir": "/var/lib/docker/165536.165537"
        }))
        .unwrap();
        let engine = Engine::read(&info, "/nope");
        assert_eq!(engine.shifted, Some((165536, 165537)));
        assert!(!engine.rootless);
        let id = identity(&engine, ROOT, None, None, Some(ROOT));
        assert_eq!(id.container, "988:988");
        assert_eq!(id.host, Some((166524, 166525)));
        let again = identity(&engine, ROOT, None, None, id.host);
        assert_eq!(again, id);
    }

    #[test]
    fn rootless_is_read_from_docker() {
        let info: SystemInfo = serde_json::from_value(serde_json::json!({
            "SecurityOptions": ["name=rootless", "name=cgroupns"]
        }))
        .unwrap();
        assert!(Engine::read(&info, "/nope").rootless);
    }

    #[test]
    fn settling_what_is_right_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        std::fs::write(dir.path().join("a/b/c"), b"x").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", dir.path().join("link")).unwrap();
        let mine = of(dir.path()).unwrap();
        assert!(looks_right(dir.path(), mine));
        assert!(!looks_right(dir.path(), (mine.0 + 1, mine.1)));
        assert_eq!(settle(dir.path(), mine).unwrap(), 0);
        make_dirs(dir.path(), &dir.path().join("x/y/z")).unwrap();
        assert!(dir.path().join("x/y/z").is_dir());
    }

    #[test]
    fn nothing_behind_a_link_is_handed_over() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vol");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(dir.path().join("secret"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.path(), root.join("up")).unwrap();
        let mine = me();
        assert!(give(&root, Path::new("up/secret"), mine, false).is_err());
        assert!(give(&root, Path::new("../secret"), mine, false).is_err());
    }
}
