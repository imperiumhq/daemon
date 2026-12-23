use std::os::unix::fs::MetadataExt;
use std::path::Path;

use bollard::models::SystemInfo;
use daemon_core::safefs::{Dir, Stat};

use crate::within::{self, Order, Spot, walk};

pub const USUAL: (u32, u32) = (988, 988);
const LOOKED_AT: usize = 1000;

pub fn parse(user: &str) -> Option<(u32, u32)> {
    let (uid, gid) = match user.split_once(':') {
        Some((u, g)) => (u, g),
        None => (user, user),
    };
    Some((uid.trim().parse().ok()?, gid.trim().parse().ok()?))
}

pub fn is_root(user: &str) -> bool {
    let user = user.trim().split(':').next().unwrap_or_default();
    matches!(user, "" | "root") || user.parse() == Ok(0u32)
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

fn group_of((user, group): (u32, u32)) -> u32 {
    let known = nix::unistd::User::from_uid(user.into()).ok().flatten();
    known.map_or(group, |known| known.gid.as_raw())
}

impl Engine {
    pub fn group(&self) -> Option<u32> {
        match self.rootless {
            true => Some(group_of(self.owner)),
            false => self.shifted.map(|(_, group)| group),
        }
        .filter(|group| *group != 0)
    }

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

fn wrong(stat: &Stat, owner: (u32, u32), ours_only: bool) -> bool {
    (stat.uid, stat.gid) != owner && (!ours_only || stat.uid == me().0)
}

fn give(spot: &Spot, owner: (u32, u32), ours_only: bool) -> std::io::Result<bool> {
    let turn = wrong(&spot.stat()?, owner, ours_only);
    if turn {
        spot.chown(owner)?;
    }
    Ok(turn)
}

pub fn for_new(root: &Path) -> Option<(u32, u32)> {
    of(root).filter(|owner| running_as_root() && *owner != (0, 0))
}

pub fn hand_over(root: &Path, path: &Path) {
    let Some(owner) = for_new(root) else {
        return;
    };
    let Ok(inside) = path.strip_prefix(root) else {
        return;
    };
    if let Err(e) = within::spot(root, inside).and_then(|spot| give(&spot, owner, true)) {
        tracing::debug!(path = %path.display(), error = %e, "couldn't hand a file over");
    }
}

pub fn make_dirs(root: &Path, dir: &Path) -> std::io::Result<()> {
    let inside = dir
        .strip_prefix(root)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    if within::folder(root, inside).is_ok() {
        return Ok(());
    }
    Dir::open(root)?
        .descend_or_create(inside, for_new(root))
        .map(|_| ())
}

pub fn looks_right(root: &Path, owner: (u32, u32)) -> bool {
    if of(root) != Some(owner) {
        return false;
    }
    let Ok(dir) = Dir::open(root) else {
        return false;
    };
    dir.names().is_ok_and(|names| {
        names
            .iter()
            .take(LOOKED_AT)
            .filter_map(|name| dir.stat(name).ok())
            .all(|stat| (stat.uid, stat.gid) == owner)
    })
}

pub fn settle(root: &Path, owner: (u32, u32)) -> std::io::Result<usize> {
    let mut changed = 0;
    let top = Dir::open(root)?;
    walk(&top, Order::Any, &mut |seen| {
        if wrong(&seen.stat, owner, false) {
            match seen.dir.chown(seen.name, owner.0, owner.1) {
                Ok(()) => changed += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    })?;
    if top.owner()? != owner {
        top.set_owner(owner.0, owner.1)?;
        changed += 1;
    }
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
    fn an_image_without_a_user_starts_as_root() {
        for user in ["", "root", "0", "0:0", "root:root", " ", "0:988"] {
            assert!(is_root(user), "{user:?}");
        }
        for user in ["container", "988", "1000:0", "rooted"] {
            assert!(!is_root(user), "{user:?}");
        }
    }

    #[test]
    fn only_an_engine_without_root_needs_to_be_let_in() {
        let group = |engine: Engine| engine.group();
        assert_eq!(group(Engine::default()), None);
        let shifted = Some((100_000, 200_000));
        let engine = Engine {
            shifted,
            ..Engine::default()
        };
        assert_eq!(group(engine), Some(200_000));
        for (owner, wanted) in [
            (ROOT, None),
            ((4_000_000_001, 7), Some(7)),
            ((me().0, 7), Some(group_of((me().0, 7)))),
        ] {
            let engine = Engine {
                rootless: true,
                owner,
                ..Engine::default()
            };
            assert_eq!(group(engine), wanted.filter(|group| *group != 0));
        }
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
        assert!(within::spot(&root, Path::new("up/secret")).is_err());
        assert!(within::spot(&root, Path::new("../secret")).is_err());
        let before = of(&dir.path().join("secret"));
        assert_eq!(settle(&root, of(&root).unwrap()).unwrap(), 0);
        assert!(make_dirs(&root, &root.join("up/new")).is_err());
        assert!(!dir.path().join("new").exists());
        if running_as_root() {
            assert_eq!(settle(&root, (4000, 4000)).unwrap(), 2);
            assert_eq!(of(&root.join("up")), Some((4000, 4000)));
        }
        assert_eq!(of(&dir.path().join("secret")), before);
    }
}
