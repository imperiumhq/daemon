use std::path::Path;

pub fn parse(user: &str) -> Option<(u32, u32)> {
    let (uid, gid) = match user.split_once(':') {
        Some((u, g)) => (u, g),
        None => (user, user),
    };
    Some((uid.parse().ok()?, gid.parse().ok()?))
}

pub fn running_as_root() -> bool {
    nix::unistd::geteuid().is_root()
}

pub fn chown_tree(root: &Path, uid: u32, gid: u32) -> std::io::Result<usize> {
    let mut changed = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = std::fs::symlink_metadata(&path)?;
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != uid || meta.gid() != gid {
            std::os::unix::fs::lchown(&path, Some(uid), Some(gid))?;
            changed += 1;
        }
        if meta.is_dir() {
            for entry in std::fs::read_dir(&path)? {
                stack.push(entry?.path());
            }
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_parse_as_numbers_only() {
        assert_eq!(parse("988"), Some((988, 988)));
        assert_eq!(parse("988:1000"), Some((988, 1000)));
        assert_eq!(parse("container"), None);
        assert_eq!(parse("0"), Some((0, 0)));
    }

    #[test]
    fn chowning_to_yourself_changes_nothing() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        std::fs::write(dir.path().join("a/b/c"), b"x").unwrap();
        let meta = std::fs::metadata(dir.path()).unwrap();
        assert_eq!(chown_tree(dir.path(), meta.uid(), meta.gid()).unwrap(), 0);
    }
}
