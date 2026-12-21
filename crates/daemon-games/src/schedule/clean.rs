use daemon_core::safefs::Dir;
use regex::Regex;
use std::collections::BTreeSet;

use crate::files::VolumeFiles;
use crate::{Error, Result};

pub const MAX_PATTERNS: usize = 50;
const DEEPEST: usize = 64;

enum Part {
    Any,
    Name(Regex),
}

pub struct Pattern(Vec<Part>);

impl Pattern {
    pub fn parse(text: &str) -> Result<Self> {
        let bad = || Error::Invalid(format!("{text:?} can't be used to pick files to delete"));
        if text.contains('\0') || text.len() > 1000 {
            return Err(bad());
        }
        let names: Vec<&str> = text
            .trim()
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        let mut parts = Vec::new();
        for (n, part) in names.iter().enumerate() {
            match *part {
                ".." => return Err(bad()),
                "**" if n + 1 < names.len() => parts.push(Part::Any),
                part => {
                    let mut pattern = String::from("(?s)^");
                    for c in part.chars() {
                        match c {
                            '*' => pattern.push_str(".*"),
                            '?' => pattern.push('.'),
                            c => pattern.push_str(&regex::escape(&c.to_string())),
                        }
                    }
                    pattern.push('$');
                    parts.push(Part::Name(Regex::new(&pattern).map_err(|_| bad())?));
                }
            }
        }
        if parts.is_empty() {
            return Err(bad());
        }
        Ok(Pattern(parts))
    }
}

fn find(dir: &Dir, at: &str, parts: &[Part], deep: usize, found: &mut BTreeSet<(String, String)>) {
    let Some((part, rest)) = parts.split_first() else {
        return;
    };
    if deep > DEEPEST {
        return;
    }
    if matches!(part, Part::Any) {
        find(dir, at, rest, deep, found);
    }
    let Ok(names) = dir.names() else {
        return;
    };
    for name in names {
        let folder = dir.stat(&name).is_ok_and(|s| s.is_dir());
        let next = |parts: &[Part], inside: &str, found: &mut BTreeSet<_>| {
            if let Ok(sub) = dir.sub(&name) {
                find(&sub, inside, parts, deep + 1, found);
            }
        };
        let Some(name) = name.to_str() else {
            continue;
        };
        let inside = format!("{at}/{name}");
        match part {
            Part::Any if folder => next(parts, &inside, found),
            Part::Any => {}
            Part::Name(wanted) if !wanted.is_match(name) => {}
            Part::Name(_) if rest.is_empty() => {
                found.insert((at.to_string(), name.to_string()));
            }
            Part::Name(_) if folder => next(rest, &inside, found),
            Part::Name(_) => {}
        }
    }
}

pub fn delete(files: &VolumeFiles, patterns: &[String]) -> Result<usize> {
    let mut found = BTreeSet::new();
    let top = files.folder(files.root())?;
    for pattern in patterns {
        find(&top, "", &Pattern::parse(pattern)?.0, 0, &mut found);
    }
    let mut gone = 0;
    let mut trouble = None;
    for (at, name) in found {
        let path = files.root().join(at.trim_start_matches('/')).join(&name);
        if !files.there(&path) {
            continue;
        }
        match files.delete_all(&at, &[name]) {
            Ok(_) => gone += 1,
            Err(e) => trouble = Some(e),
        }
    }
    match trouble {
        Some(e) => Err(e),
        None => Ok(gone),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn volume() -> (tempfile::TempDir, VolumeFiles) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap().join("vol");
        for file in [
            "logs/a.gz",
            "logs/b.gz",
            "logs/latest.log",
            "logs/old/c.gz",
            "cache/x/y",
            "world/cache/keep",
            "server.jar",
        ] {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"x").unwrap();
        }
        (dir, VolumeFiles::new(root))
    }

    fn there(files: &VolumeFiles, name: &str) -> bool {
        files.root().join(name).exists()
    }

    #[test]
    fn only_what_matches_is_deleted() {
        let (_dir, files) = volume();
        let gone = delete(&files, &["logs/*.gz".into(), "/cache".into()]).unwrap();
        assert_eq!(gone, 3);
        assert!(!there(&files, "logs/a.gz") && !there(&files, "cache"));
        for kept in [
            "logs/latest.log",
            "logs/old/c.gz",
            "world/cache/keep",
            "server.jar",
        ] {
            assert!(there(&files, kept), "{kept}");
        }
        assert_eq!(delete(&files, &["nothing/*".into()]).unwrap(), 0);
    }

    #[test]
    fn two_stars_look_in_every_folder() {
        let (_dir, files) = volume();
        assert_eq!(delete(&files, &["**/*.gz".into()]).unwrap(), 3);
        assert_eq!(delete(&files, &["**/cache".into()]).unwrap(), 2);
        assert_eq!(delete(&files, &["logs/**".into()]).unwrap(), 2);
        assert!(there(&files, "server.jar"));
    }

    #[test]
    fn nothing_outside_the_server_is_touched() {
        let (dir, files) = volume();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"x").unwrap();
        std::os::unix::fs::symlink(&outside, files.root().join("link")).unwrap();
        assert_eq!(delete(&files, &["link/*".into()]).unwrap(), 0);
        assert_eq!(delete(&files, &["**/secret".into()]).unwrap(), 0);
        assert!(outside.join("secret").exists());
        for bad in ["../outside", "logs/../../x", "", "/"] {
            assert!(Pattern::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn letters_with_a_meaning_in_patterns_are_plain() {
        let (_dir, files) = volume();
        std::fs::write(files.root().join("a+b(1).txt"), b"x").unwrap();
        std::fs::write(files.root().join("aab1.txt"), b"x").unwrap();
        assert_eq!(delete(&files, &["a+b(?).txt".into()]).unwrap(), 1);
        assert!(there(&files, "aab1.txt"));
    }
}
