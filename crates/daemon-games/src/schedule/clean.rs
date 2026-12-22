use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, Instant};

use regex::Regex;

use crate::files::VolumeFiles;
use crate::within::{Order, walk};
use crate::{Error, Result};

pub const MAX_PATTERNS: usize = 50;
pub const TIME_LIMIT: Duration = Duration::from_secs(5 * 60);
const LONGEST: usize = 1000;
const MAX_PARTS: usize = 64;
const MAX_ANY: usize = 3;
const LONGEST_PATH: usize = 4000;

enum Part {
    Any,
    Name(Regex),
}

pub struct Pattern(Vec<Part>);

impl Pattern {
    pub fn parse(text: &str) -> Result<Self> {
        let bad = |why: &str| {
            let shown: String = text.chars().take(100).collect();
            Error::Invalid(format!(
                "{shown:?} can't be used to pick files to delete{why}"
            ))
        };
        if text.contains('\0') || text.len() > LONGEST {
            return Err(bad(""));
        }
        let mut names: Vec<&str> = text
            .trim()
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        names.dedup_by(|a, b| *a == "**" && *b == "**");
        if names.len() > MAX_PARTS {
            return Err(bad(&format!(": it has more than {MAX_PARTS} folders")));
        }
        let mut parts = Vec::new();
        for (n, part) in names.iter().enumerate() {
            match *part {
                ".." => return Err(bad("")),
                "**" if n + 1 < names.len() => parts.push(Part::Any),
                part => {
                    let mut pattern = String::from("(?s)^");
                    let mut last = ' ';
                    for c in part.chars() {
                        match c {
                            '*' if last == '*' => {}
                            '*' => pattern.push_str(".*"),
                            '?' => pattern.push('.'),
                            c => pattern.push_str(&regex::escape(&c.to_string())),
                        }
                        last = c;
                    }
                    pattern.push('$');
                    parts.push(Part::Name(Regex::new(&pattern).map_err(|_| bad(""))?));
                }
            }
        }
        if parts.is_empty() {
            return Err(bad(""));
        }
        if parts.iter().filter(|p| matches!(p, Part::Any)).count() > MAX_ANY {
            return Err(bad(&format!(": use ** at most {MAX_ANY} times")));
        }
        Ok(Pattern(parts))
    }

    fn reach(&self, at: usize, places: &mut Vec<usize>) {
        if places.contains(&at) {
            return;
        }
        places.push(at);
        if matches!(self.0.get(at), Some(Part::Any)) {
            self.reach(at + 1, places);
        }
    }

    fn step(&self, from: &[usize], name: &str) -> Option<Vec<usize>> {
        let mut places = Vec::new();
        for at in from {
            match self.0.get(*at) {
                Some(Part::Any) => self.reach(*at, &mut places),
                Some(Part::Name(wanted)) if wanted.is_match(name) => {
                    if at + 1 == self.0.len() {
                        return None;
                    }
                    self.reach(at + 1, &mut places);
                }
                _ => {}
            }
        }
        Some(places)
    }
}

pub fn delete(files: &VolumeFiles, patterns: &[String], within: Duration) -> Result<usize> {
    let patterns = patterns
        .iter()
        .map(|text| Pattern::parse(text))
        .collect::<Result<Vec<_>>>()?;
    let began = Instant::now();
    let first = patterns.iter().map(|pattern| {
        let mut places = Vec::new();
        pattern.reach(0, &mut places);
        places
    });
    let mut levels: Vec<Vec<Vec<usize>>> = vec![first.collect()];
    let mut gone = 0;
    let mut trouble = None;
    let done = walk(&files.folder(files.root())?, Order::Names, &mut |seen| {
        if began.elapsed() >= within {
            return Err(ErrorKind::TimedOut.into());
        }
        levels.truncate(seen.inside.components().count());
        let (Some(name), Some(places)) = (seen.name.to_str(), levels.last()) else {
            return Ok(false);
        };
        let next: Option<Vec<Vec<usize>>> = patterns
            .iter()
            .zip(places)
            .map(|(pattern, from)| pattern.step(from, name))
            .collect();
        if let Some(next) = next {
            let wanted = seen.stat.is_dir() && next.iter().any(|places| !places.is_empty());
            if wanted && seen.inside.as_os_str().len() > LONGEST_PATH {
                trouble = Some(Error::Invalid("some folders are nested too deeply".into()));
                return Ok(false);
            }
            if wanted {
                levels.push(next);
            }
            return Ok(wanted);
        }
        let folder = seen.inside.parent().unwrap_or(Path::new(""));
        let Some(folder) = folder.to_str() else {
            return Ok(false);
        };
        match files.delete_all(&format!("/{folder}"), &[name.to_string()]) {
            Ok(_) => gone += 1,
            Err(e) => trouble = Some(e),
        }
        Ok(false)
    });
    let why = match (done, trouble) {
        (Err(e), _) if e.kind() == ErrorKind::TimedOut => {
            format!("it took longer than {} seconds", within.as_secs())
        }
        (Err(e), _) => e.to_string(),
        (Ok(()), Some(e)) => e.to_string(),
        (Ok(()), None) => return Ok(gone),
    };
    Err(Error::Runtime(format!(
        "not everything was deleted: {why} ({gone} deleted)"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delete(files: &VolumeFiles, patterns: &[String]) -> Result<usize> {
        super::delete(files, patterns, TIME_LIMIT)
    }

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
    fn many_stars_and_deep_folders_are_looked_at_once() {
        let (_dir, files) = volume();
        let mut at = daemon_core::safefs::Dir::open(files.root()).unwrap();
        for _ in 0..300 {
            at.make_dir("a".as_ref(), 0o755).unwrap();
            at = at.sub("a".as_ref()).unwrap();
        }
        at.create_new("x".as_ref(), 0o644).unwrap();
        let stars = |n: usize| format!("{}x", "**/".repeat(n));
        assert_eq!(Pattern::parse(&stars(300)).unwrap().0.len(), 2);
        assert_eq!(delete(&files, &["**/a/**/a/**/none".into()]).unwrap(), 0);
        assert!(delete(&files, &["**/a/**/a/**/a/**/x".into()]).is_err());
        let all: Vec<String> = std::iter::repeat_n(stars(2), MAX_PATTERNS).collect();
        assert_eq!(delete(&files, &all).unwrap(), 2);
        assert!(Pattern::parse(&"a/".repeat(MAX_PARTS + 1)).is_err());
        assert!(Pattern::parse(&"a".repeat(LONGEST + 1)).is_err());
        assert_eq!(delete(&files, &["a".into()]).unwrap(), 1);
    }

    #[test]
    fn a_name_is_only_visited_once_for_each_place_in_the_pattern() {
        let pattern = Pattern::parse("**/a/**/a/**/b").unwrap();
        let mut places = Vec::new();
        pattern.reach(0, &mut places);
        for _ in 0..1000 {
            places = pattern.step(&places, "a").unwrap();
            assert!(places.len() <= pattern.0.len(), "{places:?}");
        }
        assert!(pattern.step(&places, "b").is_none());
    }

    #[test]
    fn running_out_of_time_is_told() {
        let (_dir, files) = volume();
        let e = super::delete(&files, &["**/*.gz".into()], Duration::ZERO).unwrap_err();
        assert!(e.to_string().contains("not everything was deleted"), "{e}");
        assert!(there(&files, "logs/a.gz"));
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
