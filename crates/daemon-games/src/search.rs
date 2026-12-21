use std::io::Read;

use serde::Serialize;

use crate::Result;
use crate::files::VolumeFiles;
use crate::within::{Order, Spot, walk};

pub const MAX_CONTENT_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Found {
    pub path: String,
    pub directory: bool,
    pub bytes: u64,
    pub matches: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Size {
    pub path: String,
    pub bytes: u64,
}

pub fn search(
    files: &VolumeFiles,
    root: &str,
    query: &str,
    contents: bool,
    limit: usize,
) -> Result<Vec<Found>> {
    let base = files.real_dir(root)?;
    let needle = query.to_lowercase();
    let mut found = Vec::new();
    if needle.is_empty() {
        return Ok(found);
    }
    let done = walk(&files.folder(&base)?, Order::Names, &mut |seen| {
        if found.len() >= limit {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        let name = seen.name.to_string_lossy().to_lowercase();
        let mut matches = usize::from(name.contains(&needle));
        if contents && seen.stat.is_file() && seen.stat.size <= MAX_CONTENT_BYTES {
            let spot = Spot {
                dir: seen.dir.try_clone()?,
                name: seen.name.to_os_string(),
            };
            let mut text = String::new();
            let read = spot
                .read()
                .and_then(|file| file.take(MAX_CONTENT_BYTES).read_to_string(&mut text));
            if read.is_ok() {
                matches += text.to_lowercase().matches(&needle).count();
            }
        }
        if matches > 0 {
            found.push(Found {
                path: files.inside(&base.join(seen.inside)),
                directory: seen.stat.is_dir(),
                bytes: seen.stat.size,
                matches,
            });
        }
        Ok(true)
    });
    match done {
        Err(e) if e.kind() != std::io::ErrorKind::Interrupted => Err(e.into()),
        _ => Ok(found),
    }
}

pub fn directory_sizes(files: &VolumeFiles, root: &str) -> Result<Vec<Size>> {
    let base = files.real_dir(root)?;
    let dir = files.folder(&base)?;
    let mut sizes = Vec::new();
    for name in dir.names()? {
        let path = files.inside(&base.join(&name));
        let spot = Spot {
            dir: dir.try_clone()?,
            name,
        };
        if spot.is_dir() {
            sizes.push(Size {
                path,
                bytes: spot.size(),
            });
        }
    }
    sizes.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.path.cmp(&b.path)));
    Ok(sizes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn volume() -> (tempfile::TempDir, VolumeFiles) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap().join("vol");
        std::fs::create_dir_all(root.join("plugins/Essentials")).unwrap();
        std::fs::create_dir_all(root.join("world")).unwrap();
        std::fs::write(
            root.join("plugins/Essentials/config.yml"),
            "motd: hi\nmotd2: hey",
        )
        .unwrap();
        std::fs::write(root.join("world/level.dat"), vec![0u8; 100]).unwrap();
        std::fs::write(root.join("server.properties"), "motd=hi").unwrap();
        (dir, VolumeFiles::new(root))
    }

    #[test]
    fn finds_names_and_counts_matches_in_contents() {
        let (_dir, files) = volume();
        let by_name = search(&files, "/", "essentials", false, 50).unwrap();
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name[0].path, "/plugins/Essentials");
        let by_text = search(&files, "/", "MOTD", true, 50).unwrap();
        let config = by_text
            .iter()
            .find(|f| f.path == "/plugins/Essentials/config.yml")
            .unwrap();
        assert_eq!(config.matches, 2);
        assert_eq!(search(&files, "/", "motd", true, 1).unwrap().len(), 1);
    }

    #[test]
    fn biggest_folders_first() {
        let (_dir, files) = volume();
        let sizes = directory_sizes(&files, "/").unwrap();
        assert_eq!(sizes[0].path, "/world");
        assert_eq!(sizes[0].bytes, 100);
        assert_eq!(sizes[1].path, "/plugins");
    }
}
