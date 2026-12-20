use std::path::Path;

use serde::Serialize;

use crate::Result;
use crate::files::VolumeFiles;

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
    walk(files, &base, &needle, contents, limit, &mut found);
    Ok(found)
}

fn walk(
    files: &VolumeFiles,
    dir: &Path,
    needle: &str,
    contents: bool,
    limit: usize,
    found: &mut Vec<Found>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        if found.len() >= limit {
            return;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().to_lowercase();
        let mut matches = usize::from(name.contains(needle));
        if contents
            && meta.is_file()
            && meta.len() <= MAX_CONTENT_BYTES
            && let Ok(text) = std::fs::read_to_string(&path)
        {
            matches += text.to_lowercase().matches(needle).count();
        }
        if matches > 0 {
            found.push(Found {
                path: files.inside(&path),
                directory: meta.is_dir(),
                bytes: meta.len(),
                matches,
            });
        }
        if meta.is_dir() {
            walk(files, &path, needle, contents, limit, found);
        }
    }
}

pub fn directory_sizes(files: &VolumeFiles, root: &str) -> Result<Vec<Size>> {
    let base = files.real_dir(root)?;
    let mut sizes: Vec<Size> = std::fs::read_dir(&base)?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| Size {
            path: files.inside(&e.path()),
            bytes: crate::trash::size_of(&e.path()),
        })
        .collect();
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
