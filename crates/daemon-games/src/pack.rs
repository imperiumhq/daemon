use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flate2::read::MultiGzDecoder;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use sha2::{Digest, Sha256};

use crate::{Error, Result};

pub const IGNORE_FILE: &str = ".pteroignore";

pub fn rules(volume: &Path, extra: &str) -> Result<Gitignore> {
    let mut builder = GitignoreBuilder::new(volume);
    let from_file = std::fs::read_to_string(volume.join(IGNORE_FILE)).unwrap_or_default();
    for line in from_file.lines().chain(extra.lines()) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        builder
            .add_line(None, line)
            .map_err(|e| Error::Invalid(format!("bad ignore rule {line:?}: {e}")))?;
    }
    builder
        .build()
        .map_err(|e| Error::Invalid(format!("bad ignore rules: {e}")))
}

fn ignored(rules: &Gitignore, path: &Path, dir: bool) -> bool {
    rules.matched_path_or_any_parents(path, dir).is_ignore()
}

pub fn walk(volume: &Path, rules: &Gitignore) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![volume.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = entries.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries.into_iter().rev() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if ignored(rules, &path, meta.is_dir()) {
                continue;
            }
            if meta.is_dir() {
                stack.push(path.clone());
            }
            out.push(path);
        }
    }
    out.sort();
    out
}

struct Hashing<W> {
    inner: W,
    hash: Sha256,
    bytes: u64,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packed {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
    pub files: usize,
}

pub fn pack(volume: &Path, extra_ignore: &str, out: &Path) -> Result<Packed> {
    let rules = rules(volume, extra_ignore)?;
    pack_with(volume, &rules, out)
}

pub fn pack_everything(volume: &Path, out: &Path) -> Result<Packed> {
    pack_with(volume, &Gitignore::empty(), out)
}

fn pack_with(volume: &Path, rules: &Gitignore, out: &Path) -> Result<Packed> {
    let paths = walk(volume, rules);
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = Hashing {
        inner: BufWriter::new(File::create(out)?),
        hash: Sha256::new(),
        bytes: 0,
    };
    let encoder = zstd::Encoder::new(file, 3)?;
    let mut builder = tar::Builder::new(encoder);
    builder.follow_symlinks(false);
    let mut files = 0;
    for path in &paths {
        let rel = path.strip_prefix(volume).unwrap_or(path);
        let meta = std::fs::symlink_metadata(path)?;
        if meta.is_dir() {
            builder.append_dir(rel, path)?;
        } else {
            builder.append_path_with_name(path, rel)?;
            files += 1;
        }
    }
    let mut hashing = builder.into_inner()?.finish()?;
    hashing.flush()?;
    Ok(Packed {
        path: out.to_path_buf(),
        bytes: hashing.bytes,
        sha256: hex::encode(hashing.hash.finalize()),
        files,
    })
}

const GZIP: [u8; 2] = [0x1f, 0x8b];

pub fn unpack(archive: &Path, volume: &Path) -> Result<usize> {
    let mut file = File::open(archive)?;
    let mut magic = [0u8; 2];
    let gzip = file.read(&mut magic)? == 2 && magic == GZIP;
    file.seek(SeekFrom::Start(0))?;
    if gzip {
        unpack_from(MultiGzDecoder::new(BufReader::new(file)), volume)
    } else {
        unpack_from(zstd::Decoder::new(file)?, volume)
    }
}

pub fn unpack_from(reader: impl Read, volume: &Path) -> Result<usize> {
    std::fs::create_dir_all(volume)?;
    let root = std::fs::canonicalize(volume)?;
    let mut entries = 0;
    let mut tar = tar::Archive::new(reader);
    tar.set_preserve_permissions(true);
    tar.set_overwrite(true);
    for entry in tar.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        if path.components().any(|c| {
            !matches!(
                c,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        }) {
            continue;
        }
        if let Some(parent) = root.join(&path).parent() {
            std::fs::create_dir_all(parent)?;
            if !std::fs::canonicalize(parent)?.starts_with(&root) {
                return Err(Error::Invalid(format!(
                    "{} leads outside the volume",
                    path.display()
                )));
            }
        }
        if entry.unpack_in(&root)? {
            entries += 1;
        }
    }
    Ok(entries)
}

pub fn clear(volume: &Path) -> Result<()> {
    let Ok(entries) = std::fs::read_dir(volume) else {
        return Ok(());
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        if std::fs::symlink_metadata(&path)?.is_dir() {
            std::fs::remove_dir_all(&path)?;
        } else {
            std::fs::remove_file(&path)?;
        }
    }
    Ok(())
}

pub fn sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(hex::encode(hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_without_ignored_files_and_unpacks() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(volume.join("world/region")).unwrap();
        std::fs::create_dir_all(volume.join("logs")).unwrap();
        std::fs::create_dir_all(volume.join("cache")).unwrap();
        std::fs::write(volume.join("world/region/r.0.0.mca"), vec![1u8; 2048]).unwrap();
        std::fs::write(volume.join("logs/latest.log"), b"noise").unwrap();
        std::fs::write(volume.join("cache/x.bin"), b"noise").unwrap();
        std::fs::write(volume.join("server.jar"), b"jar").unwrap();
        std::fs::write(volume.join(IGNORE_FILE), "logs/\n# comment\n").unwrap();

        let out = dir.path().join("out/b.tar.zst");
        let packed = pack(&volume, "cache", &out).unwrap();
        assert_eq!(packed.files, 3);
        assert_eq!(packed.sha256, sha256(&out).unwrap());
        assert_eq!(packed.bytes, std::fs::metadata(&out).unwrap().len());

        let restored = dir.path().join("restored");
        unpack(&out, &restored).unwrap();
        assert_eq!(
            std::fs::read(restored.join("world/region/r.0.0.mca")).unwrap(),
            vec![1u8; 2048]
        );
        assert!(!restored.join("logs/latest.log").exists());
        assert!(!restored.join("cache").exists());
        assert!(restored.join(IGNORE_FILE).exists());

        clear(&restored).unwrap();
        assert_eq!(std::fs::read_dir(&restored).unwrap().count(), 0);
    }

    #[test]
    fn backups_made_by_wings_unpack_too() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("wings.tar.gz");
        let gz = flate2::write::GzEncoder::new(
            File::create(&archive).unwrap(),
            flate2::Compression::fast(),
        );
        let mut tar = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_size(5);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "world/level.dat", &b"level"[..])
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap();

        let volume = dir.path().join("vol");
        assert_eq!(unpack(&archive, &volume).unwrap(), 1);
        assert_eq!(
            std::fs::read(volume.join("world/level.dat")).unwrap(),
            b"level"
        );
    }

    #[test]
    fn negated_rules_keep_files() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(volume.join("plugins")).unwrap();
        std::fs::write(volume.join("plugins/a.jar"), b"a").unwrap();
        std::fs::write(volume.join("plugins/keep.jar"), b"k").unwrap();
        let rules = rules(&volume, "plugins/*.jar\n!plugins/keep.jar").unwrap();
        let names: Vec<String> = walk(&volume, &rules)
            .iter()
            .map(|p| p.strip_prefix(&volume).unwrap().display().to_string())
            .collect();
        assert_eq!(names, vec!["plugins", "plugins/keep.jar"]);
    }
}
