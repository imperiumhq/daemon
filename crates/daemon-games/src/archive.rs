use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::files::VolumeFiles;
use crate::quota::Metered;
use crate::{Error, Result};

pub const MAX_EXTRACTED: u64 = 50 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    #[default]
    #[serde(alias = "tar.gz", alias = "tgz")]
    TarGz,
    #[serde(alias = "tar.zst")]
    TarZst,
    Tar,
    Zip,
    #[serde(alias = "tar.xz", alias = "txz")]
    TarXz,
    #[serde(alias = "tar.bz2", alias = "tbz2")]
    TarBz2,
    #[serde(rename = "7z", alias = "seven_z")]
    SevenZ,
}

impl Format {
    pub fn extension(self) -> &'static str {
        match self {
            Format::TarGz => "tar.gz",
            Format::TarZst => "tar.zst",
            Format::Tar => "tar",
            Format::Zip => "zip",
            Format::TarXz => "tar.xz",
            Format::TarBz2 => "tar.bz2",
            Format::SevenZ => "7z",
        }
    }

    pub fn guess(name: &str) -> Option<Format> {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            Some(Format::TarGz)
        } else if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") {
            Some(Format::TarZst)
        } else if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
            Some(Format::TarXz)
        } else if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2") || lower.ends_with(".tbz")
        {
            Some(Format::TarBz2)
        } else if lower.ends_with(".7z") {
            Some(Format::SevenZ)
        } else if lower.ends_with(".tar") {
            Some(Format::Tar)
        } else if lower.ends_with(".zip") || lower.ends_with(".jar") {
            Some(Format::Zip)
        } else {
            None
        }
    }
}

fn walk(path: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    out.push(path.to_path_buf());
    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(path)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .collect();
        entries.sort();
        for entry in entries {
            walk(&entry, out)?;
        }
    }
    Ok(())
}

fn relative(base: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(base).unwrap_or(path).to_path_buf()
}

pub fn compress(
    files: &VolumeFiles,
    root: &str,
    names: &[String],
    format: Format,
    name: Option<&str>,
) -> Result<String> {
    if names.is_empty() {
        return Err(Error::Invalid("nothing to compress".into()));
    }
    files.writable()?;
    let base = files.real_dir(root)?;
    let mut paths = Vec::new();
    for item in names {
        let path = files.real(&format!("{}/{}", root.trim_end_matches('/'), item))?;
        if std::fs::symlink_metadata(&path).is_err() {
            return Err(Error::Invalid(format!(
                "{} does not exist",
                files.inside(&path)
            )));
        }
        walk(&path, &mut paths)?;
    }

    let stamp = crate::crash::now();
    let archive_name = match name {
        Some(n) if !n.trim().is_empty() => {
            let n = n.trim();
            if n.contains('/') || n == ".." {
                return Err(Error::Invalid(format!("bad archive name {n:?}")));
            }
            if Format::guess(n).is_some() {
                n.to_string()
            } else {
                format!("{n}.{}", format.extension())
            }
        }
        _ => format!("archive-{stamp}.{}", format.extension()),
    };
    let target = base.join(&archive_name);
    if std::fs::symlink_metadata(&target).is_ok() {
        return Err(Error::Conflict(format!(
            "{} already exists",
            files.inside(&target)
        )));
    }
    let partial = base.join(format!(".{archive_name}.part"));
    let written = write_archive(files, &base, &paths, format, &partial);
    if let Err(e) = written {
        let bytes = std::fs::metadata(&partial).map(|m| m.len()).unwrap_or(0);
        let _ = std::fs::remove_file(&partial);
        files.shrink(bytes);
        return Err(quota(files, e));
    }
    std::fs::rename(&partial, &target)?;
    files.hand_over(&target);
    Ok(files.inside(&target))
}

fn quota(files: &VolumeFiles, e: Error) -> Error {
    match (&e, files.room()) {
        (Error::Io(io), Some(room)) if io.kind() == std::io::ErrorKind::QuotaExceeded => {
            room.full()
        }
        (Error::Io(io), _) if io.kind() == std::io::ErrorKind::StorageFull => {
            Error::Full("this node's disk is full".into())
        }
        _ => e,
    }
}

fn write_archive(
    files: &VolumeFiles,
    base: &Path,
    paths: &[PathBuf],
    format: Format,
    out: &Path,
) -> Result<()> {
    let file = BufWriter::new(Metered::new(File::create(out)?, files.room()));
    match format {
        Format::Zip => {
            let mut zip = zip::ZipWriter::new(file);
            for path in paths {
                let rel = relative(base, path);
                let name = rel.to_string_lossy().replace('\\', "/");
                let meta = std::fs::symlink_metadata(path)?;
                let options = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated)
                    .unix_permissions(std::os::unix::fs::PermissionsExt::mode(&meta.permissions()));
                if meta.is_dir() {
                    zip.add_directory(format!("{name}/"), options)
                        .map_err(|e| Error::Runtime(e.to_string()))?;
                } else if meta.file_type().is_symlink() {
                    let target = std::fs::read_link(path)?;
                    zip.add_symlink(name, target.to_string_lossy(), options)
                        .map_err(|e| Error::Runtime(e.to_string()))?;
                } else {
                    zip.start_file(name, options)
                        .map_err(|e| Error::Runtime(e.to_string()))?;
                    std::io::copy(&mut File::open(path)?, &mut zip)?;
                }
            }
            zip.finish().map_err(|e| Error::Runtime(e.to_string()))?;
        }
        Format::Tar => tar_into(base, paths, file)?.flush()?,
        Format::TarGz => {
            let gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            tar_into(base, paths, gz)?.finish()?.flush()?;
        }
        Format::TarZst => {
            let zst = zstd::Encoder::new(file, 3)?;
            tar_into(base, paths, zst)?.finish()?.flush()?;
        }
        Format::TarXz => {
            let xz = lzma_rust2::XzWriter::new(file, lzma_rust2::XzOptions::with_preset(6))?;
            tar_into(base, paths, xz)?.finish()?.flush()?;
        }
        Format::TarBz2 => {
            let bz = bzip2::write::BzEncoder::new(file, bzip2::Compression::default());
            tar_into(base, paths, bz)?.finish()?.flush()?;
        }
        Format::SevenZ => {
            return Err(Error::Invalid(
                "7z archives can be opened but not made; pick zip or a tar format".into(),
            ));
        }
    }
    Ok(())
}

fn tar_into<W: Write>(base: &Path, paths: &[PathBuf], out: W) -> Result<W> {
    let mut builder = tar::Builder::new(out);
    builder.follow_symlinks(false);
    for path in paths {
        let rel = relative(base, path);
        let meta = std::fs::symlink_metadata(path)?;
        if meta.is_dir() {
            builder.append_dir(&rel, path)?;
        } else {
            builder.append_path_with_name(path, &rel)?;
        }
    }
    Ok(builder.into_inner()?)
}

fn safe(rel: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for part in rel.components() {
        match part {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            _ => return None,
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

pub fn decompress(files: &VolumeFiles, root: &str, file: &str) -> Result<usize> {
    let archive = files.real(&format!("{}/{}", root.trim_end_matches('/'), file))?;
    let format = Format::guess(file)
        .ok_or_else(|| Error::Invalid(format!("{file} isn't an archive this daemon can open")))?;
    let meta = std::fs::symlink_metadata(&archive)
        .map_err(|_| Error::Invalid(format!("{} does not exist", files.inside(&archive))))?;
    if !meta.is_file() {
        return Err(Error::Invalid(format!(
            "{} isn't a file",
            files.inside(&archive)
        )));
    }
    files.writable()?;
    let dest = files.real_dir(root)?;
    let reader = BufReader::new(File::open(&archive)?);
    let unpacked = match format {
        Format::Zip => unzip(files, reader, &dest),
        Format::Tar => untar(files, reader, &dest),
        Format::TarGz => untar(files, flate2::read::GzDecoder::new(reader), &dest),
        Format::TarZst => untar(files, zstd::Decoder::new(reader)?, &dest),
        Format::TarXz => untar(files, lzma_rust2::XzReader::new(reader, true), &dest),
        Format::TarBz2 => untar(files, bzip2::read::MultiBzDecoder::new(reader), &dest),
        Format::SevenZ => un7z(files, File::open(&archive)?, &dest),
    };
    unpacked.map_err(|e| quota(files, e))
}

fn un7z(files: &VolumeFiles, file: File, dest: &Path) -> Result<usize> {
    let mut archive = sevenz_rust2::ArchiveReader::new(file, sevenz_rust2::Password::empty())
        .map_err(|e| Error::Invalid(format!("couldn't read the 7z archive: {e}")))?;
    let total: u64 = archive.archive().files.iter().map(|f| f.size()).sum();
    if total > MAX_EXTRACTED {
        return Err(Error::Invalid("the archive holds more than 50 GiB".into()));
    }
    let mut count = 0;
    let mut failed = None;
    archive
        .for_each_entries(|entry, reader| {
            let Some(rel) = safe(Path::new(entry.name())) else {
                std::io::copy(reader, &mut std::io::sink())?;
                return Ok(true);
            };
            let target = match place(files, dest, &rel) {
                Ok(t) => t,
                Err(e) => {
                    failed = Some(e);
                    return Ok(false);
                }
            };
            let put = if entry.is_directory() {
                files.make_dirs(&target)
            } else {
                fill(files, &target, &mut reader.take(entry.size()))
            };
            if let Err(e) = put {
                failed = Some(e);
                return Ok(false);
            }
            count += 1;
            Ok(true)
        })
        .map_err(|e| Error::Invalid(format!("couldn't unpack the 7z archive: {e}")))?;
    match failed {
        Some(e) => Err(e),
        None => Ok(count),
    }
}

fn fill(files: &VolumeFiles, target: &Path, reader: &mut dyn Read) -> Result<()> {
    if let Some(parent) = target.parent() {
        files.make_dirs(parent)?;
    }
    replace(files, target);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)?;
    let mut out = Metered::new(file, files.room());
    let copied = std::io::copy(reader, &mut out);
    files.hand_over(target);
    copied?;
    Ok(())
}

fn replace(files: &VolumeFiles, target: &Path) {
    let before = std::fs::symlink_metadata(target)
        .map(|m| m.len())
        .unwrap_or(0);
    if std::fs::remove_file(target).is_ok() {
        files.shrink(before);
    }
}

fn place(files: &VolumeFiles, dest: &Path, rel: &Path) -> Result<PathBuf> {
    let target = dest.join(rel);
    let shown = files.inside(&target);
    files.real_new(&shown)
}

fn untar<R: Read>(files: &VolumeFiles, reader: R, dest: &Path) -> Result<usize> {
    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(true);
    archive.set_overwrite(true);
    let mut count = 0;
    let mut total = 0u64;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let Some(rel) = safe(&entry.path()?) else {
            continue;
        };
        total = total.saturating_add(entry.size());
        if total > MAX_EXTRACTED {
            return Err(Error::Invalid("the archive holds more than 50 GiB".into()));
        }
        let kind = entry.header().entry_type();
        if kind.is_hard_link() {
            continue;
        }
        let target = place(files, dest, &rel)?;
        if let Some(parent) = target.parent() {
            files.make_dirs(parent)?;
            let real_parent = std::fs::canonicalize(parent)?;
            if !real_parent.starts_with(files.root()) {
                return Err(Error::Invalid(format!(
                    "{} leads outside the server's files",
                    rel.display()
                )));
            }
        }
        if kind.is_file() {
            replace(files, &target);
        }
        files.grow(entry.size())?;
        entry.unpack_in(dest)?;
        files.hand_over(&target);
        count += 1;
    }
    Ok(count)
}

fn unzip<R: Read + std::io::Seek>(files: &VolumeFiles, reader: R, dest: &Path) -> Result<usize> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| Error::Invalid(e.to_string()))?;
    let mut count = 0;
    let mut total = 0u64;
    for i in 0..archive.len() {
        let mut item = archive
            .by_index(i)
            .map_err(|e| Error::Invalid(e.to_string()))?;
        let Some(rel) = item.enclosed_name().and_then(|n| safe(&n)) else {
            continue;
        };
        total = total.saturating_add(item.size());
        if total > MAX_EXTRACTED {
            return Err(Error::Invalid("the archive holds more than 50 GiB".into()));
        }
        let target = place(files, dest, &rel)?;
        if item.is_dir() {
            files.make_dirs(&target)?;
        } else if item.is_symlink() {
            continue;
        } else {
            let mode = item.unix_mode();
            fill(files, &target, &mut item)?;
            if let Some(mode) = mode {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode & 0o777))?;
            }
        }
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn volume() -> (tempfile::TempDir, VolumeFiles) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap().join("vol");
        std::fs::create_dir_all(root.join("world/region")).unwrap();
        std::fs::write(root.join("world/level.dat"), b"level").unwrap();
        std::fs::write(root.join("world/region/r.0.0.mca"), vec![7u8; 4096]).unwrap();
        std::fs::write(root.join("server.properties"), b"motd=hi").unwrap();
        (dir, VolumeFiles::new(root))
    }

    #[test]
    fn archives_open_into_the_folder_that_was_asked_for() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let files = VolumeFiles::new(root.clone());
        files.write("/downloads/a.txt", b"a").unwrap();
        compress(
            &files,
            "/downloads",
            &["a.txt".into()],
            Format::Zip,
            Some("pack"),
        )
        .unwrap();
        assert_eq!(decompress(&files, "/", "downloads/pack.zip").unwrap(), 1);
        assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"a");
    }

    #[test]
    fn every_format_round_trips() {
        for format in [
            Format::TarGz,
            Format::TarZst,
            Format::Tar,
            Format::Zip,
            Format::TarXz,
            Format::TarBz2,
        ] {
            let (_dir, files) = volume();
            let made = compress(
                &files,
                "/",
                &["world".into(), "server.properties".into()],
                format,
                Some("snap"),
            )
            .unwrap();
            assert_eq!(made, format!("/snap.{}", format.extension()));
            std::fs::remove_dir_all(files.root().join("world")).unwrap();
            std::fs::remove_file(files.root().join("server.properties")).unwrap();
            let count = decompress(&files, "/", &made).unwrap();
            assert!(count >= 4, "{format:?} gave {count}");
            assert_eq!(
                std::fs::read(files.root().join("world/region/r.0.0.mca")).unwrap(),
                vec![7u8; 4096]
            );
            assert_eq!(
                std::fs::read(files.root().join("server.properties")).unwrap(),
                b"motd=hi"
            );
        }
    }

    #[test]
    fn archives_from_a_subfolder_keep_relative_names() {
        let (_dir, files) = volume();
        let made = compress(&files, "/world", &["region".into()], Format::Zip, None).unwrap();
        assert!(made.starts_with("/world/archive-"));
        std::fs::remove_dir_all(files.root().join("world/region")).unwrap();
        decompress(&files, "/world", made.trim_start_matches("/world/")).unwrap();
        assert!(files.root().join("world/region/r.0.0.mca").exists());
    }

    #[test]
    fn entries_cannot_climb_out() {
        let (dir, files) = volume();
        let mut raw = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut raw);
            let mut header = tar::Header::new_gnu();
            header.set_size(4);
            header.set_mode(0o644);
            header.set_cksum();
            let bytes = header.as_mut_bytes();
            bytes[..13].copy_from_slice(b"../escape.txt");
            let mut header = tar::Header::from_byte_slice(bytes).clone();
            header.set_cksum();
            builder.append(&header, &b"evil"[..]).unwrap();
            builder.finish().unwrap();
        }
        std::fs::write(files.root().join("bad.tar"), raw).unwrap();
        decompress(&files, "/", "bad.tar").unwrap();
        assert!(!dir.path().join("escape.txt").exists());

        std::os::unix::fs::symlink(dir.path(), files.root().join("up")).unwrap();
        let mut raw = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut raw);
            let mut header = tar::Header::new_gnu();
            header.set_size(4);
            header.set_mode(0o644);
            header.set_path("up/through.txt").unwrap();
            header.set_cksum();
            builder.append(&header, &b"evil"[..]).unwrap();
            builder.finish().unwrap();
        }
        std::fs::write(files.root().join("link.tar"), raw).unwrap();
        assert!(decompress(&files, "/", "link.tar").is_err());
        assert!(!dir.path().join("through.txt").exists());
    }

    #[test]
    fn seven_zip_archives_open_but_are_not_made() {
        let (_dir, files) = volume();
        std::fs::create_dir_all(files.root().join("up")).unwrap();
        std::fs::write(
            files.root().join("up/sample.7z"),
            include_bytes!("testdata/sample.7z"),
        )
        .unwrap();
        assert_eq!(decompress(&files, "/up", "sample.7z").unwrap(), 4);
        assert_eq!(
            std::fs::read(files.root().join("up/world/region/r.0.0.mca")).unwrap(),
            vec![7u8; 4096]
        );
        assert_eq!(
            std::fs::read(files.root().join("up/server.properties")).unwrap(),
            b"motd=hi"
        );
        assert!(compress(&files, "/", &["up".into()], Format::SevenZ, None).is_err());
        assert_eq!(Format::guess("Pack.7Z"), Some(Format::SevenZ));
        assert_eq!(Format::guess("x.tar.xz"), Some(Format::TarXz));
        assert_eq!(Format::guess("x.tbz2"), Some(Format::TarBz2));
    }

    #[test]
    fn unknown_archives_are_refused() {
        let (_dir, files) = volume();
        assert!(decompress(&files, "/", "server.properties").is_err());
        assert_eq!(Format::guess("x.TGZ"), Some(Format::TarGz));
        assert_eq!(Format::guess("plugin.jar"), Some(Format::Zip));
    }
}
