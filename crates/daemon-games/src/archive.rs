use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::files::VolumeFiles;
use crate::paths::{Paths, told};
use crate::quota::Metered;
use crate::within::{Last, Order, Spot, walk_all};
use crate::{Error, Result};

pub const MAX_EXTRACTED: u64 = 50 * 1024 * 1024 * 1024;
const MOST_MEMORY_KB: u32 = 256 * 1024;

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
    Gz,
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
            Format::Gz => "gz",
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
        } else if lower.ends_with(".gz") {
            Some(Format::Gz)
        } else {
            None
        }
    }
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
    let mut paths = Paths::up_to(crate::paths::SELECTION);
    for item in names {
        let path = files.real(&format!("{}/{}", root.trim_end_matches('/'), item))?;
        let spot = files.at(&path)?;
        if !spot.exists() {
            return Err(Error::Invalid(format!(
                "{} does not exist",
                files.inside(&path)
            )));
        }
        paths.keep(path.clone()).map_err(told)?;
        if spot.is_dir() {
            let first = paths.all.len();
            walk_all(&spot.folder()?, Order::Any, &mut |seen| {
                paths.keep(path.join(seen.inside))?;
                Ok(true)
            })
            .map_err(told)?;
            paths.all[first..].sort();
        }
    }
    let paths = paths.all;

    let stamp = crate::crash::now();
    let archive_name = match name {
        Some(n) if !n.trim().is_empty() => {
            let n = n.trim();
            if n.contains('/') || n == ".." {
                return Err(Error::Invalid(format!("bad archive name {n:?}")));
            }
            if Format::guess(n).is_some_and(|f| f != Format::Gz) {
                n.to_string()
            } else {
                format!("{n}.{}", format.extension())
            }
        }
        _ => format!("archive-{stamp}.{}", format.extension()),
    };
    let target = base.join(&archive_name);
    let spot = files.at(&target)?;
    if spot.exists() {
        return Err(Error::Conflict(format!(
            "{} already exists",
            files.inside(&target)
        )));
    }
    let partial = spot.beside(format!(".{archive_name}.part"))?;
    let written = write_archive(files, &base, &paths, format, &partial);
    if let Err(e) = written {
        let bytes = partial.bytes();
        let _ = partial.remove_file();
        files.shrink(bytes);
        return Err(quota(files, e));
    }
    partial.rename(&spot)?;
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
    out: &Spot,
) -> Result<()> {
    let file = BufWriter::new(Metered::new(out.fresh(0o644)?, files.room()));
    match format {
        Format::Zip => {
            let mut zip = zip::ZipWriter::new(file);
            for path in paths {
                let name = relative(base, path).to_string_lossy().replace('\\', "/");
                let spot = files.at(path)?;
                let stat = spot.stat()?;
                let options = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated)
                    .unix_permissions(stat.mode);
                if stat.is_dir() {
                    zip.add_directory(format!("{name}/"), options)
                        .map_err(|e| Error::Runtime(e.to_string()))?;
                } else if stat.is_symlink() {
                    let target = spot.read_link()?;
                    zip.add_symlink(name, target.to_string_lossy(), options)
                        .map_err(|e| Error::Runtime(e.to_string()))?;
                } else if stat.is_file() {
                    let mut source = spot.read()?;
                    zip.start_file(name, options)
                        .map_err(|e| Error::Runtime(e.to_string()))?;
                    std::io::copy(&mut source, &mut zip)?;
                }
            }
            zip.finish().map_err(|e| Error::Runtime(e.to_string()))?;
        }
        Format::Tar => tar_into(files, base, paths, file)?.flush()?,
        Format::TarGz => {
            let gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            tar_into(files, base, paths, gz)?.finish()?.flush()?;
        }
        Format::TarZst => {
            let zst = zstd::Encoder::new(file, 3)?;
            tar_into(files, base, paths, zst)?.finish()?.flush()?;
        }
        Format::TarXz => {
            let xz = lzma_rust2::XzWriter::new(file, lzma_rust2::XzOptions::with_preset(6))?;
            tar_into(files, base, paths, xz)?.finish()?.flush()?;
        }
        Format::TarBz2 => {
            let bz = bzip2::write::BzEncoder::new(file, bzip2::Compression::default());
            tar_into(files, base, paths, bz)?.finish()?.flush()?;
        }
        Format::SevenZ | Format::Gz => {
            return Err(Error::Invalid(
                "7z and gz files can be opened but not made; pick zip or a tar format".into(),
            ));
        }
    }
    Ok(())
}

fn tar_into<W: Write>(files: &VolumeFiles, base: &Path, paths: &[PathBuf], out: W) -> Result<W> {
    let mut builder = tar::Builder::new(out);
    builder.follow_symlinks(false);
    for path in paths {
        let rel = relative(base, path);
        let spot = files.at(path)?;
        let Some(mut header) = crate::pack::header(&spot)? else {
            continue;
        };
        let kind = header.entry_type();
        if kind.is_dir() {
            builder.append_data(&mut header, &rel, std::io::empty())?;
        } else if kind.is_symlink() {
            builder.append_link(&mut header, &rel, spot.read_link()?)?;
        } else {
            builder.append_file(&rel, &mut spot.read()?)?;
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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Unpacked {
    pub entries: usize,
    pub skipped: usize,
}

struct Opening<'a> {
    files: &'a VolumeFiles,
    dest: PathBuf,
    keep: bool,
    done: Unpacked,
}

pub fn decompress(files: &VolumeFiles, root: &str, file: &str) -> Result<usize> {
    unpack(files, root, file, true).map(|done| done.entries)
}

pub fn unpack(files: &VolumeFiles, root: &str, file: &str, overwrite: bool) -> Result<Unpacked> {
    let archive = files.real(&format!("{}/{}", root.trim_end_matches('/'), file))?;
    let format = Format::guess(file)
        .ok_or_else(|| Error::Invalid(format!("{file} isn't an archive this daemon can open")))?;
    let spot = files.at(&archive)?;
    let stat = spot
        .stat()
        .map_err(|_| Error::Invalid(format!("{} does not exist", files.inside(&archive))))?;
    if !stat.is_file() {
        return Err(Error::Invalid(format!(
            "{} isn't a file",
            files.inside(&archive)
        )));
    }
    files.writable()?;
    let mut into = Opening {
        files,
        dest: files.real_dir(root)?,
        keep: !overwrite,
        done: Unpacked::default(),
    };
    let reader = BufReader::new(spot.read()?);
    let unpacked = match format {
        Format::Zip => into.unzip(reader),
        Format::Tar => into.untar(reader),
        Format::TarGz => into.untar(flate2::read::MultiGzDecoder::new(reader)),
        Format::TarZst => into.untar(zstd::Decoder::new(reader)?),
        Format::TarXz => into.untar(lzma_rust2::XzReader::new_mem_limit(
            reader,
            true,
            MOST_MEMORY_KB,
        )),
        Format::TarBz2 => into.untar(bzip2::read::MultiBzDecoder::new(reader)),
        Format::SevenZ => into.un7z(spot.read()?),
        Format::Gz => into.gunzip(&archive, flate2::read::MultiGzDecoder::new(reader)),
    };
    unpacked.map_err(|e| quota(files, e))?;
    Ok(into.done)
}

fn too_much() -> Error {
    Error::Invalid("the archive holds more than 50 GiB".into())
}

impl Opening<'_> {
    fn folder(&self, rel: &Path) -> Result<PathBuf> {
        let shown = self.files.inside(&self.dest.join(rel));
        let target = self.files.find(&shown, Last::Follow)?;
        self.files.make_dirs(&target)?;
        Ok(target)
    }

    fn kept(&mut self, target: &Path) -> bool {
        let kept = self.keep && self.files.there(target);
        self.done.skipped += usize::from(kept);
        kept
    }

    fn gunzip(&mut self, archive: &Path, reader: impl Read) -> Result<()> {
        let name = archive.file_stem().unwrap_or_default();
        let target = place(self.files, &self.dest, Path::new(name))?;
        if self.kept(&target) {
            return Ok(());
        }
        let spot = self.files.at(&target)?;
        if spot.is_dir() {
            return Err(Error::Conflict(format!(
                "{} is a folder",
                self.files.inside(&target)
            )));
        }
        let partial = spot.beside(format!(".{}.part", uuid::Uuid::new_v4()))?;
        let mut out = Metered::new(partial.create(0o644)?, self.files.room());
        let copied = std::io::copy(&mut reader.take(MAX_EXTRACTED + 1), &mut out);
        let put = match copied {
            Ok(bytes) if bytes > MAX_EXTRACTED => Err(too_much()),
            Ok(_) => {
                replace(self.files, &spot);
                partial.rename(&spot).map_err(Error::Io)
            }
            Err(e) => Err(e.into()),
        };
        if let Err(e) = put {
            let _ = partial.remove_file();
            self.files.shrink(out.taken);
            return Err(e);
        }
        self.files.hand_over(&target);
        self.done.entries = 1;
        Ok(())
    }

    fn un7z(&mut self, file: File) -> Result<()> {
        let mut archive = sevenz_rust2::ArchiveReader::new_with_memory_limit(
            file,
            sevenz_rust2::Password::empty(),
            MOST_MEMORY_KB as usize,
        )
        .map_err(|e| Error::Invalid(format!("couldn't read the 7z archive: {e}")))?;
        archive.set_thread_count(1);
        let sizes = archive.archive().files.iter().map(|f| f.size());
        let total = sizes.fold(0u64, u64::saturating_add);
        if total > MAX_EXTRACTED {
            return Err(too_much());
        }
        let mut failed = None;
        archive
            .for_each_entries(|entry, reader| {
                let Some(rel) = safe(Path::new(entry.name())) else {
                    std::io::copy(reader, &mut std::io::sink())?;
                    return Ok(true);
                };
                let target = match place(self.files, &self.dest, &rel) {
                    Ok(t) => t,
                    Err(e) => {
                        failed = Some(e);
                        return Ok(false);
                    }
                };
                let put = if let Err(e) = self.files.writable() {
                    Err(e)
                } else if entry.is_directory() {
                    self.folder(&rel).map(|_| ())
                } else if self.kept(&target) {
                    std::io::copy(reader, &mut std::io::sink())?;
                    return Ok(true);
                } else {
                    fill(self.files, &target, &mut reader.take(entry.size()), 0o644)
                };
                if let Err(e) = put {
                    failed = Some(e);
                    return Ok(false);
                }
                self.done.entries += 1;
                Ok(true)
            })
            .map_err(|e| Error::Invalid(format!("couldn't unpack the 7z archive: {e}")))?;
        match failed {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn untar(&mut self, reader: impl Read) -> Result<()> {
        let files = self.files;
        let mut archive = tar::Archive::new(reader);
        let mut total = 0u64;
        for entry in archive.entries()? {
            files.writable()?;
            let mut entry = entry?;
            let Some(rel) = safe(&entry.path()?) else {
                continue;
            };
            total = total.saturating_add(entry.size());
            if total > MAX_EXTRACTED {
                return Err(too_much());
            }
            let kind = entry.header().entry_type();
            if kind.is_hard_link() {
                continue;
            }
            let mode = crate::pack::mode(&entry);
            if crate::pack::folder(&entry) {
                let target = self.folder(&rel)?;
                if target != files.root() {
                    files.at(&target)?.chmod(mode | 0o700)?;
                }
                self.done.entries += 1;
                continue;
            }
            let target = place(files, &self.dest, &rel)?;
            if self.kept(&target) {
                continue;
            }
            if let Some(parent) = target.parent() {
                files.make_dirs(parent)?;
            }
            let spot = files.at(&target)?;
            replace(files, &spot);
            files.grow(entry.size())?;
            if crate::pack::put(&mut entry, &spot)? {
                files.hand_over(&target);
                self.done.entries += 1;
            }
        }
        Ok(())
    }

    fn unzip(&mut self, reader: impl Read + std::io::Seek) -> Result<()> {
        let mut archive =
            zip::ZipArchive::new(reader).map_err(|e| Error::Invalid(e.to_string()))?;
        let mut total = 0u64;
        for i in 0..archive.len() {
            self.files.writable()?;
            let mut item = archive
                .by_index(i)
                .map_err(|e| Error::Invalid(e.to_string()))?;
            let Some(rel) = item.enclosed_name().and_then(|n| safe(&n)) else {
                continue;
            };
            total = total.saturating_add(item.size());
            if total > MAX_EXTRACTED {
                return Err(too_much());
            }
            let target = place(self.files, &self.dest, &rel)?;
            if item.is_dir() {
                self.folder(&rel)?;
            } else if item.is_symlink() || self.kept(&target) {
                continue;
            } else {
                let mode = item.unix_mode();
                fill(
                    self.files,
                    &target,
                    &mut item,
                    mode.unwrap_or(0o644) & 0o777,
                )?;
            }
            self.done.entries += 1;
        }
        Ok(())
    }
}

fn fill(files: &VolumeFiles, target: &Path, reader: &mut dyn Read, mode: u32) -> Result<()> {
    if let Some(parent) = target.parent() {
        files.make_dirs(parent)?;
    }
    let spot = files.at(target)?;
    replace(files, &spot);
    let file = spot.create(0o644)?;
    let permissions = std::os::unix::fs::PermissionsExt::from_mode(mode);
    let mut out = Metered::new(file, files.room());
    let copied = std::io::copy(reader, &mut out);
    files.hand_over(target);
    copied?;
    out.inner.set_permissions(permissions)?;
    Ok(())
}

fn replace(files: &VolumeFiles, spot: &Spot) {
    let before = spot.bytes();
    if spot.remove_file().is_ok() {
        files.shrink(before);
    }
}

fn place(files: &VolumeFiles, dest: &Path, rel: &Path) -> Result<PathBuf> {
    let target = dest.join(rel);
    let shown = files.inside(&target);
    files.real_new(&shown)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_archive_that_wants_too_much_memory_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let files = VolumeFiles::new(root.clone());
        std::fs::write(root.join("a.txt"), b"hello").unwrap();
        compress(
            &files,
            "/",
            &["a.txt".into()],
            Format::TarXz,
            Some("good.tar.xz"),
        )
        .unwrap();
        assert_eq!(decompress(&files, "/", "good.tar.xz").unwrap(), 1);
        let mut raw = std::fs::read(root.join("good.tar.xz")).unwrap();
        let len = (raw[12] as usize + 1) * 4;
        let filter = raw[12..12 + len]
            .windows(2)
            .position(|w| w == [0x21, 1])
            .unwrap();
        raw[12 + filter + 2] = 40;
        let mut crc = flate2::Crc::new();
        crc.update(&raw[12..12 + len - 4]);
        raw[12 + len - 4..12 + len].copy_from_slice(&crc.sum().to_le_bytes());
        std::fs::write(root.join("big.tar.xz"), raw).unwrap();
        let e = decompress(&files, "/", "big.tar.xz").unwrap_err();
        assert!(e.to_string().contains("memory"), "{e}");
    }

    #[test]
    fn too_many_files_are_not_compressed() {
        let (_dir, files) = volume();
        let make = |name| compress(&files, "/", &["world".into()], Format::Tar, Some(name));
        crate::paths::tests::with_most(3, || {
            let e = make("a.tar").unwrap_err();
            assert_eq!(e.status(), 400);
            assert!(e.to_string().contains("more than 3 files"), "{e}");
        });
        crate::paths::tests::with_most(4, || make("b.tar").unwrap());
        let names = files.list("/").unwrap();
        assert!(!names.iter().any(|f| f.name.contains("a.tar")));
    }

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
    fn a_link_with_the_name_of_an_unfinished_archive_is_replaced() {
        let (dir, files) = volume();
        let elsewhere = dir.path().join("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, files.root().join(".snap.zip.part")).unwrap();
        let names = ["server.properties".into()];
        compress(&files, "/", &names, Format::Zip, Some("snap")).unwrap();
        assert!(!elsewhere.exists());
        let made = std::fs::symlink_metadata(files.root().join("snap.zip")).unwrap();
        assert!(made.is_file());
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
    fn links_from_an_archive_do_not_carry_files_out() {
        let (dir, files) = volume();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir(base.join("outside")).unwrap();
        for target in [base.join("outside"), PathBuf::from("../../outside")] {
            let mut tar = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            tar.append_link(&mut header, "world/up", &target).unwrap();
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_mode(0o644);
            tar.append_data(&mut header, "world/up/new", &b"x"[..])
                .unwrap();
            let raw = tar.into_inner().unwrap();
            std::fs::write(files.root().join("a.tar"), raw).unwrap();
            assert!(decompress(&files, "/", "a.tar").is_err());
            assert!(files.root().join("world/up").is_symlink());
            assert!(files.read("world/up").is_err());
        }
        assert_eq!(std::fs::read_dir(base.join("outside")).unwrap().count(), 0);
    }

    #[test]
    fn archives_open_through_links_inside_the_server() {
        let (_dir, files) = volume();
        let root = files.root().to_path_buf();
        for format in [Format::Zip, Format::TarGz] {
            let made = compress(&files, "/", &["world".into()], format, Some("snap")).unwrap();
            std::fs::rename(root.join("world"), root.join("maps")).unwrap();
            std::fs::remove_file(root.join("maps/level.dat")).unwrap();
            std::os::unix::fs::symlink("/home/container/maps", root.join("world")).unwrap();
            decompress(&files, "/", &made).unwrap();
            assert!(root.join("world").is_symlink(), "{format:?}");
            assert_eq!(
                std::fs::read(root.join("maps/level.dat")).unwrap(),
                b"level"
            );
            std::fs::remove_file(root.join("world")).unwrap();
            std::fs::rename(root.join("maps"), root.join("world")).unwrap();
        }
    }

    #[test]
    fn pipes_are_left_out_of_archives() {
        let (_dir, files) = volume();
        let pipe = files.root().join("world/pipe");
        nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).unwrap();
        for format in [Format::Zip, Format::Tar] {
            let made = compress(&files, "/", &["world".into()], format, Some("snap")).unwrap();
            std::fs::create_dir(files.root().join("back")).unwrap();
            let name = made.trim_start_matches('/').to_string();
            std::fs::rename(
                files.root().join(&name),
                files.root().join("back").join(&name),
            )
            .unwrap();
            decompress(&files, "/back", &name).unwrap();
            assert!(files.root().join("back/world/level.dat").exists());
            assert!(!files.root().join("back/world/pipe").exists());
            std::fs::remove_dir_all(files.root().join("back")).unwrap();
        }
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

    fn gz(content: &[u8]) -> Vec<u8> {
        let mut out = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        out.write_all(content).unwrap();
        out.finish().unwrap()
    }

    #[test]
    fn a_single_gz_file_opens_next_to_itself() {
        let (_dir, files) = volume();
        let root = files.root().to_path_buf();
        std::fs::write(root.join("world/latest.log.gz"), gz(b"lines")).unwrap();
        assert_eq!(decompress(&files, "/world", "latest.log.gz").unwrap(), 1);
        assert_eq!(
            std::fs::read(root.join("world/latest.log")).unwrap(),
            b"lines"
        );
        assert!(root.join("world/latest.log.gz").exists());

        std::fs::write(root.join("server.properties.gz"), &gz(b"other")[..8]).unwrap();
        assert!(decompress(&files, "/", "server.properties.gz").is_err());
        assert_eq!(
            std::fs::read(root.join("server.properties")).unwrap(),
            b"motd=hi"
        );
        std::fs::write(root.join("world.gz"), gz(b"x")).unwrap();
        assert!(decompress(&files, "/", "world.gz").is_err());
        assert!(root.join("world/level.dat").exists());
        let hidden = |e: std::fs::DirEntry| e.file_name().to_string_lossy().ends_with(".part");
        assert!(!std::fs::read_dir(&root).unwrap().flatten().any(hidden));
        assert!(compress(&files, "/", &["world".into()], Format::Gz, None).is_err());
        assert_eq!(Format::guess("x.tar.gz"), Some(Format::TarGz));
    }

    #[test]
    fn files_that_are_there_can_be_kept() {
        for format in [Format::Zip, Format::TarGz] {
            let (_dir, files) = volume();
            let root = files.root().to_path_buf();
            let names = ["world".into(), "server.properties".into()];
            let made = compress(&files, "/", &names, format, Some("snap")).unwrap();
            std::fs::write(root.join("server.properties"), b"mine").unwrap();
            std::fs::remove_file(root.join("world/level.dat")).unwrap();
            let done = unpack(&files, "/", &made, false).unwrap();
            assert_eq!(done.skipped, 2, "{format:?}");
            assert_eq!(
                std::fs::read(root.join("server.properties")).unwrap(),
                b"mine"
            );
            assert_eq!(
                std::fs::read(root.join("world/level.dat")).unwrap(),
                b"level"
            );
            assert_eq!(unpack(&files, "/", &made, true).unwrap().skipped, 0);
            assert_eq!(
                std::fs::read(root.join("server.properties")).unwrap(),
                b"motd=hi"
            );
        }
        let (_dir, files) = volume();
        let root = files.root().to_path_buf();
        std::fs::write(root.join("server.properties"), b"mine").unwrap();
        std::fs::write(root.join("sample.7z"), include_bytes!("testdata/sample.7z")).unwrap();
        assert!(unpack(&files, "/", "sample.7z", false).unwrap().skipped >= 1);
        assert_eq!(
            std::fs::read(root.join("server.properties")).unwrap(),
            b"mine"
        );
        std::fs::write(root.join("server.properties.gz"), gz(b"other")).unwrap();
        let done = unpack(&files, "/", "server.properties.gz", false).unwrap();
        assert_eq!((done.entries, done.skipped), (0, 1));
        assert_eq!(
            std::fs::read(root.join("server.properties")).unwrap(),
            b"mine"
        );
    }

    #[test]
    fn unknown_archives_are_refused() {
        let (_dir, files) = volume();
        assert!(decompress(&files, "/", "server.properties").is_err());
        std::fs::write(files.root().join("x.rar"), b"Rar!").unwrap();
        assert!(decompress(&files, "/", "x.rar").is_err());
        assert_eq!(Format::guess("x.TGZ"), Some(Format::TarGz));
        assert_eq!(Format::guess("plugin.jar"), Some(Format::Zip));
    }
}
