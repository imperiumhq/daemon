use std::fs::{File, Permissions};
use std::io::{BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, UNIX_EPOCH};

use daemon_core::safefs::Dir;
use flate2::read::MultiGzDecoder;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::jobs::Progress;
use crate::paths::{self, Most, Paths, told};
use crate::within::{self, Last, Order, Spot};
use crate::{Error, Result};

pub const IGNORE_FILE: &str = ".pteroignore";
const MOST_RULES: u64 = 1024 * 1024;
const LONGEST_PATH: usize = 4095;
const MOST_NAMED: usize = 20;
const TALLY: &str = "IMPERIUM.tally";

pub fn rules(volume: &Path, extra: &str) -> Result<Gitignore> {
    let mut builder = GitignoreBuilder::new(volume);
    let mut from_file = String::new();
    let _ = within::resolve(volume, Path::new(IGNORE_FILE), Last::Follow)
        .and_then(|inside| within::spot(volume, &inside))
        .and_then(|spot| spot.read())
        .and_then(|file| file.take(MOST_RULES).read_to_string(&mut from_file));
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

#[cfg(test)]
fn walk(volume: &Path, rules: &Gitignore) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    within::walk_all(&Dir::open(volume)?, Order::Any, &mut |seen| {
        let path = volume.join(seen.inside);
        if ignored(rules, &path, seen.stat.is_dir()) {
            return Ok(false);
        }
        out.push(path);
        Ok(true)
    })?;
    out.sort();
    Ok(out)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    pub files: u64,
    pub folders: u64,
    pub links: u64,
    pub bytes: u64,
}

impl Tally {
    pub fn of(volume: &Path) -> Result<Self> {
        let mut tally = Tally::default();
        within::walk_all(&Dir::open(volume)?, Order::Any, &mut |seen| {
            if seen.stat.is_dir() {
                tally.folders += 1;
            } else if seen.stat.is_symlink() {
                tally.links += 1;
            } else if seen.stat.is_file() {
                tally.files += 1;
                tally.bytes += seen.stat.size;
            }
            Ok(true)
        })?;
        Ok(tally)
    }

    pub fn entries(&self) -> u64 {
        self.files + self.folders + self.links
    }

    fn write<W: Write>(&self, tar: &mut tar::Builder<W>) -> Result<()> {
        let value = serde_json::to_string(self)?;
        let rest = format!(" {TALLY}={value}\n");
        let mut len = rest.len();
        while len != rest.len() + len.to_string().len() {
            len = rest.len() + len.to_string().len();
        }
        let record = format!("{len}{rest}");
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::XGlobalHeader);
        header.set_mode(0o644);
        header.set_size(record.len() as u64);
        Ok(tar.append_data(&mut header, "pax_global_header", record.as_bytes())?)
    }

    fn read(entry: impl Read) -> Option<Self> {
        let mut text = String::new();
        entry.take(4096).read_to_string(&mut text).ok()?;
        let (_, value) = text.trim_end().split_once(&format!(" {TALLY}="))?;
        serde_json::from_str(value).ok()
    }
}

impl std::fmt::Display for Tally {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} files, {} folders and {} links with {} bytes",
            self.files, self.folders, self.links, self.bytes
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftOut {
    pub count: u64,
    pub files: Vec<String>,
}

impl LeftOut {
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn add(&mut self, rel: &Path, why: &str) {
        self.count += 1;
        if self.files.len() < MOST_NAMED {
            let path: String = rel.to_string_lossy().chars().take(300).collect();
            self.files.push(format!("/{path} ({why})"));
        }
    }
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
    pub tally: Tally,
    pub left_out: LeftOut,
}

pub struct Sent<W> {
    pub out: W,
    pub tally: Tally,
    pub left_out: LeftOut,
}

pub fn needs(volume: &Path, extra_ignore: &str) -> Result<u64> {
    weigh(volume, &rules(volume, extra_ignore)?, paths::SERVER)
}

pub fn needs_everything(volume: &Path) -> Result<u64> {
    weigh(volume, &Gitignore::empty(), paths::WHOLE_SERVER)
}

fn weigh(volume: &Path, rules: &Gitignore, most: Most) -> Result<u64> {
    let mut total = 0u64;
    let mut paths = Paths::up_to(most);
    within::walk_all(&Dir::open(volume)?, Order::Any, &mut |seen| {
        if ignored(rules, &volume.join(seen.inside), seen.stat.is_dir()) {
            return Ok(false);
        }
        paths.count(seen.inside)?;
        let name = seen.inside.as_os_str().len() as u64;
        total = total.saturating_add(crate::quota::weight(&seen.stat) + name);
        Ok(true)
    })
    .map_err(told)?;
    Ok(total)
}

pub fn pack(volume: &Path, extra_ignore: &str, out: &Path) -> Result<Packed> {
    pack_told(volume, extra_ignore, out, &Progress::default())
}

pub fn pack_told(
    volume: &Path,
    extra_ignore: &str,
    out: &Path,
    progress: &Progress,
) -> Result<Packed> {
    let rules = rules(volume, extra_ignore)?;
    pack_with(volume, &rules, out, progress, false)
}

pub fn pack_everything(
    volume: &Path,
    out: &Path,
    progress: &Progress,
    counted: bool,
) -> Result<Packed> {
    pack_with(volume, &Gitignore::empty(), out, progress, counted)
}

pub fn send_everything<W: Write>(
    volume: &Path,
    out: W,
    progress: &Progress,
    counted: bool,
) -> Result<Sent<W>> {
    pack_into(volume, &Gitignore::empty(), out, progress, counted)
}

struct Exactly<'a> {
    file: File,
    left: u64,
    progress: &'a Progress,
}

impl Read for Exactly<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let most = out
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let mut n = self.file.read(&mut out[..most])?;
        if n == 0 {
            out[..most].fill(0);
            n = most;
        }
        self.left -= n as u64;
        self.progress.done.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

pub(crate) fn header(spot: &Spot) -> std::io::Result<Option<tar::Header>> {
    let meta = spot.about()?;
    let kind = meta.file_type();
    if !kind.is_dir() && !kind.is_symlink() && !kind.is_file() {
        return Ok(None);
    }
    let mut header = tar::Header::new_gnu();
    header.set_metadata(&meta);
    if !kind.is_file() {
        header.set_size(0);
    }
    Ok(Some(header))
}

enum Added {
    File(u64),
    Folder,
    Link,
    Nothing,
}

fn add<W: Write>(
    tar: &mut tar::Builder<W>,
    top: &Dir,
    rel: &Path,
    progress: &Progress,
) -> std::io::Result<Added> {
    let spot = Spot::below(top, rel)?;
    let Some(mut header) = header(&spot)? else {
        return Ok(Added::Nothing);
    };
    let kind = header.entry_type();
    if kind.is_dir() {
        tar.append_data(&mut header, rel, std::io::empty())?;
        return Ok(Added::Folder);
    }
    if kind.is_symlink() {
        tar.append_link(&mut header, rel, spot.read_link()?)?;
        return Ok(Added::Link);
    }
    let mut file = spot.read()?;
    let meta = file.metadata()?;
    let len = meta.len();
    if crate::quota::sparse(&meta) {
        tar.append_file(rel, &mut file)?;
        progress.done.fetch_add(len, Ordering::Relaxed);
    } else {
        header.set_metadata(&meta);
        header.set_size(len);
        let exactly = Exactly {
            file,
            left: len,
            progress,
        };
        tar.append_data(&mut header, rel, exactly)?;
    }
    Ok(Added::File(len))
}

fn pack_into<W: Write>(
    volume: &Path,
    rules: &Gitignore,
    out: W,
    progress: &Progress,
    counted: bool,
) -> Result<Sent<W>> {
    let sent = tar_into(
        volume,
        rules,
        zstd::Encoder::new(out, 3)?,
        progress,
        counted,
    )?;
    Ok(Sent {
        out: sent.out.finish()?,
        tally: sent.tally,
        left_out: sent.left_out,
    })
}

pub fn pack_plain<W: Write>(
    volume: &Path,
    extra_ignore: &str,
    out: W,
    progress: &Progress,
) -> Result<(Sent<()>, String)> {
    let rules = rules(volume, extra_ignore)?;
    let out = Hashing {
        inner: BufWriter::with_capacity(256 * 1024, out),
        hash: Sha256::new(),
        bytes: 0,
    };
    let mut sent = tar_into(volume, &rules, out, progress, false)?;
    sent.out.flush()?;
    let done = Sent {
        out: (),
        tally: sent.tally,
        left_out: sent.left_out,
    };
    Ok((done, hex::encode(sent.out.hash.finalize())))
}

fn tar_into<W: Write>(
    volume: &Path,
    rules: &Gitignore,
    out: W,
    progress: &Progress,
    counted: bool,
) -> Result<Sent<W>> {
    let top = Dir::open(volume)?;
    let mut total = 0;
    let mut paths = Paths::up_to(match rules.is_empty() {
        true => paths::WHOLE_SERVER,
        false => paths::SERVER,
    });
    within::walk_all(&top, Order::Any, &mut |seen| {
        let dir = seen.stat.is_dir();
        if ignored(rules, &volume.join(seen.inside), dir) {
            return Ok(false);
        }
        if seen.inside.as_os_str().len() > LONGEST_PATH {
            let e = ErrorKind::InvalidFilename.into();
            return Err(within::unread(seen.inside, &e));
        }
        if !dir {
            total += seen.stat.size;
        }
        paths.keep(seen.inside.to_path_buf())?;
        Ok(true)
    })
    .map_err(told)?;
    let mut paths = paths.all;
    paths.sort();
    progress.total.store(total, Ordering::Relaxed);
    let mut tar = tar::Builder::new(out);
    tar.follow_symlinks(false);
    let (mut tally, mut left_out) = (Tally::default(), LeftOut::default());
    for rel in &paths {
        match add(&mut tar, &top, rel, progress) {
            Ok(Added::File(bytes)) => {
                tally.files += 1;
                tally.bytes += bytes;
                progress.files.fetch_add(1, Ordering::Relaxed);
            }
            Ok(Added::Link) => {
                tally.links += 1;
                progress.files.fetch_add(1, Ordering::Relaxed);
            }
            Ok(Added::Folder) => tally.folders += 1,
            Ok(Added::Nothing) => left_out.add(rel, "not a file or a folder"),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                left_out.add(rel, "gone before it was read");
            }
            Err(e) => return Err(within::unread(rel, &e).into()),
        }
    }
    if counted {
        tally.write(&mut tar)?;
    }
    if !left_out.is_empty() {
        tracing::info!(volume = %volume.display(), count = left_out.count, files = ?left_out.files, "some files were not packed");
    }
    Ok(Sent {
        out: tar.into_inner()?,
        tally,
        left_out,
    })
}

fn pack_with(
    volume: &Path,
    rules: &Gitignore,
    out: &Path,
    progress: &Progress,
    counted: bool,
) -> Result<Packed> {
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = Hashing {
        inner: BufWriter::new(File::create(out)?),
        hash: Sha256::new(),
        bytes: 0,
    };
    let sent = pack_into(volume, rules, file, progress, counted)?;
    let mut hashing = sent.out;
    hashing.flush()?;
    Ok(Packed {
        path: out.to_path_buf(),
        bytes: hashing.bytes,
        sha256: hex::encode(hashing.hash.finalize()),
        files: (sent.tally.files + sent.tally.links) as usize,
        tally: sent.tally,
        left_out: sent.left_out,
    })
}

const GZIP: [u8; 2] = [0x1f, 0x8b];
const ZSTD: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const TAR: (usize, &[u8]) = (257, b"ustar");

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Unpacked {
    pub entries: usize,
    pub told: Option<Tally>,
}

impl Unpacked {
    pub fn check(&self, volume: &Path) -> Result<Tally> {
        let here = Tally::of(volume)?;
        match self.told {
            Some(told) if told != here => Err(Error::Runtime(format!(
                "not everything arrived: {told} were sent, {here} are here"
            ))),
            _ => Ok(here),
        }
    }
}

pub fn unpack(archive: &Path, volume: &Path) -> Result<Unpacked> {
    unpack_without(archive, volume, Path::new(""))
}

pub fn unpack_without(archive: &Path, volume: &Path, prefix: &Path) -> Result<Unpacked> {
    let mut file = File::open(archive)?;
    let mut head = Vec::new();
    (&mut file).take(512).read_to_end(&mut head)?;
    file.seek(SeekFrom::Start(0))?;
    if head.starts_with(&GZIP) {
        let reader = MultiGzDecoder::new(BufReader::new(file));
        unpack_entries(reader, volume, prefix)
    } else if !head.starts_with(&ZSTD) && head.get(TAR.0..).is_some_and(|m| m.starts_with(TAR.1)) {
        unpack_entries(BufReader::new(file), volume, prefix)
    } else {
        unpack_entries(zstd::Decoder::new(file)?, volume, prefix)
    }
}

pub fn unpack_from(reader: impl Read, volume: &Path) -> Result<Unpacked> {
    unpack_entries(reader, volume, Path::new(""))
}

fn plain(path: &Path) -> bool {
    path.components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

fn unpack_entries(reader: impl Read, volume: &Path, prefix: &Path) -> Result<Unpacked> {
    std::fs::create_dir_all(volume)?;
    let top = Dir::open(volume)?;
    let find = |path: &Path, last| {
        within::resolve(volume, path, last).map_err(|e| match e.kind() {
            ErrorKind::PermissionDenied => {
                Error::Invalid(format!("{} leads outside the volume", path.display()))
            }
            _ => e.into(),
        })
    };
    let ours = |path: &Path| match plain(path) {
        true => path.strip_prefix(prefix).ok().map(Path::to_path_buf),
        false => None,
    };
    let mut entries = 0;
    let mut told = None;
    let mut tar = tar::Archive::new(reader);
    for entry in tar.entries()? {
        let mut entry = entry?;
        if entry.header().entry_type().is_pax_global_extensions() {
            told = Tally::read(&mut entry).or(told);
            continue;
        }
        let Some(path) = ours(&entry.path()?) else {
            continue;
        };
        if path.components().all(|c| c == Component::CurDir) {
            continue;
        }
        if folder(&entry) {
            let real = find(&path, Last::Follow)?;
            let dir = top.descend_or_create(&real, None)?;
            dir.set_mode(mode(&entry) | 0o700)?;
            entries += 1;
            continue;
        }
        let real = find(&path, Last::Keep)?;
        if let Some(parent) = real.parent() {
            top.descend_or_create(parent, None)?;
        }
        let spot = Spot::below(&top, &real)?;
        if entry.header().entry_type().is_hard_link() {
            let target = entry.link_name()?.and_then(|target| ours(&target));
            let Some(target) = target else { continue };
            let source = Spot::below(&top, &find(&target, Last::Keep)?)?;
            clear_name(&spot)?;
            spot.same_as(&source)?;
        } else if !put(&mut entry, &spot)? {
            continue;
        }
        entries += 1;
    }
    Ok(Unpacked { entries, told })
}

pub(crate) fn mode<R: Read>(entry: &tar::Entry<'_, R>) -> u32 {
    entry.header().mode().unwrap_or(0o644) & 0o777
}

pub(crate) fn folder<R: Read>(entry: &tar::Entry<'_, R>) -> bool {
    let old = entry.header().as_ustar().is_none() && entry.header().as_gnu().is_none();
    entry.header().entry_type().is_dir() || (old && entry.path_bytes().ends_with(b"/"))
}

fn clear_name(spot: &Spot) -> std::io::Result<()> {
    match spot.remove_file() {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

pub(crate) fn put<R: Read>(entry: &mut tar::Entry<'_, R>, spot: &Spot) -> std::io::Result<bool> {
    let kind = entry.header().entry_type();
    if kind.is_symlink() {
        let target = entry
            .link_name()?
            .filter(|target| !target.as_os_str().is_empty())
            .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidData, "a link leads nowhere"))?
            .into_owned();
        clear_name(spot)?;
        spot.link_to(&target)?;
        return Ok(true);
    }
    if kind.is_fifo()
        || kind.is_character_special()
        || kind.is_block_special()
        || kind.is_pax_global_extensions()
        || kind.is_pax_local_extensions()
    {
        return Ok(false);
    }
    let mut out = Sparse(spot.fresh(0o600)?);
    std::io::copy(entry, &mut out)?;
    let end = out.0.stream_position()?;
    out.0.set_len(end)?;
    if let Ok(at) = entry.header().mtime() {
        out.0
            .set_modified(UNIX_EPOCH + Duration::from_secs(at.max(1).min(u32::MAX.into())))?;
    }
    out.0.set_permissions(Permissions::from_mode(mode(entry)))?;
    Ok(true)
}

struct Sparse(File);

impl Write for Sparse {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() >= 4096 && bytes.iter().all(|b| *b == 0) {
            self.0.seek(SeekFrom::Current(bytes.len() as i64))?;
            return Ok(bytes.len());
        }
        self.0.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

fn links_out(volume: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
    let mut out = Vec::new();
    let mut paths = Paths::up_to(paths::WHOLE_SERVER);
    within::walk_all(&Dir::open(volume)?, Order::Any, &mut |seen| {
        if seen.stat.is_symlink()
            && within::resolve(volume, seen.inside, Last::Follow).is_err()
            && let Ok(target) = seen.dir.read_link(seen.name)
        {
            paths.count(&seen.inside.join(&target))?;
            out.push((seen.inside.to_path_buf(), target));
        }
        Ok(true)
    })
    .map_err(told)?;
    Ok(out)
}

pub struct SetAside(PathBuf, Vec<(PathBuf, PathBuf)>);

impl SetAside {
    pub fn links_out(volume: &Path) -> Result<Self> {
        let aside = SetAside(volume.to_path_buf(), links_out(volume)?);
        for (inside, _) in &aside.1 {
            within::spot(volume, inside)?.remove_file()?;
        }
        Ok(aside)
    }
}

impl Drop for SetAside {
    fn drop(&mut self) {
        for (inside, target) in &self.1 {
            let back = within::spot(&self.0, inside).and_then(|spot| spot.link_to(target));
            if let Err(e) = back
                && e.kind() != ErrorKind::AlreadyExists
            {
                tracing::warn!(link = %inside.display(), error = %e, "couldn't put a link back");
            }
        }
    }
}

pub fn clear(volume: &Path) -> Result<()> {
    let Ok(top) = Dir::open(volume) else {
        return Ok(());
    };
    for name in top.names()? {
        let spot = Spot {
            dir: top.try_clone()?,
            name,
        };
        spot.remove_all()?;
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
    fn what_a_backup_needs_counts_every_link_and_nothing_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path();
        let mib = 1024 * 1024;
        std::fs::write(volume.join("world"), vec![1u8; mib]).unwrap();
        for n in 0..9 {
            std::fs::hard_link(volume.join("world"), volume.join(format!("{n}"))).unwrap();
        }
        std::fs::create_dir(volume.join("logs")).unwrap();
        std::fs::write(volume.join("logs/big"), vec![1u8; 5 * mib]).unwrap();
        let most = 1024 * 100;
        let without = needs(volume, "logs/").unwrap();
        assert!((10 * mib..10 * mib + most).contains(&(without as usize)));
        let whole = needs_everything(volume).unwrap();
        assert!((15 * mib..15 * mib + most).contains(&(whole as usize)));
    }

    #[test]
    fn a_server_with_too_many_files_is_not_packed() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(volume.join("cache")).unwrap();
        for n in 0..30 {
            std::fs::write(volume.join(format!("cache/{n}")), b"x").unwrap();
            std::os::unix::fs::symlink("/etc", volume.join(format!("{n}"))).unwrap();
        }
        let out = dir.path().join("out");
        let check = |e: Option<Error>| {
            let e = e.unwrap();
            assert!(matches!(&e, Error::Invalid(_)), "{e}");
            assert!(e.to_string().contains("more than 29 files"), "{e}");
        };
        crate::paths::tests::with_most(29, || {
            check(pack(&volume, "", &out).err());
            check(needs(&volume, "").err());
            check(needs_everything(&volume).err());
            check(SetAside::links_out(&volume).err());
            assert!(volume.join("0").is_symlink());
        });
        crate::paths::tests::with_most(30, || {
            let packed = pack(&volume, "cache/", &out).unwrap();
            assert_eq!(packed.files, 30);
            assert!(needs(&volume, "cache/").is_ok());
            assert!(SetAside::links_out(&volume).is_ok());
        });
    }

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
    fn packing_tells_how_far_it_is_and_skips_what_can_not_be_packed() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(volume.join("world")).unwrap();
        std::fs::write(volume.join("world/a"), vec![1; 700]).unwrap();
        std::fs::write(volume.join("b"), vec![2; 300]).unwrap();
        std::fs::write(dir.path().join("secret"), b"s").unwrap();
        std::os::unix::fs::symlink("../secret", volume.join("link")).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(volume.join("socket")).unwrap();
        let progress = Progress::default();
        let out = dir.path().join("b.tar.zst");
        assert_eq!(
            pack_everything(&volume, &out, &progress, false)
                .unwrap()
                .files,
            3
        );
        assert_eq!(progress.view()["bytes_done"], 1000);
        assert_eq!(progress.view()["files_done"], 3);
        let back = dir.path().join("back");
        unpack(&out, &back).unwrap();
        assert_eq!(std::fs::read(back.join("world/a")).unwrap(), vec![1; 700]);
        assert_eq!(
            std::fs::read_link(back.join("link")).unwrap(),
            Path::new("../secret")
        );
        assert!(!back.join("socket").exists());
    }

    #[test]
    fn what_was_left_out_is_named_and_the_count_travels_along() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(volume.join("world/empty")).unwrap();
        std::fs::write(volume.join("world/a"), vec![1; 700]).unwrap();
        std::os::unix::fs::symlink("world/a", volume.join("link")).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(volume.join("socket")).unwrap();
        let tally = Tally {
            files: 1,
            folders: 2,
            links: 1,
            bytes: 700,
        };
        assert_eq!(Tally::of(&volume).unwrap(), tally);
        for counted in [true, false] {
            let out = dir.path().join("b.tar.zst");
            let packed = pack_everything(&volume, &out, &Progress::default(), counted).unwrap();
            assert_eq!((packed.tally, packed.files), (tally, 2));
            assert_eq!(packed.left_out.count, 1);
            assert_eq!(packed.left_out.files, ["/socket (not a file or a folder)"]);
            let back = dir.path().join(format!("back-{counted}"));
            let unpacked = unpack(&out, &back).unwrap();
            assert_eq!(unpacked.entries as u64, tally.entries());
            assert_eq!(unpacked.told, counted.then_some(tally));
            assert_eq!(unpacked.check(&back).unwrap(), tally);
            std::fs::remove_file(back.join("world/a")).unwrap();
            assert_eq!(unpacked.check(&back).is_err(), counted);
            assert!(!back.join("pax_global_header").exists());
        }
    }

    #[test]
    fn a_folder_that_can_not_be_read_or_is_too_deep_stops_the_packing() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(volume.join("world/closed")).unwrap();
        let out = dir.path().join("b.tar.zst");
        let progress = Progress::default();
        let closed = volume.join("world/closed");
        if !crate::owner::running_as_root() {
            std::fs::set_permissions(&closed, Permissions::from_mode(0o0)).unwrap();
            let e = pack(&volume, "", &out).unwrap_err().to_string();
            assert!(e.contains("/world/closed can't be read"), "{e}");
            assert!(send_everything(&volume, Vec::new(), &progress, true).is_err());
            assert!(walk(&volume, &rules(&volume, "").unwrap()).is_err());
            assert!(Tally::of(&volume).is_err());
            pack(&volume, "closed", &out).unwrap();
            std::fs::set_permissions(&closed, Permissions::from_mode(0o755)).unwrap();
        }
        pack(&volume, "", &out).unwrap();
        let mut at = Dir::open(&closed).unwrap();
        for _ in 0..3000 {
            at.make_dir("d".as_ref(), 0o755).unwrap();
            at = at.sub("d".as_ref()).unwrap();
        }
        let e = pack(&volume, "", &out).unwrap_err().to_string();
        assert!(e.starts_with("/world/closed/d/d/"), "{e}");
        clear(&volume).unwrap();
    }

    #[test]
    fn a_file_that_grows_or_shrinks_keeps_the_backup_readable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        std::fs::write(&path, b"0123456789").unwrap();
        for (left, want) in [(4, &b"0123"[..]), (12, &b"0123456789\0\0"[..])] {
            let progress = Progress::default();
            let mut exactly = Exactly {
                file: File::open(&path).unwrap(),
                left,
                progress: &progress,
            };
            let mut out = Vec::new();
            exactly.read_to_end(&mut out).unwrap();
            assert_eq!(out, want);
        }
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
        assert_eq!(unpack(&archive, &volume).unwrap().entries, 1);
        assert_eq!(
            std::fs::read(volume.join("world/level.dat")).unwrap(),
            b"level"
        );
    }

    fn archive(entries: &[(&str, tar::EntryType, &str)]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for (path, kind, what) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_mode(0o4755);
            header.set_mtime(1_700_000_000);
            header.set_size(0);
            if kind.is_symlink() || kind.is_hard_link() {
                tar.append_link(&mut header, path, what).unwrap();
            } else {
                header.set_size(what.len() as u64);
                tar.append_data(&mut header, path, what.as_bytes()).unwrap();
            }
        }
        tar.into_inner().unwrap()
    }

    #[test]
    fn unpacking_stays_in_the_volume() {
        use tar::EntryType as Kind;

        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let volume = base.join("vol");
        std::fs::create_dir_all(base.join("outside")).unwrap();
        std::fs::create_dir_all(volume.join("maps/world")).unwrap();
        std::os::unix::fs::symlink(base.join("outside/file"), volume.join("file")).unwrap();
        std::os::unix::fs::symlink("maps/world", volume.join("world")).unwrap();
        let outside = base.join("outside").display().to_string();
        let raw = archive(&[
            ("file", Kind::Regular, "mine"),
            ("world", Kind::Directory, ""),
            ("world/level.dat", Kind::Regular, "level"),
            ("same.dat", Kind::Link, "world/level.dat"),
            ("pipe", Kind::Fifo, ""),
            ("up", Kind::Symlink, &outside),
        ]);
        assert_eq!(unpack_from(&raw[..], &volume).unwrap().entries, 5);
        assert_eq!(std::fs::read(volume.join("file")).unwrap(), b"mine");
        assert_eq!(
            std::fs::read(volume.join("maps/world/level.dat")).unwrap(),
            b"level"
        );
        assert_eq!(std::fs::read(volume.join("same.dat")).unwrap(), b"level");
        assert!(!volume.join("pipe").exists());
        let meta = std::fs::metadata(volume.join("file")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o755);
        let at = meta.modified().unwrap().duration_since(UNIX_EPOCH).unwrap();
        assert_eq!(at.as_secs(), 1_700_000_000);

        for (path, kind) in [
            ("up/file", Kind::Regular),
            ("up", Kind::Directory),
            ("up/deep/file", Kind::Regular),
        ] {
            let raw = archive(&[(path, kind, "")]);
            assert!(unpack_from(&raw[..], &volume).is_err(), "{path}");
        }
        let raw = archive(&[("stolen", Kind::Link, "up/file")]);
        assert!(unpack_from(&raw[..], &volume).is_err());
        assert_eq!(std::fs::read_dir(base.join("outside")).unwrap().count(), 0);
    }

    #[test]
    fn an_archive_with_full_paths_goes_back_into_the_volume() {
        use tar::EntryType as Kind;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("files.tar");
        let raw = archive(&[
            ("srv/vol/a", Kind::Regular, "a"),
            ("srv/other/b", Kind::Regular, "b"),
        ]);
        std::fs::write(&file, zstd::encode_all(&raw[..], 1).unwrap()).unwrap();
        let volume = dir.path().join("vol");
        let done = unpack_without(&file, &volume, Path::new("srv/vol")).unwrap();
        assert_eq!(done.entries, 1);
        assert_eq!(std::fs::read(volume.join("a")).unwrap(), b"a");
        assert_eq!(std::fs::read_dir(&volume).unwrap().count(), 1);
    }

    #[test]
    fn a_folder_swapped_while_unpacking_is_not_followed() {
        struct Swapping<'a>(&'a [u8], usize, PathBuf);
        impl Read for Swapping<'_> {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                if self.0.len() <= self.1 {
                    let world = self.2.join("vol/world");
                    if world.is_dir() && !world.is_symlink() {
                        std::fs::rename(&world, self.2.join("vol/old")).unwrap();
                        std::os::unix::fs::symlink(self.2.join("outside"), &world).unwrap();
                    }
                }
                let n = out.len().min(self.0.len()).min(512);
                out[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        use tar::EntryType as Kind;

        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        let raw = archive(&[
            ("world", Kind::Directory, ""),
            ("world/a", Kind::Regular, "a"),
            ("world/b", Kind::Regular, "b"),
        ]);
        let reader = Swapping(&raw, 4 * 512, base.clone());
        assert!(unpack_from(reader, &base.join("vol")).is_err());
        assert!(base.join("vol/old/a").exists());
        assert_eq!(std::fs::read_dir(base.join("outside")).unwrap().count(), 0);
    }

    #[test]
    fn links_out_are_set_aside_and_come_back() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(volume.join("a")).unwrap();
        std::fs::write(volume.join("a/x"), b"x").unwrap();
        for (target, name) in [("/etc", "a/out"), ("/etc/hosts", "taken"), ("a/x", "in")] {
            std::os::unix::fs::symlink(target, volume.join(name)).unwrap();
        }
        let aside = SetAside::links_out(&volume).unwrap();
        assert!(!volume.join("a/out").is_symlink() && !volume.join("taken").is_symlink());
        assert!(volume.join("in").is_symlink());
        std::fs::write(volume.join("taken"), b"restored").unwrap();
        drop(aside);
        assert_eq!(
            std::fs::read_link(volume.join("a/out")).unwrap(),
            Path::new("/etc")
        );
        assert_eq!(std::fs::read(volume.join("taken")).unwrap(), b"restored");
    }

    #[test]
    fn rules_are_only_read_from_a_real_file() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(&volume).unwrap();
        std::fs::write(dir.path().join("list"), "a\n").unwrap();
        std::fs::write(volume.join("a"), b"a").unwrap();
        std::os::unix::fs::symlink("../list", volume.join(IGNORE_FILE)).unwrap();
        assert_eq!(
            walk(&volume, &rules(&volume, "").unwrap()).unwrap().len(),
            2
        );
    }

    #[test]
    fn empty_stretches_take_no_room() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("vol");
        std::fs::create_dir_all(&volume).unwrap();
        let mut content = vec![0u8; 3 * 1024 * 1024];
        content[2_000_000] = 7;
        std::fs::write(volume.join("map"), &content).unwrap();
        let out = dir.path().join("b.tar.zst");
        pack(&volume, "", &out).unwrap();
        let back = dir.path().join("back");
        unpack(&out, &back).unwrap();
        assert_eq!(std::fs::read(back.join("map")).unwrap(), content);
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
            .unwrap()
            .iter()
            .map(|p| p.strip_prefix(&volume).unwrap().display().to_string())
            .collect();
        assert_eq!(names, vec!["plugins", "plugins/keep.jar"]);
    }
}
