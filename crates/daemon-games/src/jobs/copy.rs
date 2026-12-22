use std::io::Write;
use std::path::Path;
use std::sync::atomic::Ordering;

use serde::Serialize;
use uuid::Uuid;

use super::{Progress, Remote, Source, What, inside};
use crate::files::VolumeFiles;
use crate::within::{LONGEST_PATH, Spot};
use crate::{Error, Result};

const DEEPEST: usize = 64;
const MOST_FILES: usize = 500_000;
const MOST_TEXT: usize = 128 * 1024 * 1024;

#[derive(Default)]
struct Seen {
    count: usize,
    text: usize,
}

impl Seen {
    fn add(&mut self, from: &str, to: &str, deep: usize) -> Result<()> {
        self.count += 1;
        self.text += from.len() + to.len();
        if self.count > MOST_FILES || self.text > MOST_TEXT {
            return Err(Error::Invalid(format!(
                "that folder has more than {MOST_FILES} files and folders. Pick a smaller one"
            )));
        }
        if deep > DEEPEST || to.len() > LONGEST_PATH {
            return Err(Error::Invalid(
                "that folder has folders nested too deeply. Pick a smaller one".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct Copied {
    pub files: u64,
    pub bytes: u64,
    pub skipped: u64,
}

struct Wanted {
    from: String,
    to: String,
    size: u64,
}

struct Partial<'a> {
    files: &'a VolumeFiles,
    spot: Spot,
    taken: u64,
    kept: bool,
}

impl Drop for Partial<'_> {
    fn drop(&mut self) {
        if !self.kept {
            let _ = self.spot.remove_file();
            self.files.shrink(self.taken);
        }
    }
}

async fn survey(remote: &mut Remote, from: &str, progress: &Progress) -> Result<Vec<Wanted>> {
    let mut wanted = Vec::new();
    let mut seen = Seen::default();
    let mut folders = vec![(from.to_string(), String::new(), 0)];
    while let Some((folder, to, deep)) = folders.pop() {
        for found in remote.list(&folder).await? {
            let next = inside(&folder, &found.name);
            let to = inside(&to, &found.name);
            seen.add(&next, &to, deep)?;
            match found.kind {
                What::Directory => folders.push((next, to, deep + 1)),
                What::File => {
                    progress.total.fetch_add(found.size, Ordering::Relaxed);
                    wanted.push(Wanted {
                        from: next,
                        to,
                        size: found.size,
                    });
                }
            }
        }
    }
    Ok(wanted)
}

async fn fetch(
    files: &VolumeFiles,
    remote: &mut Remote,
    one: &Wanted,
    target: &Path,
    progress: &Progress,
) -> Result<u64> {
    let folder = target
        .parent()
        .ok_or_else(|| Error::Invalid("bad path".into()))?;
    files.make_dirs(folder)?;
    let into = files.at(target)?;
    let spot = into.beside(format!(".{}.import", Uuid::new_v4()))?;
    let mut out = spot.create(0o644)?;
    let mut partial = Partial {
        files,
        spot,
        taken: 0,
        kept: false,
    };
    remote
        .read(&one.from, &mut |bytes| {
            let n = bytes.len() as u64;
            files.grow(n)?;
            partial.taken += n;
            out.write_all(bytes)?;
            progress.done.fetch_add(n, Ordering::Relaxed);
            Ok(())
        })
        .await?;
    out.flush()?;
    let replaced = into.bytes();
    partial.spot.rename(&into)?;
    partial.kept = true;
    files.shrink(replaced);
    files.hand_over(target);
    Ok(partial.taken)
}

pub async fn copy(
    files: &VolumeFiles,
    source: &Source,
    root: &str,
    overwrite: bool,
    progress: &Progress,
    private: bool,
) -> Result<Copied> {
    let mut remote = Remote::open(source, private).await?;
    let wanted = survey(&mut remote, &source.folder(), progress).await?;
    let mut copied = Copied::default();
    for one in &wanted {
        if files.suspended() {
            return Err(Error::Conflict("this server is suspended".into()));
        }
        let target = files.real_new(&inside(root, one.to.trim_start_matches('/')))?;
        let there = files.at(&target).and_then(|spot| spot.stat());
        let taken = there
            .as_ref()
            .is_ok_and(|stat| !stat.is_file() || !overwrite);
        if taken {
            copied.skipped += 1;
            progress.done.fetch_add(one.size, Ordering::Relaxed);
            continue;
        }
        copied.bytes += fetch(files, &mut remote, one, &target, progress).await?;
        copied.files += 1;
        progress.files.fetch_add(1, Ordering::Relaxed);
    }
    Ok(copied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::{Protocol, Seen, look};
    use crate::report::Reporter;
    use crate::sftp::{Desk, Server, host_key};
    use crate::sftp_users::{Change, Users};
    use crate::{ServerSpec, Store};
    use serde_json::json;
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    const TREE: &[(&str, &str)] = &[
        ("/old/server.properties", "motd=old"),
        ("/old/world/level.dat", "blocks"),
        ("/old/world/region/r.0.0.mca", "chunk"),
    ];

    fn listing(folder: &str) -> String {
        let folder = format!("{}/", folder.trim_end_matches('/'));
        let mut lines: Vec<String> = Vec::new();
        for (path, content) in TREE {
            let Some(rest) = path.strip_prefix(folder.as_str()) else {
                continue;
            };
            lines.push(match rest.split_once('/') {
                Some((dir, _)) => format!("type=dir; {dir}\r\n"),
                None => format!("type=file;size={}; {rest}\r\n", content.len()),
            });
        }
        lines.sort();
        lines.dedup();
        lines.push("type=file;size=1; ../escape\r\n".into());
        lines.concat()
    }

    fn endless(folder: &str) -> Option<String> {
        let one = |name: &str| format!("type=dir; {name}\r\n");
        match folder {
            "/loop" => Some(one("loop")),
            folder if folder.starts_with("/loop/") => Some(one("loop")),
            "/wide" => Some(
                (0..=crate::jobs::MOST_NAMES)
                    .map(|n| one(&n.to_string()))
                    .collect(),
            ),
            _ => None,
        }
    }

    async fn ftp_client(stream: TcpStream) -> std::io::Result<()> {
        let mut control = BufReader::new(stream);
        let mut folder = "/".to_string();
        let mut data = None;
        control.write_all(b"220-hello\r\n220 ready\r\n").await?;
        loop {
            let mut line = String::new();
            if control.read_line(&mut line).await? == 0 {
                return Ok(());
            }
            let (command, rest) = line
                .trim_end()
                .split_once(' ')
                .unwrap_or((line.trim_end(), ""));
            let answer = match command {
                "USER" => "331 password".to_string(),
                "PASS" if rest == "hunter2" => "230 in".into(),
                "PASS" => "530 no".into(),
                "TYPE" => "200 ok".into(),
                "EPSV" => "500 what".into(),
                "PASV" => {
                    let listener = TcpListener::bind("127.0.0.1:0").await?;
                    let port = listener.local_addr()?.port();
                    data = Some(listener);
                    format!("227 Passive (10,9,8,7,{},{})", port / 256, port % 256)
                }
                "CWD" => {
                    folder = rest.to_string();
                    "250 ok".into()
                }
                "MLSD" | "RETR" => {
                    let listener = data.take().unwrap();
                    let content = match command {
                        "MLSD" => endless(&folder).or_else(|| Some(listing(&folder))),
                        _ => TREE
                            .iter()
                            .find(|(path, _)| *path == rest)
                            .map(|(_, content)| content.to_string()),
                    };
                    match content {
                        Some(content) => {
                            control.write_all(b"150 here it comes\r\n").await?;
                            let (mut pipe, _) = listener.accept().await?;
                            pipe.write_all(content.as_bytes()).await?;
                            pipe.shutdown().await?;
                            "226 done".into()
                        }
                        None => "550 no such file".into(),
                    }
                }
                _ => "502 no".into(),
            };
            control
                .write_all(format!("{answer}\r\n").as_bytes())
                .await?;
        }
    }

    async fn ftp_host() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(ftp_client(stream));
            }
        });
        port
    }

    fn source(protocol: Protocol, port: u16, name: &str, password: &str) -> Source {
        Source {
            protocol,
            host: "127.0.0.1".into(),
            port,
            username: name.into(),
            password: Some(password.into()),
            private_key: None,
            host_key: None,
            path: "/old".into(),
        }
    }

    fn volume() -> (tempfile::TempDir, VolumeFiles) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap().join("vol");
        std::fs::create_dir_all(&root).unwrap();
        (dir, VolumeFiles::new(root))
    }

    #[tokio::test]
    async fn a_folder_is_copied_over_ftp() {
        let port = ftp_host().await;
        let from = source(Protocol::Ftp, port, "me", "hunter2");
        let (_dir, files) = volume();
        files.write("game/server.properties", b"motd=new").unwrap();
        let progress = Progress::default();
        let copied = copy(&files, &from, "/game", false, &progress, true)
            .await
            .unwrap();
        assert_eq!((copied.files, copied.skipped, copied.bytes), (2, 1, 11));
        assert_eq!(files.read("game/server.properties").unwrap(), b"motd=new");
        assert_eq!(files.read("game/world/level.dat").unwrap(), b"blocks");
        assert_eq!(files.read("game/world/region/r.0.0.mca").unwrap(), b"chunk");
        let shown = progress.view();
        assert_eq!(shown["bytes_done"], shown["bytes_total"]);
        assert_eq!(shown["files_done"], 2);
        let again = copy(&files, &from, "game", true, &Progress::default(), true)
            .await
            .unwrap();
        assert_eq!((again.files, again.skipped), (3, 0));
        assert_eq!(files.read("game/server.properties").unwrap(), b"motd=old");
        assert_eq!(files.list("game").unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_host_that_never_stops_listing_is_left() {
        let port = ftp_host().await;
        let (_dir, files) = volume();
        for (path, why) in [
            ("/loop", "nested too deeply"),
            ("/wide", "more than 100000"),
        ] {
            let mut from = source(Protocol::Ftp, port, "me", "hunter2");
            from.path = path.into();
            let progress = Progress::default();
            let e = copy(&files, &from, "/", false, &progress, true)
                .await
                .unwrap_err()
                .to_string();
            assert!(e.contains(why), "{e}");
        }
        assert!(files.list("/").unwrap().is_empty());
    }

    #[test]
    fn what_is_remembered_about_another_host_is_limited() {
        let mut seen = super::Seen::default();
        let name = "n".repeat(LONGEST_PATH);
        let most = MOST_TEXT / (2 * LONGEST_PATH);
        assert!((0..most).all(|_| seen.add(&name, &name, 1).is_ok()));
        assert!(seen.add(&name, &name, 1).is_err());
        let mut seen = super::Seen::default();
        assert!((0..MOST_FILES).all(|_| seen.add("a", "a", 1).is_ok()));
        assert!(seen.add("a", "a", 1).is_err());
    }

    #[tokio::test]
    async fn a_wrong_password_copies_nothing() {
        let port = ftp_host().await;
        let from = source(Protocol::Ftp, port, "me", "wrong");
        let (_dir, files) = volume();
        let e = copy(&files, &from, "/", false, &Progress::default(), true)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("password") && !e.contains("wrong"), "{e}");
        assert!(files.list("/").unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_private_host_is_refused() {
        let port = ftp_host().await;
        let from = source(Protocol::Ftp, port, "me", "hunter2");
        let (_dir, files) = volume();
        let refused = copy(&files, &from, "/", false, &Progress::default(), false).await;
        assert!(refused.unwrap_err().to_string().contains("private"));
    }

    #[tokio::test]
    async fn a_folder_is_copied_from_our_own_sftp() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("games")).unwrap();
        let spec: ServerSpec = serde_json::from_value(json!({
            "uuid": Uuid::new_v4(), "image": "a", "startup": "x"
        }))
        .unwrap();
        store.save(&spec).unwrap();
        let theirs = store.files(&spec).unwrap();
        for (path, content) in TREE {
            theirs.write(path, content.as_bytes()).unwrap();
        }
        let users = Arc::new(Users::new(dir.path().join("users.json")));
        let name = format!("me.{}", &spec.uuid.simple().to_string()[..8]);
        let change = Change {
            password: Some("hunter2hunter2".into()),
            keys: None,
            read_only: Some(true),
        };
        users.set(spec.uuid, &name, change).unwrap();
        let server = Server::new(
            users,
            store,
            Arc::new(crate::activity::Activity::new(dir.path().join("activity"))),
            Arc::new(Desk::default()),
            Arc::new(Reporter::default()),
        );
        let key = host_key(&dir.path().join("key")).unwrap();
        let fingerprint = key.fingerprint(Default::default()).to_string();
        let config = Arc::new(crate::sftp::config(key));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut server = server;
            russh::server::Server::run_on_socket(&mut server, config, &listener).await
        });
        let mut from = source(Protocol::Sftp, port, &name, "hunter2hunter2");
        let (_dir, files) = volume();
        let progress = Progress::default();
        let asked = copy(&files, &from, "/", false, &progress, true).await;
        assert!(asked.unwrap_err().to_string().contains("check the key"));
        let Seen::Stranger(shown) = look(&from, true).await.unwrap() else {
            panic!("a new host has to be shown first");
        };
        assert_eq!(shown.fingerprint, fingerprint);
        assert_eq!(shown.kind, "ssh-ed25519");
        from.host_key = Some("SHA256:something-else".into());
        assert_eq!(look(&from, true).await.unwrap(), Seen::Stranger(shown));
        let changed = copy(&files, &from, "/", false, &progress, true).await;
        assert!(matches!(changed, Err(Error::Conflict(_))));
        assert!(files.list("/").unwrap().is_empty());
        from.host_key = Some(fingerprint);
        assert!(matches!(look(&from, true).await.unwrap(), Seen::Files(_)));
        let copied = copy(&files, &from, "/", false, &Progress::default(), true)
            .await
            .unwrap();
        assert_eq!((copied.files, copied.bytes), (3, 19));
        assert_eq!(files.read("world/level.dat").unwrap(), b"blocks");
    }

    #[tokio::test]
    async fn a_host_that_hangs_up_leaves_no_half_files() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.write_all(b"220 hi\r\n").await;
                let mut some = [0; 64];
                let _ = stream.read(&mut some).await;
            }
        });
        let from = source(Protocol::Ftp, port, "me", "x");
        let (_dir, files) = volume();
        let ended = copy(&files, &from, "/", false, &Progress::default(), true).await;
        assert!(ended.is_err());
        assert!(files.list("/").unwrap().is_empty());
    }
}
