use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const KEEP: usize = 64 * 1024;

fn collect(mut from: impl Read + Send + 'static, keep: usize) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut chunk = [0u8; 8192];
        while let Ok(n) = from.read(&mut chunk) {
            if n == 0 {
                break;
            }
            let room = keep - kept.len();
            kept.extend_from_slice(&chunk[..n.min(room)]);
        }
        kept
    })
}

fn wait(child: &mut Child, timeout: Duration) -> anyhow::Result<bool> {
    let until = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        if Instant::now() >= until {
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            let _ = child.wait();
            anyhow::bail!("it took longer than {} seconds", timeout.as_secs());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn last_line(err: &[u8]) -> String {
    let text = String::from_utf8_lossy(err);
    let line = text
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("it gave no reason");
    line.chars().filter(|c| !c.is_control()).take(300).collect()
}

fn finish(what: &str, ok: anyhow::Result<bool>, err: JoinHandle<Vec<u8>>) -> anyhow::Result<()> {
    let err = err.join().unwrap_or_default();
    match ok {
        Ok(true) => Ok(()),
        Ok(false) => anyhow::bail!("{what} failed: {}", last_line(&err)),
        Err(e) => anyhow::bail!("{what} failed: {e}"),
    }
}

pub fn output(what: &str, command: &mut Command, timeout: Duration) -> anyhow::Result<String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| anyhow::anyhow!("{what} could not start: {e}"))?;
    let out = collect(child.stdout.take().expect("piped"), KEEP);
    let err = collect(child.stderr.take().expect("piped"), KEEP);
    let ok = wait(&mut child, timeout);
    let out = out.join().unwrap_or_default();
    finish(what, ok, err)?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

pub fn to_file(
    what: &str,
    command: &mut Command,
    path: &Path,
    limit: u64,
    timeout: Duration,
) -> anyhow::Result<u64> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| anyhow::anyhow!("{what} could not start: {e}"))?;
    let from = child.stdout.take().expect("piped");
    let err = collect(child.stderr.take().expect("piped"), KEEP);
    let copy = std::thread::spawn(move || -> std::io::Result<u64> {
        let mut from = from.take(limit.saturating_add(1));
        let bytes = std::io::copy(&mut from, &mut file)?;
        file.flush()?;
        file.sync_all()?;
        Ok(bytes)
    });
    let ok = wait(&mut child, timeout);
    let copied = copy.join().unwrap_or_else(|_| Ok(0));
    let done = match copied {
        Ok(bytes) if bytes > limit => Err(anyhow::anyhow!("{what} needs more room than is free")),
        Ok(bytes) => finish(what, ok, err).map(|()| bytes),
        Err(e) => Err(anyhow::anyhow!("{what} could not be saved: {e}")),
    };
    if done.is_err() {
        let _ = std::fs::remove_file(path);
    }
    done
}

pub fn from_file(
    what: &str,
    command: &mut Command,
    path: &Path,
    keep: usize,
    timeout: Duration,
) -> anyhow::Result<String> {
    let mut child = command
        .stdin(Stdio::from(std::fs::File::open(path)?))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| anyhow::anyhow!("{what} could not start: {e}"))?;
    let out = collect(child.stdout.take().expect("piped"), keep);
    let err = collect(child.stderr.take().expect("piped"), KEEP);
    let ok = wait(&mut child, timeout);
    let out = out.join().unwrap_or_default();
    finish(what, ok, err)?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", script]);
        c
    }

    const SOON: Duration = Duration::from_secs(10);

    #[test]
    fn output_comes_back_and_failures_say_why() {
        assert_eq!(output("echo", &mut sh("echo hi"), SOON).unwrap(), "hi\n");
        let e = output(
            "it",
            &mut sh("echo first >&2; echo no room >&2; exit 1"),
            SOON,
        );
        assert_eq!(e.unwrap_err().to_string(), "it failed: no room");
    }

    #[test]
    fn a_hung_command_is_stopped() {
        let started = Instant::now();
        let e = output(
            "sleep",
            Command::new("sleep").arg("30"),
            Duration::from_millis(300),
        );
        assert!(e.unwrap_err().to_string().contains("longer than"));
        assert!(started.elapsed() < SOON);
    }

    #[test]
    fn a_dump_that_is_too_big_or_fails_leaves_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.dump");
        assert_eq!(
            to_file("dump", &mut sh("printf 12345"), &path, 5, SOON).unwrap(),
            5
        );
        std::fs::remove_file(&path).unwrap();
        assert!(to_file("dump", &mut sh("printf 123456"), &path, 5, SOON).is_err());
        assert!(!path.exists());
        assert!(to_file("dump", &mut sh("printf 1; exit 2"), &path, 5, SOON).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn a_file_goes_in_on_stdin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("in");
        std::fs::write(&path, "ok").unwrap();
        let got = from_file("read", &mut sh("cat; echo more"), &path, 4, SOON).unwrap();
        assert_eq!(got, "okmo");
    }
}
