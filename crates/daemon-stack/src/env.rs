use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub fn get(text: &str, key: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.trim().trim_matches(['"', '\'']).to_string())
}

pub fn set(text: &str, key: &str, value: &str) -> String {
    let mut found = false;
    let mut out = String::with_capacity(text.len() + 16);
    for line in text.lines() {
        if line.split_once('=').is_some_and(|(k, _)| k == key) {
            if !found {
                out.push_str(&format!("{key}={value}\n"));
            }
            found = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !found {
        out.push_str(&format!("{key}={value}\n"));
    }
    out
}

pub fn write(path: &Path, text: &str) -> std::io::Result<()> {
    let mode = std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o600);
    replace(path, text.as_bytes(), mode)
}

pub fn replace(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".updating");
    let staged = path.with_file_name(name);
    let _ = std::fs::remove_file(&staged);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&staged)?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&staged, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENV: &str =
        "# IMPERIUM_VERSION=no\nIMPERIUM_VERSION=0.5.0\nAPP_KEY=a=b==\nPANEL_URL=https://x\n";

    #[test]
    fn only_the_version_line_changes() {
        let next = set(ENV, "IMPERIUM_VERSION", "0.6.0");
        assert_eq!(next, ENV.replace("=0.5.0", "=0.6.0"));
        assert_eq!(get(&next, "IMPERIUM_VERSION").as_deref(), Some("0.6.0"));
        assert_eq!(get(&next, "APP_KEY").as_deref(), Some("a=b=="));
        assert_eq!(get(&next, "MISSING"), None);
    }

    #[test]
    fn writing_keeps_the_file_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env");
        std::fs::write(&path, ENV).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        write(&path, "A=1\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "A=1\n");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
