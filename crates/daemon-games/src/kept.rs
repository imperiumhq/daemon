use std::io::ErrorKind;
use std::path::Path;

use serde::de::DeserializeOwned;

use crate::{Error, Result};

pub fn list<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(broken(path, e)),
    };
    serde_json::from_slice(&bytes).map_err(|e| broken(path, e))
}

fn broken(path: &Path, why: impl std::fmt::Display) -> Error {
    Error::Runtime(format!(
        "{} can't be read, so nothing was changed: {why}",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_missing_list_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list.json");
        assert_eq!(list::<u32>(&path).unwrap(), Vec::<u32>::new());
        std::fs::write(&path, "[1, 2]").unwrap();
        assert_eq!(list::<u32>(&path).unwrap(), [1, 2]);
        std::fs::write(&path, "[1, 2").unwrap();
        assert!(list::<u32>(&path).is_err());
        assert!(list::<u32>(dir.path()).is_err());
    }
}
