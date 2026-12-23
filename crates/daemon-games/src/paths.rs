use std::io;
use std::path::{Path, PathBuf};

use crate::Error;

const MOST_TEXT: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct Most {
    count: usize,
    text: usize,
    advice: &'static str,
}

pub const SERVER: Most = Most {
    count: 1_000_000,
    text: MOST_TEXT,
    advice: "Delete some, or leave them out of backups with .pteroignore",
};

pub const WHOLE_SERVER: Most = Most {
    count: 1_000_000,
    text: MOST_TEXT,
    advice: "Delete some first",
};

pub const SELECTION: Most = Most {
    count: 500_000,
    text: MOST_TEXT,
    advice: "Pick less",
};

pub struct Paths {
    most: Most,
    count: usize,
    text: usize,
    pub all: Vec<PathBuf>,
}

impl Paths {
    pub fn up_to(most: Most) -> Self {
        #[cfg(test)]
        let most = Most {
            count: tests::MOST.get().unwrap_or(most.count),
            ..most
        };
        Paths {
            most,
            count: 0,
            text: 0,
            all: Vec::new(),
        }
    }

    pub fn count(&mut self, path: &Path) -> io::Result<()> {
        self.count += 1;
        self.text += path.as_os_str().len();
        let Most {
            count,
            text,
            advice,
        } = self.most;
        let why = if self.count > count {
            format!("there are more than {count} files and folders")
        } else if self.text > text {
            "the names of the files and folders are too long together".into()
        } else {
            return Ok(());
        };
        Err(io::Error::other(Error::Invalid(format!(
            "{why}, which is too much to pack at once. {advice}"
        ))))
    }

    pub fn keep(&mut self, path: PathBuf) -> io::Result<()> {
        self.count(&path)?;
        self.all.push(path);
        Ok(())
    }
}

pub fn told(e: io::Error) -> Error {
    e.downcast::<Error>().unwrap_or_else(Error::Io)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        pub(super) static MOST: Cell<Option<usize>> = const { Cell::new(None) };
    }

    pub(crate) fn with_most<T>(count: usize, work: impl FnOnce() -> T) -> T {
        MOST.set(Some(count));
        let done = work();
        MOST.set(None);
        done
    }

    #[test]
    fn a_big_server_fits_and_a_huge_one_does_not() {
        let name = Path::new("world/region/r.-100.-100.mca");
        for most in [SERVER, WHOLE_SERVER, SELECTION] {
            let mut paths = Paths::up_to(most);
            assert!((0..most.count).all(|_| paths.count(name).is_ok()));
            let e = told(paths.count(name).unwrap_err());
            assert_eq!(e.status(), 400);
            let e = e.to_string();
            assert!(e.contains(&most.count.to_string()), "{e}");
            assert!(e.ends_with(most.advice), "{e}");
        }
        let long = "n".repeat(crate::within::LONGEST_PATH);
        let mut paths = Paths::up_to(SERVER);
        let fit = MOST_TEXT / long.len();
        assert!((0..fit).all(|_| paths.count(Path::new(&long)).is_ok()));
        assert!(paths.count(Path::new(&long)).is_err());
    }
}
