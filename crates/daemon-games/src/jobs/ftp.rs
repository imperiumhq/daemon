use std::net::SocketAddr;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::{CONNECT, Found, Protocol, Source, Take, What, dial, in_time, keep};
use crate::{Error, Result};

const PIECE: usize = 128 * 1024;
const LONGEST_LINE: u64 = 16 * 1024;
const LONGEST_LIST: u64 = 32 * 1024 * 1024;
const MOST_LINES: usize = 1000;
const TLS_FROM_THE_START: u16 = 990;

trait Pipe: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Pipe for T {}

struct Lock {
    connector: TlsConnector,
    name: ServerName<'static>,
}

impl Lock {
    fn new(host: &str) -> Result<Self> {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Runtime(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Lock {
            connector: TlsConnector::from(Arc::new(config)),
            name: ServerName::try_from(host.to_string())
                .map_err(|_| Error::Invalid(format!("{host} can't be used with FTPS")))?,
        })
    }

    async fn wrap(&self, stream: Box<dyn Pipe>) -> Result<Box<dyn Pipe>> {
        let safe = self
            .connector
            .connect(self.name.clone(), stream)
            .await
            .map_err(|e| {
                Error::Invalid(format!(
                    "the other host's certificate or encryption doesn't work: {e}. SFTP may work instead"
                ))
            })?;
        Ok(Box::new(safe))
    }
}

pub struct Ftp {
    control: BufReader<Box<dyn Pipe>>,
    peer: SocketAddr,
    lock: Option<Lock>,
    lists: bool,
    old_ports: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Said {
    code: u16,
    text: String,
}

impl Said {
    fn is(&self, hundred: u16) -> bool {
        self.code / 100 == hundred
    }

    fn trouble(&self, what: &str) -> Error {
        let text: String = self.text.chars().take(200).collect();
        Error::Invalid(format!("{what}: {} {text}", self.code))
    }
}

fn cut(e: std::io::Error) -> Error {
    Error::Runtime(format!("the other host stopped: {e}"))
}

async fn line(from: &mut (impl AsyncBufReadExt + Unpin)) -> Result<String> {
    let mut bytes = Vec::new();
    let read = (&mut *from)
        .take(LONGEST_LINE)
        .read_until(b'\n', &mut bytes)
        .await
        .map_err(cut)?;
    if read == 0 || bytes.last() != Some(&b'\n') {
        return Err(Error::Runtime(
            "the other host closed the connection".into(),
        ));
    }
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.trim_end_matches(['\r', '\n']).to_string())
}

async fn listen(from: &mut (impl AsyncBufReadExt + Unpin)) -> Result<Said> {
    let strange = || Error::Runtime("the other host doesn't speak FTP".into());
    let first = line(from).await?;
    let code: u16 = first
        .get(..3)
        .and_then(|c| c.parse().ok())
        .ok_or_else(strange)?;
    let said = Said {
        code,
        text: first.get(4..).unwrap_or_default().to_string(),
    };
    if first.as_bytes().get(3) != Some(&b'-') {
        return Ok(said);
    }
    let last = format!("{code} ");
    for _ in 0..MOST_LINES {
        if line(from).await?.starts_with(&last) {
            return Ok(said);
        }
    }
    Err(strange())
}

fn easy_port(text: &str) -> Option<u16> {
    let inside = text.split_once('(')?.1.split_once(')')?.0;
    let mark = inside.chars().next()?;
    inside.split(mark).nth(3)?.parse().ok()
}

fn old_port(text: &str) -> Option<u16> {
    let start = text.find(|c: char| c.is_ascii_digit())?;
    let numbers: Vec<u16> = text[start..]
        .split(|c: char| !c.is_ascii_digit())
        .take(6)
        .filter_map(|n| n.parse().ok())
        .collect();
    match numbers.as_slice() {
        [_, _, _, _, high, low] if *high < 256 && *low < 256 => Some(high * 256 + low),
        _ => None,
    }
}

fn from_facts(line: &str) -> Option<Found> {
    let (facts, name) = line.split_once(' ')?;
    let fact = |wanted: &str| {
        facts.split(';').find_map(|fact| {
            let (key, value) = fact.split_once('=')?;
            key.eq_ignore_ascii_case(wanted).then_some(value)
        })
    };
    let kind = match fact("type")?.to_ascii_lowercase().as_str() {
        "file" => What::File,
        "dir" => What::Directory,
        _ => return None,
    };
    Some(Found {
        name: name.to_string(),
        size: fact("size").and_then(|s| s.parse().ok()).unwrap_or(0),
        kind,
    })
}

fn after_words(line: &str, count: usize) -> Option<&str> {
    let mut rest = line;
    for _ in 0..count {
        rest = rest.trim_start();
        rest = &rest[rest.find(' ')?..];
    }
    rest.strip_prefix(' ')
}

fn from_unix(line: &str) -> Option<Found> {
    let kind = match line.as_bytes().first()? {
        b'-' => What::File,
        b'd' => What::Directory,
        _ => return None,
    };
    let size = line.split_whitespace().nth(4)?.parse().ok()?;
    Some(Found {
        name: after_words(line, 8)?.to_string(),
        size,
        kind,
    })
}

fn from_windows(line: &str) -> Option<Found> {
    let mut words = line.split_whitespace();
    let date = words.next()?;
    if !date.starts_with(|c: char| c.is_ascii_digit()) || !date.contains('-') {
        return None;
    }
    let size = words.nth(1)?;
    let (kind, size) = match size {
        "<DIR>" => (What::Directory, 0),
        size => (What::File, size.parse().ok()?),
    };
    Some(Found {
        name: after_words(line, 3)?.trim_start().to_string(),
        size,
        kind,
    })
}

impl Ftp {
    pub async fn open(source: &Source, private: bool) -> Result<Self> {
        let stream = dial(&source.host, source.port, private).await?;
        let peer = stream.peer_addr()?;
        let lock = match source.protocol {
            Protocol::Ftps => Some(Lock::new(&source.host)?),
            _ => None,
        };
        let early = lock.is_some() && source.port == TLS_FROM_THE_START;
        in_time(async {
            let mut control: Box<dyn Pipe> = Box::new(stream);
            if let Some(lock) = lock.as_ref().filter(|_| early) {
                control = lock.wrap(control).await?;
            }
            let mut ftp = Ftp {
                control: BufReader::new(control),
                peer,
                lock,
                lists: true,
                old_ports: false,
            };
            let hello = listen(&mut ftp.control).await?;
            if !hello.is(2) {
                return Err(hello.trouble("the other host doesn't let anyone in"));
            }
            if ftp.lock.is_some() && !early {
                ftp = ftp.lock_up().await?;
            }
            ftp.sign_in(source).await?;
            Ok(ftp)
        })
        .await
    }

    async fn lock_up(mut self) -> Result<Self> {
        let said = self.say("AUTH TLS").await?;
        if !said.is(2) {
            return Err(said.trouble("the other host has no FTPS on this port"));
        }
        let plain = std::mem::replace(
            &mut self.control,
            BufReader::new(Box::new(tokio::io::empty())),
        );
        if let Some(lock) = &self.lock {
            self.control = BufReader::new(lock.wrap(plain.into_inner()).await?);
        }
        Ok(self)
    }

    async fn sign_in(&mut self, source: &Source) -> Result<()> {
        let mut said = self.say(&format!("USER {}", source.username)).await?;
        if said.code == 331 {
            let password = source.password.as_deref().unwrap_or_default();
            said = self.say(&format!("PASS {password}")).await?;
        }
        if !said.is(2) {
            return Err(Error::Invalid(
                "the other host doesn't accept this username or password".into(),
            ));
        }
        if self.lock.is_some() {
            self.say("PBSZ 0").await?;
            let said = self.say("PROT P").await?;
            if !said.is(2) {
                return Err(said.trouble("the other host doesn't encrypt files"));
            }
        }
        self.say("OPTS UTF8 ON").await?;
        let said = self.say("TYPE I").await?;
        match said.is(2) {
            true => Ok(()),
            false => Err(said.trouble("the other host can't send files as they are")),
        }
    }

    async fn say(&mut self, command: &str) -> Result<Said> {
        if command.contains(['\r', '\n', '\0']) {
            return Err(Error::Invalid("that name can't be used over FTP".into()));
        }
        self.control
            .write_all(format!("{command}\r\n").as_bytes())
            .await
            .map_err(cut)?;
        self.control.flush().await.map_err(cut)?;
        listen(&mut self.control).await
    }

    async fn data(&mut self, command: &str) -> Result<Option<Box<dyn Pipe>>> {
        let mut port = None;
        if !self.old_ports {
            let said = self.say("EPSV").await?;
            port = easy_port(&said.text).filter(|_| said.code == 229);
            self.old_ports = port.is_none();
        }
        if port.is_none() {
            let said = self.say("PASV").await?;
            port = old_port(&said.text).filter(|_| said.code == 227);
        }
        let port = port
            .filter(|port| *port > 0)
            .ok_or_else(|| Error::Invalid("the other host has no passive mode".into()))?;
        let address = SocketAddr::new(self.peer.ip(), port);
        let stream = tokio::time::timeout(CONNECT, TcpStream::connect(address))
            .await
            .map_err(|_| Error::Runtime("the other host's passive port doesn't answer".into()))?
            .map_err(cut)?;
        let said = self.say(command).await?;
        if !said.is(1) {
            return match said.is(5) {
                true => Ok(None),
                false => Err(said.trouble("the other host can't send that")),
            };
        }
        let stream: Box<dyn Pipe> = Box::new(stream);
        Ok(Some(match &self.lock {
            Some(lock) => lock.wrap(stream).await?,
            None => stream,
        }))
    }

    async fn finish(&mut self) -> Result<()> {
        let said = listen(&mut self.control).await?;
        match said.is(2) {
            true => Ok(()),
            false => Err(said.trouble("the other host stopped halfway")),
        }
    }

    async fn text(&mut self, command: &str) -> Result<Option<String>> {
        let Some(data) = self.data(command).await? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        let read = data.take(LONGEST_LIST).read_to_end(&mut bytes).await;
        read.or_else(quiet_end).map_err(cut)?;
        if bytes.len() as u64 >= LONGEST_LIST {
            return Err(Error::Invalid(
                "a folder on the other host has too many files".into(),
            ));
        }
        self.finish().await?;
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    }

    pub async fn list(&mut self, folder: &str) -> Result<Vec<Found>> {
        in_time(async {
            let said = self.say(&format!("CWD {folder}")).await?;
            if !said.is(2) {
                return Err(said.trouble(&format!("{folder} can't be opened")));
            }
            if self.lists {
                match self.text("MLSD").await? {
                    Some(text) => return kept(text.lines().filter_map(from_facts)),
                    None => self.lists = false,
                }
            }
            let text = match self.text("LIST -a").await? {
                Some(text) => text,
                None => self.text("LIST").await?.unwrap_or_default(),
            };
            kept(
                text.lines()
                    .filter_map(|line| from_unix(line).or_else(|| from_windows(line))),
            )
        })
        .await
    }

    pub async fn read(&mut self, file: &str, take: &mut Take<'_>) -> Result<()> {
        let mut data = in_time(self.data(&format!("RETR {file}")))
            .await?
            .ok_or_else(|| Error::Invalid(format!("{file} can't be read on the other host")))?;
        let mut piece = vec![0; PIECE];
        loop {
            let read = async { data.read(&mut piece).await.or_else(quiet_end).map_err(cut) };
            let n = in_time(read).await?;
            if n == 0 {
                break;
            }
            take(&piece[..n])?;
        }
        drop(data);
        in_time(self.finish()).await
    }
}

fn kept(all: impl Iterator<Item = Found>) -> Result<Vec<Found>> {
    let mut found = Vec::new();
    for one in all {
        keep(&mut found, one)?;
    }
    Ok(found)
}

fn quiet_end(e: std::io::Error) -> std::io::Result<usize> {
    match e.kind() {
        std::io::ErrorKind::UnexpectedEof => Ok(0),
        _ => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_both_kinds_of_ports() {
        assert_eq!(
            easy_port("Entering Extended Passive Mode (|||50123|)"),
            Some(50123)
        );
        assert_eq!(easy_port("nothing here"), None);
        assert_eq!(
            old_port("Entering Passive Mode (10,0,0,5,195,80)."),
            Some(195 * 256 + 80)
        );
        assert_eq!(old_port("=127,0,0,1,4,1"), Some(1025));
        assert_eq!(old_port("Entering Passive Mode (1,2,3)"), None);
        assert_eq!(old_port("(1,2,3,4,999,1)"), None);
    }

    #[test]
    fn reads_every_kind_of_listing() {
        let found = |name: &str, size, kind| {
            Some(Found {
                name: name.into(),
                size,
                kind,
            })
        };
        assert_eq!(
            from_facts("type=file;size=12;modify=20260101000000; my world.zip"),
            found("my world.zip", 12, What::File)
        );
        assert_eq!(
            from_facts("Type=dir;Perm=el; plugins"),
            found("plugins", 0, What::Directory)
        );
        assert_eq!(from_facts("type=cdir;perm=el; ."), None);
        assert_eq!(
            from_unix("-rw-r--r--   1 me  me      2048 Jan  1 12:00 my world.zip"),
            found("my world.zip", 2048, What::File)
        );
        assert_eq!(
            from_unix("drwxr-xr-x 2 me me 4096 Jan 1 2025 logs"),
            found("logs", 4096, What::Directory)
        );
        assert_eq!(from_unix("lrwxrwxrwx 1 a a 4 Jan 1 2025 x -> /etc"), None);
        assert_eq!(from_unix("total 12"), None);
        assert_eq!(
            from_windows("12-21-26  03:15PM       <DIR>          my logs"),
            found("my logs", 0, What::Directory)
        );
        assert_eq!(
            from_windows("12-21-26  03:15PM                 1234 a b.txt"),
            found("a b.txt", 1234, What::File)
        );
    }

    #[tokio::test]
    async fn answers_over_many_lines_are_one_answer() {
        let mut text: &[u8] = b"220-Welcome\r\n221 not the end\r\n220 end\r\n331 next\r\n";
        let said = listen(&mut text).await.unwrap();
        assert_eq!((said.code, said.text.as_str()), (220, "Welcome"));
        assert_eq!(listen(&mut text).await.unwrap().code, 331);
        let mut strange: &[u8] = b"SSH-2.0-OpenSSH\r\n";
        assert!(listen(&mut strange).await.is_err());
        let mut cut_off: &[u8] = b"220 hel";
        assert!(listen(&mut cut_off).await.is_err());
    }
}
