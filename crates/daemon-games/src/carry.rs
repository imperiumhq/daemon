use std::io::{Error, ErrorKind, Read, Result, Write};

use axum::body::Bytes;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

const PIECE: usize = 256 * 1024;
const BIGGEST: usize = 1024 * 1024;
pub const WAITING: usize = 16;

pub type Piece = Result<Bytes>;

pub struct Sending {
    to: mpsc::Sender<Piece>,
    now: Vec<u8>,
    hash: Sha256,
    bytes: u64,
}

impl Sending {
    pub fn new(to: mpsc::Sender<Piece>) -> Self {
        Sending {
            to,
            now: Vec::with_capacity(PIECE),
            hash: Sha256::new(),
            bytes: 0,
        }
    }

    fn give(&self, piece: Vec<u8>) -> Result<()> {
        self.to
            .blocking_send(Ok(Bytes::from(piece)))
            .map_err(|_| ErrorKind::BrokenPipe.into())
    }

    fn push(&mut self) -> Result<()> {
        if self.now.is_empty() {
            return Ok(());
        }
        self.hash.update(&self.now);
        self.bytes += self.now.len() as u64;
        let mut piece = Vec::with_capacity(self.now.len() + 4);
        piece.extend((self.now.len() as u32).to_be_bytes());
        piece.append(&mut self.now);
        self.give(piece)
    }

    pub fn finish(mut self) -> Result<u64> {
        self.push()?;
        let mut last = 0u32.to_be_bytes().to_vec();
        last.extend(std::mem::take(&mut self.hash).finalize());
        self.give(last)?;
        Ok(self.bytes)
    }
}

impl Write for Sending {
    fn write(&mut self, bytes: &[u8]) -> Result<usize> {
        let n = bytes.len().min(PIECE - self.now.len());
        self.now.extend_from_slice(&bytes[..n]);
        if self.now.len() == PIECE {
            self.push()?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

pub struct Arriving {
    from: mpsc::Receiver<Piece>,
    now: Bytes,
    left: usize,
    hash: Sha256,
    bytes: u64,
    whole: bool,
}

impl Arriving {
    pub fn new(from: mpsc::Receiver<Piece>) -> Self {
        Arriving {
            from,
            now: Bytes::new(),
            left: 0,
            hash: Sha256::new(),
            bytes: 0,
            whole: false,
        }
    }

    fn raw(&mut self, out: &mut [u8]) -> Result<usize> {
        while self.now.is_empty() {
            self.now = self.from.blocking_recv().ok_or_else(|| {
                Error::new(
                    ErrorKind::UnexpectedEof,
                    "the other node stopped before everything was sent",
                )
            })??;
        }
        let n = out.len().min(self.now.len());
        out[..n].copy_from_slice(&self.now.split_to(n));
        Ok(n)
    }

    fn exactly<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0; N];
        let mut have = 0;
        while have < N {
            have += self.raw(&mut out[have..])?;
        }
        Ok(out)
    }

    pub fn finish(mut self) -> Result<u64> {
        std::io::copy(&mut self, &mut std::io::sink())?;
        Ok(self.bytes)
    }
}

impl Read for Arriving {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.whole || out.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            self.left = u32::from_be_bytes(self.exactly()?) as usize;
            if self.left == 0 {
                let sum: [u8; 32] = self.exactly()?;
                self.whole = sum[..] == self.hash.finalize_reset()[..];
                return match self.whole {
                    true => Ok(0),
                    false => Err(Error::new(
                        ErrorKind::InvalidData,
                        "the files arrived damaged",
                    )),
                };
            }
            if self.left > BIGGEST {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "the other node sent something else",
                ));
            }
        }
        let most = out.len().min(self.left);
        let n = self.raw(&mut out[..most])?;
        self.hash.update(&out[..n]);
        self.left -= n;
        self.bytes += n as u64;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent(content: &[u8]) -> Vec<u8> {
        let (to, mut from) = mpsc::channel(64);
        let mut out = Sending::new(to);
        out.write_all(content).unwrap();
        assert_eq!(out.finish().unwrap(), content.len() as u64);
        let mut all = Vec::new();
        while let Some(piece) = from.blocking_recv() {
            all.extend_from_slice(&piece.unwrap());
        }
        all
    }

    fn arrive(raw: &[u8], cut: usize) -> Result<Vec<u8>> {
        let (to, from) = mpsc::channel(raw.len() + 1);
        for piece in raw.chunks(cut) {
            to.blocking_send(Ok(Bytes::copy_from_slice(piece))).unwrap();
        }
        drop(to);
        let mut arriving = Arriving::new(from);
        let mut out = Vec::new();
        arriving.read_to_end(&mut out)?;
        assert_eq!(arriving.finish()?, out.len() as u64);
        Ok(out)
    }

    #[test]
    fn what_is_sent_arrives_however_it_is_cut() {
        for size in [0, 1, PIECE - 1, PIECE, PIECE * 2 + 5] {
            let content: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
            let raw = sent(&content);
            for cut in [997, PIECE, usize::MAX] {
                assert_eq!(arrive(&raw, cut).unwrap(), content, "{size} in {cut}");
            }
        }
        assert_eq!(arrive(&sent(b"tiny"), 1).unwrap(), b"tiny");
    }

    #[test]
    fn less_or_other_bytes_are_noticed() {
        let raw = sent(b"a world");
        for end in [0, 3, 8, raw.len() - 1] {
            assert!(arrive(&raw[..end], 4).is_err(), "{end}");
        }
        let mut other = raw.clone();
        other[6] ^= 1;
        assert!(arrive(&other, 64).is_err());
        assert!(arrive(b"\xff\xff\xff\xff....", 64).is_err());
    }

    #[test]
    fn nobody_listening_stops_the_sender() {
        let (to, from) = mpsc::channel(1);
        drop(from);
        let mut out = Sending::new(to);
        let written = out.write_all(&vec![0; PIECE + 1]);
        assert_eq!(written.unwrap_err().kind(), ErrorKind::BrokenPipe);
    }
}
