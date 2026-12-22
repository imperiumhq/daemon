use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use daemon_protocol::{StreamFrame, StreamKind};
use serde::Serialize;
use tokio::sync::{broadcast, mpsc, oneshot};
use uuid::Uuid;

use crate::model::ServerState;
use crate::server::{Condition, now_ms};
use crate::stats::Stats;

pub const HISTORY_LINES: usize = 500;
const LONGEST_LINE: usize = 8 * 1024;

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "event", content = "args", rename_all = "snake_case")]
pub enum Event {
    Console(String),
    Install(String),
    Status(ServerState),
    Stats(Stats),
    Daemon(String),
    Condition(Box<Condition>),
}

enum Mark {
    Text(String),
    Pattern(regex::Regex),
}

struct Ready {
    marks: Vec<Mark>,
    strip: bool,
    tell: oneshot::Sender<()>,
}

pub struct Done {
    marks: Vec<Mark>,
    strip: bool,
}

impl Done {
    pub fn new(lines: &[String], strip: bool) -> Option<Self> {
        let marks: Vec<Mark> = lines
            .iter()
            .filter(|line| !line.is_empty())
            .map(|line| match line.strip_prefix("regex:") {
                Some(pattern) => match regex::Regex::new(pattern) {
                    Ok(regex) => Mark::Pattern(regex),
                    Err(_) => Mark::Text(line.clone()),
                },
                None => Mark::Text(line.clone()),
            })
            .collect();
        (!marks.is_empty()).then_some(Done { marks, strip })
    }

    pub fn is_in(&self, line: &str) -> bool {
        found(&self.marks, self.strip, line)
    }
}

fn found(marks: &[Mark], strip: bool, line: &str) -> bool {
    let plain = (strip || line.contains('\u{1b}')).then(|| strip_ansi(line));
    let hit = |text: &str| {
        marks.iter().any(|mark| match mark {
            Mark::Text(want) => text.contains(want.as_str()),
            Mark::Pattern(regex) => regex.is_match(text),
        })
    };
    hit(line) || plain.is_some_and(|p| hit(&p))
}

pub fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub struct Console {
    server: Uuid,
    events: broadcast::Sender<Event>,
    inner: Mutex<Inner>,
    frames: Option<mpsc::Sender<StreamFrame>>,
}

struct Inner {
    history: VecDeque<(Option<u64>, String)>,
    partial: Vec<u8>,
    window: Instant,
    in_window: usize,
    throttled: bool,
    ready: Option<Ready>,
}

fn half_a_letter(raw: &[u8]) -> usize {
    let tail = raw.iter().rev().take(3).enumerate();
    for (n, byte) in tail {
        let needs = match byte {
            0x80..=0xbf => continue,
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf7 => 4,
            _ => 0,
        };
        return if needs > n + 1 { n + 1 } else { 0 };
    }
    0
}

fn split(raw: &[u8], lines: &mut Vec<String>) {
    let end = raw.iter().rposition(|b| !matches!(b, b'\n' | b'\r'));
    let text = String::from_utf8_lossy(&raw[..end.map_or(0, |end| end + 1)]);
    let mut rest = text.as_ref();
    while rest.len() > LONGEST_LINE {
        let (now, later) = rest.split_at(rest.floor_char_boundary(LONGEST_LINE));
        lines.push(now.to_string());
        rest = later;
    }
    lines.push(rest.to_string());
}

impl Console {
    pub fn new(server: Uuid, frames: Option<mpsc::Sender<StreamFrame>>) -> Self {
        let (events, _) = broadcast::channel(1024);
        Console {
            server,
            events,
            inner: Mutex::new(Inner {
                history: VecDeque::with_capacity(HISTORY_LINES),
                partial: Vec::new(),
                window: Instant::now(),
                in_window: 0,
                throttled: false,
                ready: None,
            }),
            frames,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    pub fn when_done(&self, done: Done) -> oneshot::Receiver<()> {
        let (tell, told) = oneshot::channel();
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).ready = Some(Ready {
            marks: done.marks,
            strip: done.strip,
            tell,
        });
        told
    }

    pub fn preload(&self, bytes: &[u8]) {
        let mut lines = Vec::new();
        for line in bytes.split_inclusive(|b| *b == b'\n') {
            split(line, &mut lines);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        for line in lines {
            if inner.history.len() == HISTORY_LINES {
                inner.history.pop_front();
            }
            inner.history.push_back((None, line));
        }
    }

    pub fn emit(&self, event: Event) {
        let _ = self.events.send(event);
    }

    pub fn history(&self, last: usize) -> Vec<String> {
        self.dated(last).into_iter().map(|(_, line)| line).collect()
    }

    pub fn dated(&self, last: usize) -> Vec<(Option<u64>, String)> {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let skip = inner.history.len().saturating_sub(last);
        inner.history.iter().skip(skip).cloned().collect()
    }

    pub fn push_bytes(&self, bytes: &[u8]) {
        let lines = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let mut lines = Vec::new();
            for piece in bytes.split_inclusive(|b| *b == b'\n') {
                inner.partial.extend_from_slice(piece);
                let whole = piece.ends_with(b"\n");
                if whole || inner.partial.len() >= LONGEST_LINE {
                    let end = inner.partial.len() - half_a_letter(&inner.partial);
                    let rest = inner.partial.split_off(end);
                    split(&std::mem::replace(&mut inner.partial, rest), &mut lines);
                }
            }
            lines
        };
        for line in lines {
            self.line(line);
        }
    }

    pub fn flush(&self) {
        let rest = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut inner.partial)
        };
        if !rest.is_empty() {
            let mut lines = Vec::new();
            split(&rest, &mut lines);
            for line in lines {
                self.line(line);
            }
        }
    }

    pub fn line(&self, line: String) {
        let notice = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if inner.window.elapsed() >= Duration::from_secs(1) {
                inner.window = Instant::now();
                inner.in_window = 0;
                inner.throttled = false;
            }
            if inner
                .ready
                .as_ref()
                .is_some_and(|r| found(&r.marks, r.strip, &line))
                && let Some(ready) = inner.ready.take()
            {
                let _ = ready.tell.send(());
            }
            inner.in_window += 1;
            if inner.history.len() == HISTORY_LINES {
                inner.history.pop_front();
            }
            inner.history.push_back((Some(now_ms()), line.clone()));
            if inner.in_window > daemon_streams::LINE_RATE_CAP {
                if inner.throttled {
                    return;
                }
                inner.throttled = true;
                Some("console output is coming too fast; some lines were not sent live".to_string())
            } else {
                None
            }
        };
        if let Some(notice) = notice {
            self.emit(Event::Daemon(notice));
            return;
        }
        if let Some(frames) = &self.frames {
            let _ = frames.try_send(daemon_streams::frame(
                self.server,
                StreamKind::LogLine,
                format!("{line}\n").as_bytes(),
                false,
            ));
        }
        self.emit(Event::Console(line));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_chunks_into_lines() {
        let console = Console::new(Uuid::new_v4(), None);
        let mut rx = console.subscribe();
        console.push_bytes(b"[Server] Starting\r\n[Ser");
        console.push_bytes(b"ver] Done (1.2s)!\npartial");
        assert_eq!(
            rx.try_recv().unwrap(),
            Event::Console("[Server] Starting".into())
        );
        assert_eq!(
            rx.try_recv().unwrap(),
            Event::Console("[Server] Done (1.2s)!".into())
        );
        assert!(rx.try_recv().is_err());
        console.flush();
        assert_eq!(rx.try_recv().unwrap(), Event::Console("partial".into()));
    }

    #[test]
    fn long_lines_come_in_parts_and_nothing_is_lost() {
        let console = Console::new(Uuid::new_v4(), None);
        let long = "é".repeat(LONGEST_LINE);
        console.push_bytes(format!("{long}\r\nnext\n\nlast\n").as_bytes());
        let all = console.history(usize::MAX);
        assert!(all.iter().all(|line| line.len() <= LONGEST_LINE));
        assert_eq!(all.concat(), format!("{long}nextlast"));
        let console = Console::new(Uuid::new_v4(), None);
        for piece in long.as_bytes().chunks(LONGEST_LINE + 1) {
            console.push_bytes(piece);
        }
        console.flush();
        assert_eq!(console.history(usize::MAX).concat(), long);
        let broken = Console::new(Uuid::new_v4(), None);
        for _ in 0..100 {
            broken.push_bytes(&[0xff; 1000]);
        }
        broken.flush();
        let all = broken.history(usize::MAX);
        assert!(all.iter().all(|line| line.len() <= LONGEST_LINE));
        assert_eq!(all.concat().chars().count(), 100_000);
        console.push_bytes(&vec![b'\n'; 1_000_000]);
        assert_eq!(console.history(usize::MAX).len(), HISTORY_LINES);
    }

    #[test]
    fn keeps_a_bounded_history() {
        let console = Console::new(Uuid::new_v4(), None);
        for n in 0..HISTORY_LINES + 10 {
            console.line(format!("line {n}"));
        }
        let all = console.history(usize::MAX);
        assert_eq!(all.len(), HISTORY_LINES);
        assert_eq!(all[0], "line 10");
        assert_eq!(
            console.history(2),
            vec![
                format!("line {}", HISTORY_LINES + 8),
                format!("line {}", HISTORY_LINES + 9)
            ]
        );
    }

    #[test]
    fn throttles_a_flood_but_keeps_it_in_history() {
        let console = Console::new(Uuid::new_v4(), None);
        let mut rx = console.subscribe();
        for n in 0..daemon_streams::LINE_RATE_CAP + 50 {
            console.line(format!("spam {n}"));
        }
        let mut live = 0;
        let mut notices = 0;
        while let Ok(event) = rx.try_recv() {
            match event {
                Event::Console(_) => live += 1,
                Event::Daemon(_) => notices += 1,
                _ => {}
            }
        }
        assert_eq!(live, daemon_streams::LINE_RATE_CAP);
        assert_eq!(notices, 1);
        assert_eq!(
            console.history(usize::MAX).len(),
            daemon_streams::LINE_RATE_CAP + 50
        );
    }

    fn lines(given: &[&str]) -> Vec<String> {
        given.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_done_line_is_seen_even_in_a_flood() {
        let console = Console::new(Uuid::new_v4(), None);
        console.line("Done (1s)!".into());
        let done = Done::new(&lines(&["Done ("]), false).unwrap();
        let mut told = console.when_done(done);
        assert!(told.try_recv().is_err());
        for n in 0..daemon_streams::LINE_RATE_CAP + 50 {
            console.line(format!("spam {n}"));
        }
        assert!(told.try_recv().is_err());
        console.line("\u{1b}[32mDone\u{1b}[0m (2s)!".into());
        assert_eq!(told.try_recv(), Ok(()));
    }

    #[test]
    fn done_can_be_a_pattern_and_empty_text_never_counts() {
        assert!(Done::new(&lines(&["", ""]), false).is_none());
        let done = Done::new(&lines(&["regex:^Ready in \\d+ms$"]), false).unwrap();
        assert!(done.is_in("Ready in 52ms"));
        assert!(!done.is_in("Not Ready in 52ms or so"));
        let broken = Done::new(&lines(&["regex:("]), false).unwrap();
        assert!(broken.is_in("a regex:( b"));
    }

    #[test]
    fn older_output_goes_to_the_history_only() {
        let console = Console::new(Uuid::new_v4(), None);
        let mut rx = console.subscribe();
        console.preload(b"one\r\ntwo\n");
        assert!(rx.try_recv().is_err());
        assert_eq!(console.history(5), ["one", "two"]);
        let before = now_ms();
        console.line("three".into());
        let dated = console.dated(2);
        assert_eq!(dated[0], (None, "two".into()));
        assert!(dated[1].0.is_some_and(|at| at >= before && at <= now_ms()));
    }

    #[tokio::test]
    async fn sends_stream_frames_for_the_panel_link() {
        let (tx, mut rx) = mpsc::channel(8);
        let server = Uuid::new_v4();
        let console = Console::new(server, Some(tx));
        console.line("hello".into());
        let frame = rx.recv().await.unwrap();
        assert_eq!(frame.session, server);
        assert_eq!(frame.kind, StreamKind::LogLine);
        assert_eq!(daemon_streams::decode(&frame), b"hello\n");
    }

    #[test]
    fn events_serialise_with_their_name_and_args() {
        let json = serde_json::to_value(Event::Console("hi".into())).unwrap();
        assert_eq!(json, serde_json::json!({"event": "console", "args": "hi"}));
        let json = serde_json::to_value(Event::Status(ServerState::Running)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"event": "status", "args": "running"})
        );
    }
}
