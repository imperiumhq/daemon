use std::process::Stdio;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::api::{Api, Reply, Shared};
use crate::console::strip_ansi;
use crate::secure::Channel;
use crate::{Error, Result};

const USUAL: usize = 500;
const MOST: usize = 2000;
const SCANNED: usize = 20_000;
const LONGEST: usize = 4000;
const PATIENCE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Line {
    pub at: u64,
    pub level: Level,
    pub message: String,
}

#[derive(Default)]
pub struct Logs {
    unit: Option<String>,
    channel: Channel,
}

static HIDDEN: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(imp1\.)[A-Za-z0-9_.-]+",
        r"(?i)(X-Amz-(?:Signature|Credential|Security-Token)=)[^&\s]+",
        r#"(?i)((?:password|passwd|passphrase|secret|token|private_?key|access_?key|api_?key)[a-z0-9_]*\\?"?\s*[=:]\s*\\?")[^"\\]*"#,
    ]
    .iter()
    .filter_map(|pattern| Regex::new(pattern).ok())
    .collect()
});

fn unit_of(cgroup: &str) -> Option<String> {
    cgroup.lines().find_map(|line| {
        let path = line.splitn(3, ':').nth(2)?;
        let mut parts = path.split('/').filter(|part| !part.is_empty());
        if parts.next()? != "system.slice" {
            return None;
        }
        parts
            .rfind(|part| part.ends_with(".service"))
            .map(str::to_string)
    })
}

fn hide(message: &str, secrets: &[String]) -> String {
    let known: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let mut text = daemon_core::redact::redact_known(message, &known);
    for pattern in HIDDEN.iter() {
        text = pattern.replace_all(&text, "${1}[redacted]").into_owned();
    }
    text
}

fn said(message: &str) -> Option<(Level, &str)> {
    let (first, rest) = message.trim_start().split_once(char::is_whitespace)?;
    let dated = first.len() > 18 && first.ends_with('Z') && first.contains('T');
    let rest = match dated {
        true => rest.trim_start(),
        false => return None,
    };
    let (level, text) = rest.split_once(char::is_whitespace)?;
    let level = match level {
        "TRACE" => Level::Trace,
        "DEBUG" => Level::Debug,
        "INFO" => Level::Info,
        "WARN" => Level::Warn,
        "ERROR" => Level::Error,
        _ => return None,
    };
    Some((level, text.trim_start()))
}

fn text_of(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Array(bytes) => {
            let bytes: Vec<u8> = bytes
                .iter()
                .filter_map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
                .collect();
            Some(String::from_utf8_lossy(&bytes).into_owned())
        }
        _ => None,
    }
}

fn read(entry: &Value, secrets: &[String]) -> Option<Line> {
    let field = |key: &str| entry.get(key).and_then(Value::as_str);
    let raw = strip_ansi(&text_of(entry.get("MESSAGE")?)?);
    let micros: u64 = field("__REALTIME_TIMESTAMP")?.parse().ok()?;
    let (level, text) = said(&raw).unwrap_or_else(|| {
        let level = match field("PRIORITY").and_then(|p| p.parse::<u8>().ok()) {
            _ if raw.contains("panicked at") => Level::Error,
            Some(0..=3) => Level::Error,
            Some(4) => Level::Warn,
            Some(7) => Level::Debug,
            _ => Level::Info,
        };
        (level, raw.as_str())
    });
    Some(Line {
        at: micros / 1_000_000,
        level,
        message: hide(text, secrets).chars().take(LONGEST).collect(),
    })
}

fn good_cursor(cursor: &str) -> bool {
    !cursor.is_empty()
        && cursor.len() <= 400
        && cursor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'=' || b == b';')
}

fn arguments(unit: &str, count: usize, before: Option<&str>) -> Vec<String> {
    let mut arguments = vec![
        "--no-pager".to_string(),
        "--quiet".into(),
        "--reverse".into(),
        "--output=json".into(),
        "--all".into(),
        "--output-fields=MESSAGE,PRIORITY".into(),
        format!("--unit={unit}"),
        format!("--lines={count}"),
    ];
    arguments.extend(before.map(|cursor| format!("--after-cursor={cursor}")));
    arguments
}

#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Page {
    pub lines: Vec<Line>,
    pub before: Option<String>,
}

struct Collector<'a> {
    wanted: usize,
    level: Level,
    secrets: &'a [String],
    page: Page,
    last: Option<String>,
}

impl Collector<'_> {
    fn take(&mut self, line: &str) -> bool {
        if self.page.lines.len() >= self.wanted {
            self.page.before = self.last.take();
            return false;
        }
        let Ok(entry) = serde_json::from_str::<Value>(line) else {
            return true;
        };
        self.last = entry
            .get("__CURSOR")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(line) = read(&entry, self.secrets).filter(|l| l.level >= self.level) {
            self.page.lines.push(line);
        }
        true
    }

    fn finish(mut self, cut: bool) -> Page {
        if cut && self.page.before.is_none() {
            self.page.before = self.last;
        }
        self.page.lines.reverse();
        self.page
    }
}

impl Logs {
    pub async fn open(channel: Channel) -> Self {
        let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        let mut logs = Logs {
            unit: unit_of(&cgroup),
            channel,
        };
        if let Err(e) = logs.page(1, Level::Trace, None).await {
            tracing::debug!(error = %e, "the daemon's own log can't be read");
            logs.unit = None;
        }
        logs
    }

    pub fn works(&self) -> bool {
        self.unit.is_some()
    }

    async fn page(&self, wanted: usize, level: Level, before: Option<&str>) -> Result<Page> {
        let unit = self.unit.as_deref().ok_or_else(|| {
            Error::Conflict(
                "this daemon doesn't run as a system service, so its log can't be read here".into(),
            )
        })?;
        if before.is_some_and(|cursor| !good_cursor(cursor)) {
            return Err(Error::Invalid("before isn't a place in the log".into()));
        }
        let scanned = match level {
            Level::Trace => wanted + 1,
            _ => SCANNED,
        };
        let mut child = Command::new("journalctl")
            .args(arguments(unit, scanned, before))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let output = child
            .stdout
            .take()
            .ok_or_else(|| Error::Runtime("journalctl has no output".into()))?;
        let secrets = [self.channel.key()];
        let mut collector = Collector {
            wanted,
            level,
            secrets: &secrets,
            page: Page::default(),
            last: None,
        };
        let reading = async {
            let mut lines = BufReader::new(output).lines();
            let mut seen = 0;
            while let Some(line) = lines.next_line().await? {
                seen += 1;
                if !collector.take(&line) {
                    return Ok(collector.finish(true));
                }
            }
            if !child.wait().await?.success() {
                return Err(Error::Runtime("journalctl couldn't read the log".into()));
            }
            Ok(collector.finish(seen >= scanned))
        };
        tokio::time::timeout(PATIENCE, reading)
            .await
            .map_err(|_| Error::Runtime("reading the log took too long".into()))?
    }
}

#[derive(Deserialize)]
struct Ask {
    lines: Option<usize>,
    level: Option<Level>,
    before: Option<String>,
}

async fn show(State(api): Shared, Query(ask): Query<Ask>) -> Reply<Json<Value>> {
    let wanted = ask.lines.unwrap_or(USUAL).clamp(1, MOST);
    let level = ask.level.unwrap_or(Level::Trace);
    let page = api.logs.page(wanted, level, ask.before.as_deref()).await?;
    Ok(Json(json!(page)))
}

pub fn routes() -> Router<Arc<Api>> {
    Router::new().route("/api/system/logs", get(show))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(n: u64, message: &str) -> String {
        json!({
            "__CURSOR": format!("s=a;i={n}"), "__REALTIME_TIMESTAMP": format!("{}000000", 100 + n),
            "PRIORITY": "6", "MESSAGE": message
        })
        .to_string()
    }

    fn collect(wanted: usize, level: Level, lines: &[String], cut: bool) -> Page {
        let mut collector = Collector {
            wanted,
            level,
            secrets: &[],
            page: Page::default(),
            last: None,
        };
        for line in lines {
            if !collector.take(line) {
                return collector.finish(true);
            }
        }
        collector.finish(cut)
    }

    #[test]
    fn the_service_is_found_from_its_group() {
        assert_eq!(
            unit_of("0::/system.slice/imperiumd.service\n").as_deref(),
            Some("imperiumd.service")
        );
        assert_eq!(
            unit_of("12:pids:/x\n1:name=systemd:/system.slice/imperiumd.service\n").as_deref(),
            Some("imperiumd.service")
        );
        assert_eq!(
            unit_of("0::/user.slice/user-1000.slice/user@1000.service/a.scope"),
            None
        );
        assert_eq!(unit_of("0::/"), None);
        assert_eq!(unit_of(""), None);
    }

    #[test]
    fn levels_come_from_the_line_and_colours_go() {
        let coloured = "\u{1b}[2m2026-12-21T16:00:00.123456Z\u{1b}[0m \u{1b}[33m WARN\u{1b}[0m lost Docker \u{1b}[3merror\u{1b}[0m\u{1b}[2m=\u{1b}[0mgone";
        let bytes: Vec<u8> = coloured.bytes().collect();
        let line = read(
            &json!({"__REALTIME_TIMESTAMP": "1797893613064281", "PRIORITY": "6", "MESSAGE": bytes}),
            &[],
        )
        .unwrap();
        assert_eq!(line.at, 1_797_893_613);
        assert_eq!(line.level, Level::Warn);
        assert_eq!(line.message, "lost Docker error=gone");
        let plain = |priority: &str, message: &str| {
            let entry =
                json!({"__REALTIME_TIMESTAMP": "1", "PRIORITY": priority, "MESSAGE": message});
            read(&entry, &[]).unwrap().level
        };
        assert_eq!(plain("6", "Started Imperium daemon."), Level::Info);
        assert_eq!(plain("3", "Main process exited"), Level::Error);
        assert_eq!(plain("6", "thread 'main' panicked at x.rs"), Level::Error);
        assert!(read(&json!({"MESSAGE": null}), &[]).is_none());
    }

    #[test]
    fn secrets_never_leave_the_node() {
        let secrets = ["abcdef0123456789".to_string()];
        for (message, leak) in [
            ("key abcdef0123456789 used", "abcdef0123456789"),
            ("password=hunter2 x", "hunter2"),
            ("body {\"password\":\"hun ter2\"}", "ter2"),
            ("source Source { password: \"hun ter2\" }", "ter2"),
            (r#"error="{\"token\":\"abc123\"}""#, "abc123"),
            ("Authorization: Bearer abc.def", "abc.def"),
            ("sftp://me:hunter2@host/x", "hunter2"),
            ("GET /upload/file?token=imp1.aaa.bbb", "aaa"),
            ("link imp1.aaa.bbb given", "bbb"),
            ("https://b/x?X-Amz-Credential=AK&X-Amz-Signature=5ig", "5ig"),
        ] {
            let shown = hide(message, &secrets);
            assert!(!shown.contains(leak), "{shown}");
            assert!(shown.contains("[redacted]"), "{shown}");
        }
        assert_eq!(hide("server started ok", &secrets), "server started ok");
    }

    #[test]
    fn pages_are_oldest_first_and_say_where_to_go_on() {
        let newest_first: Vec<String> = (0..5).rev().map(|n| entry(n, "x")).collect();
        let page = collect(2, Level::Trace, &newest_first, false);
        let times: Vec<u64> = page.lines.iter().map(|l| l.at).collect();
        assert_eq!(times, [103, 104]);
        assert_eq!(page.before.as_deref(), Some("s=a;i=3"));
        let all = collect(9, Level::Trace, &newest_first, false);
        assert_eq!((all.lines.len(), all.before), (5, None));
    }

    #[test]
    fn a_level_hides_what_is_below_it() {
        let lines = [
            entry(3, "2026-12-21T16:00:00.123456Z ERROR broken"),
            entry(2, "2026-12-21T16:00:00.123456Z  INFO fine"),
            entry(1, "2026-12-21T16:00:00.123456Z  WARN careful"),
        ];
        let page = collect(10, Level::Warn, &lines, true);
        let texts: Vec<&str> = page.lines.iter().map(|l| l.message.as_str()).collect();
        assert_eq!(texts, ["careful", "broken"]);
        assert_eq!(page.before.as_deref(), Some("s=a;i=1"));
    }

    #[test]
    fn only_real_places_are_given_to_journalctl() {
        assert!(good_cursor("s=c06c;i=e5ad1;b=29;m=62;t=66;x=13"));
        for bad in ["", "--rotate", "a b", "x\n", "$(x)"] {
            assert!(!good_cursor(bad), "{bad}");
        }
        let given = arguments("imperiumd.service", 5, Some("s=a"));
        assert_eq!(given.last().unwrap(), "--after-cursor=s=a");
        assert!(given.contains(&"--unit=imperiumd.service".to_string()));
    }
}
