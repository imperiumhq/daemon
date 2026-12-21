use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use daemon_telemetry::facts::{cpu_model, os_release_field};
use daemon_telemetry::platform::{self, FsUsage};
use daemon_telemetry::procfs::{self, CpuTimes};
use serde_json::{Map, Value, json};

use crate::api::Api;

const MIB: u64 = 1024 * 1024;
const FIRST_LOOK: Duration = Duration::from_millis(250);
const FRESH: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
struct Look {
    at: Instant,
    times: CpuTimes,
    percent: Option<f32>,
}

static CPU: Mutex<Option<Look>> = Mutex::new(None);

#[derive(Default)]
struct Texts {
    os_release: String,
    hostname: String,
    kernel: String,
    cpuinfo: String,
    meminfo: String,
    loadavg: String,
    uptime: String,
    net: String,
}

fn cpu_times() -> Option<CpuTimes> {
    let text = platform::read_optional(platform::PROC_STAT)?;
    procfs::parse_proc_stat(&text).map(|stat| stat.aggregate)
}

fn next_look(before: Option<Look>, times: CpuTimes, at: Instant) -> Look {
    match before {
        Some(last) if last.percent.is_some() && at.duration_since(last.at) < FRESH => last,
        Some(last) => Look {
            at,
            times,
            percent: (times.total() > last.times.total())
                .then(|| times.percent_since(&last.times))
                .or(last.percent),
        },
        None => Look {
            at,
            times,
            percent: None,
        },
    }
}

fn look_at_cpu() -> Option<f32> {
    let times = cpu_times()?;
    let mut last = CPU.lock().unwrap_or_else(|e| e.into_inner());
    let look = next_look(*last, times, Instant::now());
    *last = Some(look);
    look.percent
}

async fn cpu_percent() -> Option<f32> {
    match look_at_cpu() {
        Some(percent) => Some(percent),
        None => {
            tokio::time::sleep(FIRST_LOOK).await;
            look_at_cpu()
        }
    }
}

fn read_texts() -> Texts {
    let read = |path: &str| platform::read_optional(path).unwrap_or_default();
    Texts {
        os_release: read(platform::OS_RELEASE),
        hostname: read("/proc/sys/kernel/hostname"),
        kernel: read("/proc/sys/kernel/osrelease"),
        cpuinfo: read(platform::PROC_CPUINFO),
        meminfo: read(platform::PROC_MEMINFO),
        loadavg: read(platform::PROC_LOADAVG),
        uptime: read(platform::PROC_UPTIME),
        net: read(platform::PROC_NET_DEV),
    }
}

fn amount(total: u64, used: u64) -> Value {
    json!({"total_mb": total / MIB, "used_mb": used / MIB})
}

fn text(value: &str) -> Value {
    match value.trim() {
        "" => Value::Null,
        value => json!(value),
    }
}

fn shown(texts: &Texts, percent: Option<f32>, path: &Path, disk: Option<FsUsage>) -> Value {
    let tenth = |n: f32| (f64::from(n) * 100.0).round() / 100.0;
    let memory = procfs::parse_meminfo(&texts.meminfo);
    let net = procfs::parse_net_dev(&texts.net);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let os = os_release_field(&texts.os_release, "PRETTY_NAME").unwrap_or_default();
    let uptime = texts
        .uptime
        .split_whitespace()
        .next()
        .and_then(|secs| secs.parse::<f64>().ok())
        .map(|secs| secs as u64);
    let mut disk = disk.map(|d| amount(d.total_bytes, d.used_bytes()));
    if let Some(disk) = &mut disk {
        disk["path"] = json!(path);
    }
    json!({
        "hostname": text(&texts.hostname),
        "os": text(&os),
        "kernel": text(&texts.kernel),
        "arch": std::env::consts::ARCH,
        "cpu": {
            "model": cpu_model(&texts.cpuinfo),
            "threads": threads,
            "used_pct": percent.map(tenth),
        },
        "load": procfs::parse_loadavg(&texts.loadavg).map(|(load, _, _)| load.map(tenth)),
        "memory": memory.map(|m| amount(m.total, m.used())),
        "swap": memory.map(|m| amount(m.swap_total, m.swap_used())),
        "disk": disk,
        "net": {"rx_bytes": net.rx_bytes, "tx_bytes": net.tx_bytes},
        "uptime_secs": uptime,
    })
}

fn engine(socket: &str) -> &'static str {
    let real = std::fs::canonicalize(socket).unwrap_or_else(|_| socket.into());
    match real.to_string_lossy().contains("podman") {
        true => "podman",
        false => "docker",
    }
}

pub async fn system(api: &Api) -> Map<String, Value> {
    let mut answer = Map::new();
    let mut sftp = api.sftp.facts();
    if let Some(panel) = api.reporter.panel() {
        sftp["passwords"] = json!(panel.passwords());
    }
    answer.insert("sftp".into(), sftp);
    let percent = cpu_percent().await;
    let root = api.manager.store.root().to_path_buf();
    let read = tokio::task::spawn_blocking(move || {
        let disk = platform::statvfs(&root);
        shown(&read_texts(), percent, &root, disk)
    });
    if let Ok(mut host) = read.await {
        let runtime = &api.manager.runtime;
        let known = runtime.known();
        host["runtime"] = json!({
            "name": engine(runtime.socket()),
            "version": known.as_ref().map(|facts| facts.version.clone()),
            "running": known.is_some(),
        });
        answer.insert("host".into(), host);
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    fn times(busy: u64, idle: u64) -> CpuTimes {
        CpuTimes {
            user: busy,
            idle,
            ..Default::default()
        }
    }

    #[test]
    fn the_processor_is_measured_between_two_looks() {
        let start = Instant::now();
        let first = next_look(None, times(100, 100), start);
        assert_eq!(first.percent, None);
        let second = next_look(Some(first), times(150, 250), start + FIRST_LOOK);
        assert_eq!(second.percent, Some(25.0));
        let soon = next_look(Some(second), times(151, 250), start + FRESH);
        assert_eq!(soon.percent, Some(25.0));
        let later = next_look(Some(second), times(250, 250), start + FRESH * 2);
        assert_eq!(later.percent, Some(100.0));
        let odd = next_look(Some(later), times(0, 0), start + FRESH * 9);
        assert_eq!(odd.percent, Some(100.0));
    }

    #[test]
    fn reads_what_linux_says() {
        let texts = Texts {
            os_release: "NAME=Ubuntu\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n".into(),
            hostname: "node1\n".into(),
            kernel: "6.8.0\n".into(),
            cpuinfo: "processor : 0\nmodel name : AMD EPYC 7443P\n".into(),
            meminfo: "MemTotal: 4096000 kB\nMemFree: 1024000 kB\nMemAvailable: 2048000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n".into(),
            loadavg: "1.20 1.10 0.90 1/300 4000\n".into(),
            uptime: "86400.55 1000.0\n".into(),
            net: String::new(),
        };
        let disk = FsUsage {
            total_bytes: 1000 * MIB,
            free_bytes: 400 * MIB,
            ..Default::default()
        };
        let host = shown(&texts, Some(12.5), Path::new("/data"), Some(disk));
        assert_eq!(host["hostname"], "node1");
        assert_eq!(host["os"], "Ubuntu 24.04 LTS");
        assert_eq!(host["kernel"], "6.8.0");
        assert_eq!(host["cpu"]["model"], "AMD EPYC 7443P");
        assert_eq!(host["cpu"]["used_pct"], 12.5);
        assert_eq!(host["load"], json!([1.2, 1.1, 0.9]));
        assert_eq!(host["memory"], json!({"total_mb": 4000, "used_mb": 2000}));
        assert_eq!(host["swap"], json!({"total_mb": 0, "used_mb": 0}));
        assert_eq!(
            host["disk"],
            json!({"path": "/data", "total_mb": 1000, "used_mb": 600})
        );
        assert_eq!(host["uptime_secs"], 86400);
    }

    #[test]
    fn what_can_not_be_read_is_null_and_not_zero() {
        let host = shown(&Texts::default(), None, Path::new("/data"), None);
        for key in [
            "hostname",
            "os",
            "kernel",
            "load",
            "memory",
            "swap",
            "disk",
            "uptime_secs",
        ] {
            assert_eq!(host[key], Value::Null, "{key}");
        }
        assert_eq!(host["cpu"]["used_pct"], Value::Null);
    }

    #[test]
    fn the_runtime_is_named_after_its_socket() {
        assert_eq!(engine("/nowhere/docker.sock"), "docker");
        assert_eq!(engine("/nowhere/podman/podman.sock"), "podman");
    }
}
