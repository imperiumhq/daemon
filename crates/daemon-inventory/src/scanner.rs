use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use daemon_core::config::FirewallBackend;
use daemon_protocol::{DiscoveredService, Event, EventKind, InventoryReport, Severity};
use tracing::{debug, warn};

use crate::classify::{self, Findings};
use crate::{cron, docker, firewall, listeners, systemd, tls, webservers};

pub struct Scanner {
    pub budget: Duration,
    pub proc_root: std::path::PathBuf,
    pub docker_socket: std::path::PathBuf,
    /// How long Docker gets to answer each request.
    pub docker_timeout: Duration,
    /// The systemctl that lists units.
    pub systemctl: String,
    /// There when systemd runs the machine: tells "no systemd here" apart
    /// from "systemd didn't answer".
    pub systemd_booted: std::path::PathBuf,
    /// The firewall ServerOS changes rules with, read the same way.
    pub firewall: FirewallBackend,
    /// What Docker and systemd last listed in full, to stand in when they
    /// don't answer.
    last_read: Mutex<LastRead>,
}

#[derive(Default)]
struct LastRead {
    docker: Option<(Vec<docker::Container>, Option<String>)>,
    units: Option<Vec<systemd::Unit>>,
}

impl Default for Scanner {
    fn default() -> Self {
        Self {
            budget: Duration::from_secs(60),
            proc_root: "/proc".into(),
            docker_socket: docker::SOCKET.into(),
            docker_timeout: docker::TIMEOUT,
            systemctl: "systemctl".into(),
            systemd_booted: systemd::BOOTED.into(),
            firewall: FirewallBackend::default(),
            last_read: Mutex::default(),
        }
    }
}

impl Scanner {
    pub async fn scan(&self) -> InventoryReport {
        self.scan_after(None).await
    }

    /// A scan, given the last report. When Docker or systemd is on the
    /// machine but doesn't answer, the report is marked incomplete and
    /// keeps what they last listed: from this scanner's own last scan, or
    /// failing that from `previous`.
    pub async fn scan_after(&self, previous: Option<&InventoryReport>) -> InventoryReport {
        let started = Instant::now();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut warnings = Vec::new();
        let mut complete = true;
        // Sources whose services are copied from `previous`, by key prefix.
        let mut from_previous = Vec::new();

        lower_priority();

        let per_source = self.budget / 4;
        // Docker gets more: on a busy machine with many containers it's
        // the slow one, and a gap in it costs the most.
        let docker_budget = self.budget / 2;

        let (found_listeners, processes) = if self.proc_root.join("net/tcp").exists() {
            listeners::discover(&self.proc_root)
        } else {
            warnings.push("no procfs: listeners and processes were not scanned".into());
            (Vec::new(), Default::default())
        };

        let listed =
            tokio::time::timeout(per_source, systemd::discover(&self.systemctl, per_source)).await;
        let units = match listed {
            Ok(Some(units)) => {
                self.last_read().units = Some(units.clone());
                units
            }
            failed if self.systemd_booted.exists() => {
                let why = match failed {
                    Ok(_) => "systemd didn't list its units",
                    Err(_) => "systemd scan overran its budget",
                };
                warn!(reason = why, "systemd didn't answer the inventory scan");
                complete = false;
                let kept = self.last_read().units.clone();
                if kept.is_none() && previous.is_some() {
                    from_previous.push("systemd:");
                }
                warnings.push(kept_or_not(why, kept.is_some() || previous.is_some()));
                kept.unwrap_or_default()
            }
            _ => {
                warnings.push("systemd was not reachable; units were not scanned".into());
                Vec::new()
            }
        };

        // No socket is no Docker: no containers, and nothing missing.
        let docker = if self.docker_socket.exists() {
            match tokio::time::timeout(
                docker_budget,
                docker::discover(&self.docker_socket, self.docker_timeout),
            )
            .await
            {
                Ok(Ok(found)) => Ok(found),
                Ok(Err(e)) => Err(format!("docker didn't list its containers ({e})")),
                Err(_) => Err("docker scan overran its budget".to_string()),
            }
        } else {
            Ok((Vec::new(), None))
        };
        let (containers, docker_version) = match docker {
            Ok(found) => {
                self.last_read().docker = Some(found.clone());
                found
            }
            Err(why) => {
                warn!(reason = %why, "docker didn't answer the inventory scan");
                complete = false;
                let kept = self.last_read().docker.clone();
                if kept.is_none() && previous.is_some() {
                    from_previous.push("docker:");
                }
                warnings.push(kept_or_not(&why, kept.is_some() || previous.is_some()));
                kept.unwrap_or_default()
            }
        };

        let vhosts = tokio::task::spawn_blocking(webservers::discover)
            .await
            .unwrap_or_default();
        let cert_paths = webservers::certificate_paths(&vhosts);
        let certificates = tokio::task::spawn_blocking(move || tls::discover(&cert_paths))
            .await
            .unwrap_or_default();
        let scheduled = cron::discover(per_source)
            .await
            .into_iter()
            .filter(|t| !cron::is_ours(t))
            .collect();

        let docker_ports: Vec<u16> = containers
            .iter()
            .filter(|c| c.state == "running")
            .flat_map(|c| c.ports.iter().copied())
            .collect();
        let firewall = match tokio::time::timeout(
            per_source,
            firewall::read(self.firewall, Duration::from_secs(10)),
        )
        .await
        {
            Ok(ruleset) => Some(ruleset.report(&found_listeners, &docker_ports)),
            Err(_) => {
                complete = false;
                warnings.push("firewall read overran its budget".into());
                None
            }
        };

        let findings = Findings {
            listeners: found_listeners.clone(),
            processes,
            units,
            containers,
            vhosts,
        };
        let classified = classify::classify(&findings);

        if started.elapsed() > self.budget {
            complete = false;
            warnings.push(format!(
                "scan took {:.1}s, over the {:?} budget",
                started.elapsed().as_secs_f32(),
                self.budget
            ));
        }

        let mut report = InventoryReport {
            scanned_at: now,
            duration_ms: started.elapsed().as_millis() as u64,
            complete,
            services: classified.services,
            listeners: found_listeners,
            certificates,
            scheduled,
            unknown: classified.unknown,
            warnings,
            firewall,
        };

        if let Some(previous) = previous.filter(|_| !from_previous.is_empty()) {
            report.services.extend(
                previous
                    .services
                    .iter()
                    .filter(|s| from_previous.iter().any(|p| s.key.starts_with(p)))
                    .cloned(),
            );
            report.services.sort_by(|a, b| a.key.cmp(&b.key));
        }

        if let Some(v) = docker_version {
            for s in report
                .services
                .iter_mut()
                .filter(|s| s.key.starts_with("docker:"))
            {
                s.details
                    .entry("docker_version".into())
                    .or_insert_with(|| v.clone());
            }
        }

        debug!(
            services = report.services.len(),
            unknown = report.unknown.len(),
            ms = report.duration_ms,
            "inventory scan finished"
        );

        report
    }

    fn last_read(&self) -> std::sync::MutexGuard<'_, LastRead> {
        self.last_read.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// The warning for a source that didn't answer, saying whether its
/// services are the last scan's.
fn kept_or_not(why: &str, kept: bool) -> String {
    if kept {
        format!("{why}; its services are from the last scan")
    } else {
        format!("{why}; its services were not scanned")
    }
}

fn lower_priority() {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, 10);
        libc::syscall(libc::SYS_ioprio_set, 1, 0, 3 << 13);
    }
}

pub fn diff(previous: Option<&InventoryReport>, current: &InventoryReport) -> Vec<Event> {
    let mut events = Vec::new();
    let before: BTreeMap<&str, &DiscoveredService> = previous
        .map(|p| p.services.iter().map(|s| (s.key.as_str(), s)).collect())
        .unwrap_or_default();
    let after: BTreeMap<&str, &DiscoveredService> = current
        .services
        .iter()
        .map(|s| (s.key.as_str(), s))
        .collect();

    for (key, service) in &after {
        match before.get(key) {
            None if previous.is_some() => events.push(Event {
                kind: EventKind::ServiceDiscovered,
                severity: Severity::Info,
                summary: format!(
                    "new service detected: {}{}",
                    service.name,
                    ports_suffix(service)
                ),
                detail: Some(format!(
                    "run by {:?}, confidence {}%",
                    service.manager, service.confidence
                )),
                service: Some(service.key.clone()),
                data: BTreeMap::new(),
                suggested_action: Some(
                    "Review and adopt it from the machine's Services tab.".into(),
                ),
            }),
            None => {
                if service.status == daemon_protocol::ServiceStatus::Failed {
                    events.push(Event {
                        kind: EventKind::PreExisting,
                        severity: Severity::Warning,
                        summary: format!(
                            "{} was already failed when ServerOS first looked",
                            service.name
                        ),
                        detail: service.details.get("pre_existing_failure").cloned(),
                        service: Some(service.key.clone()),
                        data: BTreeMap::from([(
                            "first_seen".into(),
                            current.scanned_at.to_string(),
                        )]),
                        suggested_action: None,
                    });
                }
            }
            Some(old) if old.status != service.status => events.push(Event {
                kind: match service.status {
                    daemon_protocol::ServiceStatus::Failed => EventKind::ServiceCrashed,
                    daemon_protocol::ServiceStatus::Restarting => EventKind::RestartLoop,
                    _ => EventKind::ServiceDiscovered,
                },
                severity: match service.status {
                    daemon_protocol::ServiceStatus::Failed
                    | daemon_protocol::ServiceStatus::Restarting => Severity::Critical,
                    _ => Severity::Info,
                },
                summary: format!("{} is now {:?}", service.name, service.status).to_lowercase(),
                detail: None,
                service: Some(service.key.clone()),
                data: BTreeMap::new(),
                suggested_action: None,
            }),
            Some(_) => {}
        }
    }

    // A scan that didn't finish can't tell a service that's gone from one
    // it didn't get to.
    if current.complete {
        for (key, service) in &before {
            if !after.contains_key(key) {
                events.push(Event {
                    kind: EventKind::ServiceGone,
                    severity: Severity::Warning,
                    summary: format!("{} is no longer running or listening", service.name),
                    detail: None,
                    service: Some(service.key.clone()),
                    data: BTreeMap::new(),
                    suggested_action: None,
                });
            }
        }
    }

    for unknown in &current.unknown {
        let seen_before =
            previous.is_some_and(|p| p.unknown.iter().any(|u| u.port == unknown.port));

        if previous.is_some() && !seen_before {
            events.push(Event {
                kind: EventKind::ServiceDiscovered,
                severity: Severity::Info,
                summary: unknown.note.clone(),
                detail: None,
                service: None,
                data: BTreeMap::from([("port".into(), unknown.port.to_string())]),
                suggested_action: None,
            });
        }
    }

    events
}

fn ports_suffix(service: &DiscoveredService) -> String {
    match service.ports.first() {
        Some(port) => format!(" on :{port}"),
        None => String::new(),
    }
}

#[allow(dead_code)]
fn _keep(_: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use daemon_protocol::{ServiceKind, ServiceManager, ServiceStatus};

    fn service(key: &str, status: ServiceStatus) -> DiscoveredService {
        DiscoveredService {
            key: key.into(),
            name: key.split(':').next_back().unwrap().into(),
            kind: ServiceKind::Other,
            manager: ServiceManager::Systemd,
            status,
            version: None,
            ports: vec![8080],
            working_dir: None,
            user: None,
            exec: None,
            config_paths: vec![],
            data_dir: None,
            confidence: 80,
            details: BTreeMap::new(),
            capabilities: vec![],
            origin: Default::default(),
        }
    }

    fn report(services: Vec<DiscoveredService>) -> InventoryReport {
        InventoryReport {
            scanned_at: 1,
            duration_ms: 1,
            complete: true,
            services,
            listeners: vec![],
            certificates: vec![],
            scheduled: vec![],
            unknown: vec![],
            warnings: vec![],
            firewall: None,
        }
    }

    #[test]
    fn first_scan_reports_pre_existing_failures_only() {
        let events = diff(
            None,
            &report(vec![
                service("systemd:a", ServiceStatus::Running),
                service("systemd:b", ServiceStatus::Failed),
            ]),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::PreExisting);
        assert!(events[0].summary.contains("already failed"));
    }

    #[test]
    fn later_scans_report_new_gone_and_crashed() {
        let before = report(vec![
            service("systemd:a", ServiceStatus::Running),
            service("systemd:gone", ServiceStatus::Running),
        ]);
        let after = report(vec![
            service("systemd:a", ServiceStatus::Failed),
            service("systemd:new", ServiceStatus::Running),
        ]);

        let events = diff(Some(&before), &after);
        let kinds: Vec<EventKind> = events.iter().map(|e| e.kind).collect();

        assert!(kinds.contains(&EventKind::ServiceCrashed));
        assert!(kinds.contains(&EventKind::ServiceDiscovered));
        assert!(kinds.contains(&EventKind::ServiceGone));
        assert!(events
            .iter()
            .any(|e| e.summary == "new service detected: new on :8080"));
    }

    #[test]
    fn an_incomplete_scan_says_nothing_is_gone() {
        let before = report(vec![
            service("systemd:a", ServiceStatus::Running),
            service("docker:abc", ServiceStatus::Running),
        ]);
        let mut after = report(vec![service("systemd:a", ServiceStatus::Running)]);
        after.complete = false;

        assert!(diff(Some(&before), &after).is_empty());

        after.complete = true;
        let events = diff(Some(&before), &after);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::ServiceGone);
    }

    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const ANSWER: u8 = 0;
    const HANG: u8 = 1;
    const FAIL: u8 = 2;

    const CONTAINERS: &str = r#"[{"Id":"abcdef1234567890","Names":["/web"],"Image":"nginx:1.27","ImageID":"sha256:111","State":"running","Status":"Up 2 days","Ports":[{"PrivatePort":80,"PublicPort":8080,"Type":"tcp"}],"Labels":{},"Mounts":[],"Created":1700000000}]"#;

    /// A Docker socket that answers, accepts and never answers, or
    /// answers 500, as `mode` says.
    fn fake_docker(socket: &Path, mode: Arc<AtomicU8>) {
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mode = mode.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut request = vec![0; 4096];
                    let read = stream.read(&mut request).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&request[..read]).into_owned();
                    let path = request.split_whitespace().nth(1).unwrap_or_default();
                    let (status, body) = match mode {
                        HANG => {
                            // Holds the connection open and says nothing.
                            std::future::pending::<()>().await;
                            return;
                        }
                        FAIL => ("500 Internal Server Error", r#"{"message":"busy"}"#),
                        _ if path.starts_with("/containers/json") => ("200 OK", CONTAINERS),
                        _ if path.starts_with("/containers/") => (
                            "200 OK",
                            r#"{"HostConfig":{"RestartPolicy":{"Name":"unless-stopped"}}}"#,
                        ),
                        _ if path == "/version" => ("200 OK", r#"{"Version":"29.1.0"}"#),
                        _ => ("200 OK", "[]"),
                    };
                    let answer = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(answer.as_bytes()).await;
                });
            }
        });
    }

    /// A scanner that looks at nothing on this machine but a Docker socket
    /// in `dir` (and web servers, certificates and cron, which add no
    /// services).
    fn scanner(dir: &Path) -> Scanner {
        Scanner {
            proc_root: dir.join("no-proc"),
            docker_socket: dir.join("docker.sock"),
            docker_timeout: Duration::from_millis(300),
            systemctl: dir.join("no-systemctl").display().to_string(),
            systemd_booted: dir.join("no-systemd"),
            firewall: FirewallBackend::None,
            ..Scanner::default()
        }
    }

    fn docker_keys(report: &InventoryReport) -> Vec<&str> {
        report
            .services
            .iter()
            .map(|s| s.key.as_str())
            .filter(|k| k.starts_with("docker:"))
            .collect()
    }

    #[tokio::test]
    async fn docker_that_does_not_answer_keeps_its_containers_and_leaves_the_scan_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let mode = Arc::new(AtomicU8::new(ANSWER));
        fake_docker(&dir.path().join("docker.sock"), Arc::clone(&mode));
        let scanner = scanner(dir.path());

        let first = scanner.scan().await;
        assert!(first.complete, "{:?}", first.warnings);
        assert_eq!(docker_keys(&first), vec!["docker:abcdef123456"]);
        assert_eq!(
            first.services[0]
                .details
                .get("docker_version")
                .map(String::as_str),
            Some("29.1.0")
        );

        // Accepts and never answers.
        mode.store(HANG, Ordering::SeqCst);
        let second = scanner.scan().await;
        assert!(!second.complete);
        assert_eq!(second.services, first.services);
        assert!(
            second.warnings.iter().any(|w| w
                == "docker didn't list its containers (no answer within 300ms); its services are from the last scan"),
            "{:?}",
            second.warnings
        );
        assert!(diff(Some(&first), &second).is_empty());

        // Answers 500, twice.
        mode.store(FAIL, Ordering::SeqCst);
        let third = scanner.scan().await;
        assert!(!third.complete);
        assert_eq!(third.services, first.services);
        assert!(
            third
                .warnings
                .iter()
                .any(|w| w.contains("it answered HTTP 500")),
            "{:?}",
            third.warnings
        );
        assert!(diff(Some(&first), &third).is_empty());

        // Back to normal.
        mode.store(ANSWER, Ordering::SeqCst);
        let fourth = scanner.scan().await;
        assert!(fourth.complete);
        assert_eq!(fourth.services, first.services);
        assert!(diff(Some(&third), &fourth).is_empty());
    }

    #[tokio::test]
    async fn a_new_scanner_keeps_dockers_services_from_the_last_report() {
        let dir = tempfile::tempdir().unwrap();
        let mode = Arc::new(AtomicU8::new(ANSWER));
        fake_docker(&dir.path().join("docker.sock"), Arc::clone(&mode));
        let last = scanner(dir.path()).scan().await;
        assert_eq!(docker_keys(&last), vec!["docker:abcdef123456"]);

        // As after a restart: nothing read yet but the last report.
        mode.store(HANG, Ordering::SeqCst);
        let report = scanner(dir.path()).scan_after(Some(&last)).await;
        assert!(!report.complete);
        assert_eq!(report.services, last.services);
        assert!(diff(Some(&last), &report).is_empty());

        // With no last report either, nothing to keep, but still incomplete.
        let report = scanner(dir.path()).scan().await;
        assert!(!report.complete);
        assert!(docker_keys(&report).is_empty());
        assert!(report
            .warnings
            .iter()
            .any(|w| w.ends_with("its services were not scanned")));
    }

    #[tokio::test]
    async fn no_docker_socket_is_no_containers_and_a_complete_scan() {
        let dir = tempfile::tempdir().unwrap();
        let report = scanner(dir.path()).scan().await;

        assert!(report.complete, "{:?}", report.warnings);
        assert!(docker_keys(&report).is_empty());
        assert!(!report.warnings.iter().any(|w| w.contains("docker")));
    }

    #[tokio::test]
    async fn systemd_that_does_not_answer_keeps_its_services_from_the_last_report() {
        let dir = tempfile::tempdir().unwrap();
        let last = report(vec![service("systemd:app.service", ServiceStatus::Running)]);

        // No systemd on the machine: nothing to list, nothing missing.
        let report = scanner(dir.path()).scan_after(Some(&last)).await;
        assert!(report.complete, "{:?}", report.warnings);
        assert!(report.services.is_empty());
        assert!(report
            .warnings
            .contains(&"systemd was not reachable; units were not scanned".to_string()));

        // systemd runs the machine but systemctl doesn't answer.
        let booted = Scanner {
            systemd_booted: dir.path().to_path_buf(),
            ..scanner(dir.path())
        };
        let report = booted.scan_after(Some(&last)).await;
        assert!(!report.complete);
        assert_eq!(report.services, last.services);
        assert!(report.warnings.contains(
            &"systemd didn't list its units; its services are from the last scan".to_string()
        ));
        assert!(diff(Some(&last), &report).is_empty());
    }
}
