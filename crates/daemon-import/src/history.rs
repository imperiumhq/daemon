use std::collections::BTreeMap;

use daemon_protocol::InventoryReport;
use daemon_state::State;

use crate::Result;

const LAST_REPORT: &str = "import.last_report";
const PORT_OWNERS: &str = "import.port_owners";

pub struct History<'a> {
    state: &'a State,
}

impl<'a> History<'a> {
    pub fn new(state: &'a State) -> Self {
        Self { state }
    }

    pub fn last_report(&self) -> Result<Option<InventoryReport>> {
        Ok(match self.state.kv_get(LAST_REPORT)? {
            Some(json) => serde_json::from_str(&json).ok(),
            None => None,
        })
    }

    pub fn remember_report(&self, report: &InventoryReport) -> Result<()> {
        self.state
            .kv_set(LAST_REPORT, &serde_json::to_string(report)?)?;

        let mut owners = self.port_owners()?;
        for service in &report.services {
            for port in &service.ports {
                owners.insert(*port, service.name.clone());
            }
        }
        self.state
            .kv_set(PORT_OWNERS, &serde_json::to_string(&owners)?)?;

        Ok(())
    }

    /// Keeps a scan's report as the one the next scan is compared with.
    /// An incomplete scan can't say a service is gone, so what the last
    /// report had and this one is missing is kept too, and the next full
    /// scan doesn't announce it as new. With no last report to fill the
    /// gaps from, an incomplete one isn't kept at all.
    pub fn remember_scan(
        &self,
        report: &InventoryReport,
        previous: Option<&InventoryReport>,
    ) -> Result<()> {
        if report.complete {
            return self.remember_report(report);
        }
        let Some(previous) = previous else {
            return Ok(());
        };

        let mut kept = report.clone();
        let seen: std::collections::BTreeSet<&str> =
            report.services.iter().map(|s| s.key.as_str()).collect();
        kept.services.extend(
            previous
                .services
                .iter()
                .filter(|s| !seen.contains(s.key.as_str()))
                .cloned(),
        );
        kept.services.sort_by(|a, b| a.key.cmp(&b.key));

        self.remember_report(&kept)
    }

    pub fn port_owners(&self) -> Result<BTreeMap<u16, String>> {
        Ok(match self.state.kv_get(PORT_OWNERS)? {
            Some(json) => serde_json::from_str(&json).unwrap_or_default(),
            None => BTreeMap::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use daemon_protocol::{
        DiscoveredService, ServiceKind, ServiceManager, ServiceOrigin, ServiceStatus,
    };

    use super::*;

    fn report(name: &str, port: u16) -> InventoryReport {
        InventoryReport {
            scanned_at: 1,
            duration_ms: 1,
            complete: true,
            services: vec![DiscoveredService {
                key: format!("systemd:{name}"),
                name: name.into(),
                kind: ServiceKind::Other,
                manager: ServiceManager::Systemd,
                status: ServiceStatus::Running,
                version: None,
                ports: vec![port],
                working_dir: None,
                user: None,
                exec: None,
                config_paths: vec![],
                data_dir: None,
                confidence: 90,
                details: Default::default(),
                capabilities: vec![],
                origin: ServiceOrigin::Discovered,
            }],
            listeners: vec![],
            certificates: vec![],
            scheduled: vec![],
            unknown: vec![],
            warnings: vec![],
            firewall: None,
        }
    }

    #[test]
    fn remembers_the_last_report_and_port_owners_across_scans() {
        let state = State::in_memory().unwrap();
        let history = History::new(&state);

        assert!(history.last_report().unwrap().is_none());

        history
            .remember_report(&report("postgresql", 5432))
            .unwrap();
        history.remember_report(&report("thing", 9000)).unwrap();

        let owners = history.port_owners().unwrap();
        assert_eq!(owners[&5432], "postgresql");
        assert_eq!(owners[&9000], "thing");
        assert_eq!(
            history.last_report().unwrap().unwrap().services[0].name,
            "thing"
        );
    }

    fn keys(report: &InventoryReport) -> Vec<&str> {
        report.services.iter().map(|s| s.key.as_str()).collect()
    }

    #[test]
    fn an_incomplete_scan_keeps_what_it_missed_from_the_last_report() {
        let state = State::in_memory().unwrap();
        let history = History::new(&state);

        // Nothing to fill its gaps from: not kept, so the next full scan
        // counts as the first.
        let mut partial = report("thing", 9000);
        partial.complete = false;
        history.remember_scan(&partial, None).unwrap();
        assert!(history.last_report().unwrap().is_none());

        let full = report("postgresql", 5432);
        history.remember_scan(&full, None).unwrap();
        assert_eq!(
            keys(&history.last_report().unwrap().unwrap()),
            vec!["systemd:postgresql"]
        );

        // Missing postgresql, maybe only because it didn't get to it.
        history.remember_scan(&partial, Some(&full)).unwrap();
        assert_eq!(
            keys(&history.last_report().unwrap().unwrap()),
            vec!["systemd:postgresql", "systemd:thing"]
        );

        // A full scan is kept as it is.
        history
            .remember_scan(&report("thing", 9000), Some(&full))
            .unwrap();
        assert_eq!(
            keys(&history.last_report().unwrap().unwrap()),
            vec!["systemd:thing"]
        );
    }
}
