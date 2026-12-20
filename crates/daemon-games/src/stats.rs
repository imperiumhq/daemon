use bollard::models::ContainerStatsResponse;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct Stats {
    pub cpu_absolute: f64,
    pub memory_bytes: u64,
    pub memory_limit_bytes: u64,
    pub network: Network,
    pub disk_bytes: u64,
    #[serde(default)]
    pub trash_bytes: u64,
    pub uptime_ms: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Network {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub fn from_docker(raw: &ContainerStatsResponse) -> Stats {
    let cpu = raw.cpu_stats.as_ref();
    let pre = raw.precpu_stats.as_ref();
    let total = |c: Option<&bollard::models::ContainerCpuStats>| {
        c.and_then(|c| c.cpu_usage.as_ref())
            .and_then(|u| u.total_usage)
            .unwrap_or(0)
    };
    let system = |c: Option<&bollard::models::ContainerCpuStats>| {
        c.and_then(|c| c.system_cpu_usage).unwrap_or(0)
    };
    let cpus = cpu
        .and_then(|c| c.online_cpus)
        .filter(|n| *n > 0)
        .or_else(|| {
            cpu.and_then(|c| c.cpu_usage.as_ref())
                .and_then(|u| u.percpu_usage.as_ref())
                .map(|p| p.len() as u32)
        })
        .unwrap_or(1)
        .max(1);

    let cpu_delta = total(cpu).saturating_sub(total(pre)) as f64;
    let system_delta = system(cpu).saturating_sub(system(pre)) as f64;
    let cpu_absolute = if cpu_delta > 0.0 && system_delta > 0.0 {
        round2(cpu_delta / system_delta * cpus as f64 * 100.0)
    } else {
        0.0
    };

    let memory = raw.memory_stats.as_ref();
    let usage = memory.and_then(|m| m.usage).unwrap_or(0);
    let cache = memory
        .and_then(|m| m.stats.as_ref())
        .and_then(|s| s.get("inactive_file").or_else(|| s.get("cache")).copied())
        .unwrap_or(0);

    let mut network = Network::default();
    for net in raw.networks.iter().flat_map(|n| n.values()) {
        network.rx_bytes += net.rx_bytes.unwrap_or(0);
        network.tx_bytes += net.tx_bytes.unwrap_or(0);
    }

    Stats {
        cpu_absolute,
        memory_bytes: usage.saturating_sub(cache),
        memory_limit_bytes: memory.and_then(|m| m.limit).unwrap_or(0),
        network,
        disk_bytes: 0,
        trash_bytes: 0,
        uptime_ms: 0,
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ContainerStatsResponse {
        serde_json::from_value(serde_json::json!({
            "cpu_stats": {
                "cpu_usage": {"total_usage": 3_000_000_000u64},
                "system_cpu_usage": 20_000_000_000u64,
                "online_cpus": 4
            },
            "precpu_stats": {
                "cpu_usage": {"total_usage": 2_000_000_000u64},
                "system_cpu_usage": 10_000_000_000u64
            },
            "memory_stats": {
                "usage": 600_000_000u64,
                "limit": 1_073_741_824u64,
                "stats": {"inactive_file": 100_000_000u64}
            },
            "networks": {
                "eth0": {"rx_bytes": 1000, "tx_bytes": 2000},
                "eth1": {"rx_bytes": 5, "tx_bytes": 7}
            }
        }))
        .unwrap()
    }

    #[test]
    fn works_out_cpu_memory_and_network() {
        let stats = from_docker(&sample());
        assert_eq!(stats.cpu_absolute, 40.0);
        assert_eq!(stats.memory_bytes, 500_000_000);
        assert_eq!(stats.memory_limit_bytes, 1_073_741_824);
        assert_eq!(
            stats.network,
            Network {
                rx_bytes: 1005,
                tx_bytes: 2007
            }
        );
    }

    #[test]
    fn the_first_sample_has_no_cpu_yet() {
        let mut raw = sample();
        raw.precpu_stats = None;
        raw.cpu_stats.as_mut().unwrap().system_cpu_usage = None;
        assert_eq!(from_docker(&raw).cpu_absolute, 0.0);
        assert_eq!(
            from_docker(&ContainerStatsResponse::default()),
            Stats::default()
        );
    }
}
