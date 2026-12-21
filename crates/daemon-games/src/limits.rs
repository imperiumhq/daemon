use bollard::models::{ContainerUpdateBody, HostConfig, SystemInfo};
use serde::Serialize;

use crate::model::{Limits, ServerSpec};
use crate::runtime::Made;
use crate::settings::Node;

const MIB: i64 = 1024 * 1024;
const CPU_PERIOD: i64 = 100_000;
const USUAL_WEIGHT: u16 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Support {
    pub memory: bool,
    pub swap: bool,
    pub cpu: bool,
    pub threads: bool,
    pub pids: bool,
    pub io: bool,
    pub oom: bool,
}

impl Default for Support {
    fn default() -> Self {
        Support {
            memory: true,
            swap: true,
            cpu: true,
            threads: true,
            pids: true,
            io: true,
            oom: true,
        }
    }
}

impl Support {
    pub fn read(info: &SystemInfo) -> Self {
        let second = info
            .cgroup_version
            .is_some_and(|v| v.to_string().trim() == "2");
        let no_io = info.warnings.iter().flatten().any(|w| {
            let w = w.to_ascii_lowercase();
            w.contains("no blkio weight support") || w.contains("no io.weight support")
        });
        Support {
            memory: info.memory_limit.unwrap_or(true),
            swap: info.swap_limit.unwrap_or(true),
            cpu: info.cpu_cfs_quota.unwrap_or(true),
            threads: info.cpu_set.unwrap_or(true),
            pids: info.pids_limit.unwrap_or(true),
            io: !no_io,
            oom: info.oom_kill_disable.unwrap_or(true) && !second,
        }
    }

    pub fn any(self) -> bool {
        self.memory || self.cpu || self.pids
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unmet {
    pub what: String,
    pub reason: String,
}

impl Unmet {
    pub fn new(what: impl Into<String>, reason: impl Into<String>) -> Self {
        Unmet {
            what: what.into(),
            reason: reason.into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resources {
    pub memory: Option<i64>,
    pub memory_reservation: Option<i64>,
    pub memory_swap: Option<i64>,
    pub cpu_quota: Option<i64>,
    pub cpuset: Option<String>,
    pub blkio_weight: Option<u16>,
    pub pids: Option<i64>,
    pub oom_kill_disable: Option<bool>,
}

fn mib(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX).saturating_mul(MIB)
}

pub fn overhead_percent(memory_mb: u64, fixed: Option<u64>) -> u64 {
    fixed.unwrap_or(match memory_mb {
        0..=2048 => 15,
        2049..=4096 => 10,
        _ => 5,
    })
}

pub fn memory_bytes(memory_mb: u64, node: &Node) -> i64 {
    let extra = overhead_percent(memory_mb, node.memory_overhead_percent);
    mib(memory_mb.saturating_add(memory_mb.saturating_mul(extra) / 100))
}

pub fn resources(limits: &Limits, node: &Node, support: Support) -> Resources {
    let capped = limits.memory_mb > 0 && support.memory;
    let memory = capped.then(|| memory_bytes(limits.memory_mb, node));
    let memory_swap = memory
        .filter(|_| support.swap)
        .map(|m| match limits.swap_mb.unwrap_or(0) {
            s if s < 0 => -1,
            s => m.saturating_add(s.saturating_mul(MIB)),
        });
    let pids = match limits.pids {
        Some(n) if n > 0 => Some(n),
        Some(n) if n < 0 => Some(-1),
        _ if node.pids_limit > 0 => Some(node.pids_limit),
        _ => None,
    };
    Resources {
        memory,
        memory_reservation: capped.then(|| mib(limits.memory_mb)),
        memory_swap,
        cpu_quota: (limits.cpu_percent > 0 && support.cpu).then(|| quota(limits.cpu_percent)),
        cpuset: limits.cpuset().filter(|_| support.threads),
        blkio_weight: limits.weight().filter(|_| support.io),
        pids: pids.filter(|_| support.pids),
        oom_kill_disable: (limits.oom_killer == Some(false) && support.oom && capped)
            .then_some(true),
    }
}

fn quota(percent: u64) -> i64 {
    i64::try_from(percent)
        .unwrap_or(i64::MAX)
        .saturating_mul(CPU_PERIOD / 100)
}

pub fn unmet(limits: &Limits, support: Support) -> Vec<Unmet> {
    let mut out = Vec::new();
    let mut say = |given: bool, held: bool, what: &str, reason: &str| {
        if given && !held {
            out.push(Unmet::new(what, reason));
        }
    };
    let machine = "this machine's kernel or container runtime can't limit it";
    say(limits.memory_mb > 0, support.memory, "memory", machine);
    say(
        limits.memory_mb > 0 && limits.swap_mb.is_none_or(|s| s >= 0),
        support.swap,
        "swap",
        machine,
    );
    say(
        limits.memory_mb == 0 && limits.swap_mb.is_some_and(|s| s > 0),
        false,
        "swap",
        "swap can only be limited together with memory",
    );
    say(limits.cpu_percent > 0, support.cpu, "cpu", machine);
    say(
        limits.cpuset().is_some(),
        support.threads,
        "threads",
        machine,
    );
    say(
        limits.weight().is_some_and(|w| w != USUAL_WEIGHT),
        support.io,
        "io_weight",
        "the disk scheduler on this machine has no IO weights",
    );
    say(
        limits.oom_killer == Some(false),
        support.oom,
        "oom_killer",
        "Linux can't turn this off with cgroup v2",
    );
    say(
        limits.pids.is_some_and(|p| p > 0),
        support.pids,
        "pids",
        machine,
    );
    out
}

impl Resources {
    pub fn onto(self, host: &mut HostConfig) {
        host.memory = self.memory;
        host.memory_reservation = self.memory_reservation;
        host.memory_swap = self.memory_swap;
        host.cpu_period = self.cpu_quota.map(|_| CPU_PERIOD);
        host.cpu_quota = self.cpu_quota;
        host.cpuset_cpus = self.cpuset;
        host.blkio_weight = self.blkio_weight;
        host.pids_limit = self.pids;
        host.oom_kill_disable = self.oom_kill_disable;
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Live {
    pub body: ContainerUpdateBody,
    pub reached: Limits,
}

pub fn live(
    applied: &Limits,
    wanted: &Limits,
    node: &Node,
    support: Support,
    memory_in_use: u64,
) -> Option<Live> {
    let now = resources(applied, node, support);
    let then = resources(wanted, node, support);
    let mut body = ContainerUpdateBody::default();
    let mut reached = applied.clone();
    let mut any = false;

    if (now.memory, now.memory_swap) != (then.memory, then.memory_swap) {
        if let Some(memory) = then.memory.filter(|m| {
            now.memory.is_some_and(|old| *m >= old)
                || u64::try_from(*m).unwrap_or(0) > memory_in_use
        }) {
            body.memory = Some(memory);
            body.memory_reservation = then.memory_reservation;
            body.memory_swap = then.memory_swap;
            reached.memory_mb = wanted.memory_mb;
            reached.swap_mb = wanted.swap_mb;
            any = true;
        }
    } else {
        reached.memory_mb = wanted.memory_mb;
        reached.swap_mb = wanted.swap_mb;
    }
    if now.cpu_quota != then.cpu_quota {
        body.cpu_period = then.cpu_quota.map(|_| CPU_PERIOD);
        body.cpu_quota = Some(then.cpu_quota.unwrap_or(-1));
        any = true;
    }
    reached.cpu_percent = wanted.cpu_percent;
    if now.cpuset == then.cpuset {
        reached.threads = wanted.threads.clone();
    } else if then.cpuset.is_some() {
        body.cpuset_cpus = then.cpuset;
        reached.threads = wanted.threads.clone();
        any = true;
    }
    if now.blkio_weight != then.blkio_weight {
        body.blkio_weight = Some(then.blkio_weight.unwrap_or(USUAL_WEIGHT));
        any = true;
    }
    reached.io_weight = wanted.io_weight;
    if now.pids != then.pids {
        body.pids_limit = Some(then.pids.unwrap_or(-1));
        any = true;
    }
    reached.pids = wanted.pids;
    if now.oom_kill_disable == then.oom_kill_disable {
        reached.oom_killer = wanted.oom_killer;
    }
    reached.disk_mb = wanted.disk_mb;
    any.then_some(Live { body, reached })
}

pub fn waiting_for_restart(applied: &ServerSpec, wanted: &ServerSpec) -> Vec<&'static str> {
    let user = |s: &ServerSpec| s.egg.as_ref().and_then(|e| e.user.clone());
    let config = |s: &ServerSpec| s.egg.as_ref().map(|e| e.config_files.clone());
    let (a, w) = (&applied.limits, &wanted.limits);
    let oom = |l: &Limits| l.oom_killer.unwrap_or(true);
    let swap = |l: &Limits| match l.memory_mb {
        0 => 0,
        _ => l.swap_mb.unwrap_or(0),
    };
    [
        ("image", applied.image != wanted.image),
        ("startup", applied.startup != wanted.startup),
        ("variables", applied.env != wanted.env),
        ("ports", applied.ports != wanted.ports),
        ("mounts", applied.mounts != wanted.mounts),
        ("network", applied.network != wanted.network),
        ("user", user(applied) != user(wanted)),
        ("config_files", config(applied) != config(wanted)),
        ("memory", a.memory_mb != w.memory_mb),
        ("swap", swap(a) != swap(w)),
        ("cpu", a.cpu_percent != w.cpu_percent),
        ("threads", a.cpuset() != w.cpuset()),
        (
            "io_weight",
            a.weight().unwrap_or(USUAL_WEIGHT) != w.weight().unwrap_or(USUAL_WEIGHT),
        ),
        ("oom_killer", oom(a) != oom(w)),
        ("pids", a.pids.unwrap_or(0) != w.pids.unwrap_or(0)),
    ]
    .into_iter()
    .filter_map(|(name, differs)| differs.then_some(name))
    .collect()
}

pub fn as_made(spec: &ServerSpec, made: &Made, node: &Node) -> ServerSpec {
    let mut applied = spec.clone();
    let limits = &mut applied.limits;
    let same = limits.memory_mb > 0 && made.memory == memory_bytes(limits.memory_mb, node);
    if !same {
        limits.memory_mb = u64::try_from(made.memory / MIB).unwrap_or(0);
    }
    limits.swap_mb = match (made.memory, made.memory_swap) {
        (memory, swap) if memory > 0 && swap < 0 => Some(-1),
        (memory, swap) if memory > 0 && swap > memory => Some((swap - memory) / MIB),
        _ => None,
    };
    limits.cpu_percent = made.cpu_percent;
    if let Some(image) = &made.image {
        applied.image.clone_from(image);
    }
    let there = |(name, value): (&String, &String)| made.env.contains(&format!("{name}={value}"));
    if !spec.env.iter().all(there) {
        applied.env.clear();
    }
    applied
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(value: serde_json::Value) -> Limits {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn a_container_from_before_shows_what_it_was_made_with() {
        let spec: ServerSpec = serde_json::from_value(serde_json::json!({
            "uuid": "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11",
            "image": "java:21", "startup": "x", "env": {"A": "1"},
            "limits": {"memory_mb": 4096, "cpu_percent": 200, "disk_mb": 10}
        }))
        .unwrap();
        let node = Node::default();
        let mut made = Made {
            image: Some("java:21".into()),
            env: spec.environment(),
            memory: 4096 * MIB,
            memory_swap: 4096 * MIB,
            cpu_percent: 200,
        };
        let applied = as_made(&spec, &made, &node);
        assert!(waiting_for_restart(&applied, &spec).is_empty());

        made.memory = 2048 * MIB;
        made.memory_swap = 3072 * MIB;
        made.cpu_percent = 100;
        made.image = Some("java:17".into());
        made.env.clear();
        let applied = as_made(&spec, &made, &node);
        assert_eq!(applied.limits.memory_mb, 2048);
        assert_eq!(
            waiting_for_restart(&applied, &spec),
            ["image", "variables", "memory", "swap", "cpu"]
        );
        let live = live(&applied.limits, &spec.limits, &node, Support::default(), 0).unwrap();
        assert_eq!(live.reached.memory_mb, 4096);

        made.memory = memory_bytes(4096, &node);
        made.memory_swap = made.memory;
        assert_eq!(as_made(&spec, &made, &node).limits.memory_mb, 4096);
        made.memory = 0;
        made.memory_swap = 0;
        assert_eq!(as_made(&spec, &made, &node).limits.memory_mb, 0);
    }

    #[test]
    fn every_limit_reaches_the_container() {
        let given = limits(serde_json::json!({
            "memory_mb": 1000, "swap_mb": 500, "cpu_percent": 150,
            "threads": "0-1", "io_weight": 300, "pids": 99, "oom_killer": false
        }));
        let r = resources(&given, &Node::default(), Support::default());
        assert_eq!(r.memory, Some(1150 * MIB));
        assert_eq!(r.memory_reservation, Some(1000 * MIB));
        assert_eq!(r.memory_swap, Some(1650 * MIB));
        assert_eq!(r.cpu_quota, Some(150_000));
        assert_eq!(r.cpuset.as_deref(), Some("0-1"));
        assert_eq!(r.blkio_weight, Some(300));
        assert_eq!(r.pids, Some(99));
        assert_eq!(r.oom_kill_disable, Some(true));
        let mut host = HostConfig::default();
        r.onto(&mut host);
        assert_eq!(host.cpu_period, Some(100_000));
        assert_eq!(host.pids_limit, Some(99));
    }

    #[test]
    fn an_older_panel_gets_no_swap_and_the_node_process_limit() {
        let given = limits(serde_json::json!({"memory_mb": 8192}));
        let r = resources(&given, &Node::default(), Support::default());
        assert_eq!(r.memory, r.memory_swap);
        assert_eq!(r.memory, Some(8601 * MIB));
        assert_eq!(r.pids, Some(Node::default().pids_limit));
        assert_eq!(r.oom_kill_disable, None);
        let none = resources(&Limits::default(), &Node::default(), Support::default());
        assert_eq!(
            (none.memory, none.memory_swap, none.cpu_quota),
            (None, None, None)
        );
    }

    #[test]
    fn swap_and_processes_can_be_unlimited() {
        let given = limits(serde_json::json!({"memory_mb": 512, "swap_mb": -1, "pids": -1}));
        let r = resources(&given, &Node::default(), Support::default());
        assert_eq!(r.memory_swap, Some(-1));
        assert_eq!(r.pids, Some(-1));
    }

    #[test]
    fn what_the_machine_can_not_do_is_left_out_and_said() {
        let info: SystemInfo = serde_json::from_value(serde_json::json!({
            "SwapLimit": false, "CPUSet": false, "CgroupVersion": "2",
            "Warnings": ["WARNING: No io.weight support"]
        }))
        .unwrap();
        let support = Support::read(&info);
        assert!(support.memory && support.cpu && support.pids);
        let given = limits(serde_json::json!({
            "memory_mb": 1000, "swap_mb": 5, "threads": "1", "io_weight": 100, "oom_killer": false
        }));
        let r = resources(&given, &Node::default(), support);
        assert_eq!(
            (r.memory_swap, r.cpuset, r.blkio_weight),
            (None, None, None)
        );
        assert_eq!(r.oom_kill_disable, None);
        let named: Vec<String> = unmet(&given, support).into_iter().map(|u| u.what).collect();
        assert_eq!(named, ["swap", "threads", "io_weight", "oom_killer"]);
        assert!(unmet(&given, Support::default()).is_empty());
    }

    #[test]
    fn limits_change_live_where_that_is_safe() {
        let node = Node::default();
        let old = limits(serde_json::json!({"memory_mb": 4000, "cpu_percent": 100}));
        let new = limits(serde_json::json!({
            "memory_mb": 1000, "cpu_percent": 0, "threads": "2", "io_weight": 200
        }));
        let busy = live(&old, &new, &node, Support::default(), 3000 * MIB as u64).unwrap();
        assert_eq!(busy.body.memory, None);
        assert_eq!(busy.reached.memory_mb, 4000);
        assert_eq!(busy.body.cpu_quota, Some(-1));
        assert_eq!(busy.body.cpuset_cpus.as_deref(), Some("2"));
        assert_eq!(busy.body.blkio_weight, Some(200));

        let idle = live(&old, &new, &node, Support::default(), 100).unwrap();
        assert_eq!(idle.body.memory, Some(1150 * MIB));
        assert_eq!(idle.body.memory_swap, Some(1150 * MIB));
        assert_eq!(idle.reached, new);
        assert_eq!(live(&new, &new, &node, Support::default(), 0), None);
    }

    #[test]
    fn what_needs_a_restart_is_named() {
        let old: ServerSpec = serde_json::from_value(serde_json::json!({
            "uuid": "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11", "image": "a", "startup": "x",
            "limits": {"memory_mb": 100}
        }))
        .unwrap();
        assert!(waiting_for_restart(&old, &old).is_empty());
        let mut new = old.clone();
        new.image = "b".into();
        new.limits.memory_mb = 50;
        new.limits.disk_mb = 10;
        new.limits.oom_killer = Some(true);
        new.limits.io_weight = Some(500);
        new.name = "other".into();
        assert_eq!(waiting_for_restart(&old, &new), ["image", "memory"]);
    }
}
