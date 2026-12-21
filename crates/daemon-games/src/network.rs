use std::collections::HashMap;

use bollard::models::{NetworkCreateRequest, NetworkInspect};

use crate::model::ServerSpec;
use crate::settings::Node;

pub const OWN: &str = "imperium";
pub const FALLBACK_GATEWAY: &str = "172.17.0.1";
const ICC: &str = "com.docker.network.bridge.enable_icc";
const OUTGOING: &str = "com.docker.network.host_ipv4";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joined {
    pub mode: String,
    pub gateway: String,
    pub ports: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    Host,
    Existing(String),
    Made {
        name: String,
        outgoing: Option<String>,
    },
}

pub fn choose(spec: &ServerSpec, node: &Node) -> Choice {
    let name = node.network.trim();
    if name == "host" {
        return Choice::Host;
    }
    let outgoing = spec
        .network
        .as_ref()
        .filter(|n| n.force_outgoing_ip)
        .and_then(|_| spec.ports.first())
        .and_then(|p| p.ip.parse::<std::net::Ipv4Addr>().ok())
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback());
    if let Some(ip) = outgoing {
        return Choice::Made {
            name: format!("{OWN}-out-{}", ip.to_string().replace('.', "-")),
            outgoing: Some(ip.to_string()),
        };
    }
    match name {
        "" | OWN => Choice::Made {
            name: OWN.into(),
            outgoing: None,
        },
        other => Choice::Existing(other.into()),
    }
}

pub fn request(
    name: &str,
    outgoing: Option<&str>,
    node: &Node,
    plain: bool,
) -> NetworkCreateRequest {
    let mut options = HashMap::new();
    if !plain {
        options.insert(ICC.into(), node.servers_can_reach_each_other.to_string());
    }
    if let Some(ip) = outgoing {
        options.insert(OUTGOING.into(), ip.into());
    }
    NetworkCreateRequest {
        name: name.into(),
        driver: Some("bridge".into()),
        options: Some(options),
        labels: Some(HashMap::from([(
            "com.imperiumpanel.network".to_string(),
            "servers".to_string(),
        )])),
        ..Default::default()
    }
}

pub fn gateway(network: &NetworkInspect) -> Option<String> {
    let config = network.ipam.as_ref()?.config.as_ref()?;
    let v4 = |ip: &str| ip.parse::<std::net::Ipv4Addr>().ok();
    config
        .iter()
        .filter_map(|c| c.gateway.as_deref())
        .find_map(|g| v4(g.split('/').next().unwrap_or(g)))
        .or_else(|| {
            config
                .iter()
                .filter_map(|c| c.subnet.as_deref())
                .filter_map(|s| s.split('/').next())
                .find_map(v4)
                .map(|base| std::net::Ipv4Addr::from(u32::from(base).saturating_add(1)))
        })
        .map(|ip| ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(extra: serde_json::Value) -> ServerSpec {
        let mut base = serde_json::json!({
            "uuid": "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11", "image": "a", "startup": "x",
        });
        for (k, v) in extra.as_object().unwrap() {
            base[k] = v.clone();
        }
        serde_json::from_value(base).unwrap()
    }

    #[test]
    fn servers_share_the_panels_own_network_unless_told_otherwise() {
        let plain = spec(serde_json::json!({}));
        let mut node = Node::default();
        assert_eq!(
            choose(&plain, &node),
            Choice::Made {
                name: "imperium".into(),
                outgoing: None
            }
        );
        node.network = "bridge".into();
        assert_eq!(choose(&plain, &node), Choice::Existing("bridge".into()));
        node.network = "host".into();
        assert_eq!(choose(&plain, &node), Choice::Host);
    }

    #[test]
    fn a_forced_outgoing_address_gets_its_own_network() {
        let forced = spec(serde_json::json!({
            "ports": [{"ip": "203.0.113.7", "port": 1}],
            "network": {"force_outgoing_ip": true}
        }));
        let node = Node::default();
        let Choice::Made { name, outgoing } = choose(&forced, &node) else {
            panic!("no network");
        };
        assert_eq!(name, "imperium-out-203-0-113-7");
        let body = request(&name, outgoing.as_deref(), &node, false);
        let options = body.options.unwrap();
        assert_eq!(options[OUTGOING], "203.0.113.7");
        assert_eq!(options[ICC], "false");
        let any = spec(serde_json::json!({
            "ports": [{"port": 1}], "network": {"force_outgoing_ip": true}
        }));
        assert!(matches!(
            choose(&any, &node),
            Choice::Made { outgoing: None, .. }
        ));
    }

    #[test]
    fn the_gateway_is_read_from_docker() {
        let read = |config: serde_json::Value| {
            gateway(
                &serde_json::from_value(serde_json::json!({"IPAM": {"Config": config}})).unwrap(),
            )
        };
        assert_eq!(
            read(serde_json::json!([
                {"Subnet": "fd00::/64", "Gateway": "fd00::1"},
                {"Subnet": "172.19.0.0/16", "Gateway": "172.19.0.1"}
            ]))
            .as_deref(),
            Some("172.19.0.1")
        );
        assert_eq!(
            read(serde_json::json!([{"Subnet": "10.89.0.0/24"}])).as_deref(),
            Some("10.89.0.1")
        );
        assert_eq!(read(serde_json::json!([])), None);
    }
}
