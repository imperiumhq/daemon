use std::path::Path;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::sign::{self, MAC_HEADER};
use super::{ONLY, with_flag};
use crate::report::panel::{NODE_CONF, client, home};
use crate::settings::write_private;
use crate::{Error, Result};

pub const TOKEN_PREFIX: &str = "imp2_";
const PATH: &str = "/api/daemon/pair";
const PATIENCE: Duration = Duration::from_secs(60);
const MAX_REPLY: usize = 64 * 1024;

#[derive(Debug, Clone, Default)]
pub struct Machine {
    pub address: String,
    pub port: u16,
    pub name: String,
    pub version: String,
    pub memory_mib: u64,
    pub disk_mib: u64,
    pub threads: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paired {
    pub node: Uuid,
    pub key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Answer {
    node_uuid: Uuid,
    nonce: String,
}

fn api_url(address: &str, port: u16) -> String {
    match address.contains(':') && !address.starts_with('[') {
        true => format!("https://[{address}]:{port}"),
        false => format!("https://{address}:{port}"),
    }
}

fn refusal(status: u16, body: &[u8]) -> Error {
    let said: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let why = said.pointer("/error/message").and_then(Value::as_str);
    Error::Runtime(match (status, why) {
        (401, _) => "the panel refused the node token: it is wrong, already used or expired. Tokens last one hour. Make a new one in Admin, Nodes, Add node, and run the new command".into(),
        (404, _) => "the panel doesn't know this way of pairing, although its token says it does. Nothing secret was sent. Check that the address is right and that nothing sits between this machine and the panel".into(),
        (_, Some(why)) => format!("the panel answered {status} when pairing: {why}"),
        (_, None) => format!("the panel answered {status} when pairing"),
    })
}

pub async fn pair(
    panel: &str,
    token: &str,
    machine: &Machine,
    certificate: &str,
    ca: Option<&[u8]>,
) -> Result<Paired> {
    if !token.starts_with(TOKEN_PREFIX) {
        return Err(Error::Invalid(
            "this token comes from an older panel. Run the installer to pair with it".into(),
        ));
    }
    let nonce = sign::nonce();
    let body = serde_json::to_vec(&json!({
        "nonce": nonce,
        "apiUrl": api_url(&machine.address, machine.port),
        "certificate": certificate,
        "name": machine.name,
        "version": machine.version,
        "memoryMiB": machine.memory_mib,
        "diskMiB": machine.disk_mib,
        "cpuThreads": machine.threads,
    }))?;
    let away = |e: reqwest::Error| {
        Error::Unavailable(format!(
            "cannot reach the panel to pair this node: {}",
            e.without_url()
        ))
    };
    let mut reply = client(ca)?
        .post(format!("{}{PATH}", panel.trim_end_matches('/')))
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, sign::pairing(token, &body))
        .timeout(PATIENCE)
        .body(body)
        .send()
        .await
        .map_err(away)?;
    let status = reply.status().as_u16();
    let given = reply
        .headers()
        .get(MAC_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let mut bytes = Vec::new();
    while let Some(chunk) = reply.chunk().await.map_err(away)? {
        if bytes.len() + chunk.len() > MAX_REPLY {
            return Err(Error::Runtime("the panel's answer is too long".into()));
        }
        bytes.extend_from_slice(&chunk);
    }
    if !matches!(status, 200 | 201) {
        return Err(refusal(status, &bytes));
    }
    if !sign::paired_fits(token, &nonce, &bytes, &given) {
        return Err(Error::Runtime(
            "the answer didn't come from the panel that made this token, so the node was not paired. Something between this machine and the panel changed it".into(),
        ));
    }
    let answer: Answer = serde_json::from_slice(&bytes)?;
    if !sign::good_nonce(&answer.nonce) {
        return Err(Error::Runtime("the panel's answer is incomplete".into()));
    }
    Ok(Paired {
        node: answer.node_uuid,
        key: sign::node_key(token, &nonce, &answer.nonce),
    })
}

pub fn node_conf(paired: &Paired, panel: &str, shown: Option<&str>, address: &str) -> String {
    let panel = panel.trim_end_matches('/');
    let mut text = format!(
        "# This node is paired with the panel below. The node key is in games.token.\nPANEL_URL={}\nNODE_UUID={}\nNODE_ADDRESS={address}\n",
        shown.unwrap_or(panel).trim_end_matches('/'),
        paired.node
    );
    if shown.is_some() && home(panel) {
        text.push_str(&format!("PANEL_LOCAL_URL={panel}\n"));
    }
    with_flag(&text, ONLY, true)
}

pub fn keep(dir: &Path, key_file: &Path, paired: &Paired, conf: &str) -> Result<()> {
    write_private(key_file, &paired.key)?;
    write_private(&dir.join(NODE_CONF), conf)
}

#[cfg(test)]
mod tests;
