//! Asks a game how it is doing (name, map, players) from the node itself, so a
//! game whose query port the node's firewall keeps from the outside can still
//! be read by the panel. The answers match what the panel's own
//! query client returns.

use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

const TIMEOUT: Duration = Duration::from_secs(2);
const NO_ANSWER: &str = "the server did not answer";
const UNEXPECTED: &str = "the server sent an unexpected reply";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// Minecraft Java's server list ping.
    Minecraft,
    /// Minecraft Bedrock's RakNet unconnected ping.
    Bedrock,
    /// Valve's A2S, used by Source games, Rust, ARK, DayZ and others.
    Source,
    /// FiveM and RedM's info.json and players.json.
    Cfx,
    /// Only whether something accepts a connection.
    Tcp,
}

#[derive(Serialize, Default, Debug, PartialEq)]
pub struct Player {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping: Option<i64>,
}

#[derive(Serialize, Default, Debug)]
pub struct Status {
    pub online: bool,
    pub name: Option<String>,
    pub map: Option<String>,
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub game: Option<String>,
    pub players: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bots: Option<u32>,
    pub max: Option<u32>,
    pub list: Vec<Player>,
    /// Milliseconds the game took to answer.
    pub ping: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    pub players: u32,
    pub slots: Option<u32>,
}

const COUNT_TIMEOUT: Duration = Duration::from_secs(4);
const COUNT_TRIES: u32 = 2;

pub fn address(spec: &crate::ServerSpec, port: u16) -> Option<SocketAddr> {
    let binding = spec.ports.iter().find(|p| p.port == port)?;
    let ip = match binding.ip.parse::<std::net::IpAddr>() {
        Ok(ip) if !ip.is_unspecified() => ip,
        _ => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    };
    Some(SocketAddr::new(ip, port))
}

pub async fn count(protocol: Protocol, address: SocketAddr) -> Option<Count> {
    let asked = async {
        for _ in 0..COUNT_TRIES {
            let answer = match protocol {
                Protocol::Source => source_info(address).await,
                other => query(other, address).await,
            };
            if let Ok(status) = answer {
                return status.players.map(|players| Count {
                    players,
                    slots: status.max.filter(|max| *max > 0),
                });
            }
        }
        None
    };
    timeout(COUNT_TIMEOUT, asked).await.ok().flatten()
}

pub async fn query(protocol: Protocol, address: SocketAddr) -> Result<Status, anyhow::Error> {
    match protocol {
        Protocol::Minecraft => minecraft(address).await,
        Protocol::Bedrock => bedrock(address).await,
        Protocol::Source => source(address).await,
        Protocol::Cfx => cfx(address).await,
        Protocol::Tcp => tcp(address).await,
    }
}

static NULL: serde_json::Value = serde_json::Value::Null;

/// A field of a JSON object, or null.
fn at<'a>(value: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
    value.get(key).unwrap_or(&NULL)
}

fn amount(value: &serde_json::Value) -> Option<u32> {
    let number = value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))?;
    u32::try_from(number).ok()
}

fn elapsed(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

async fn connect(address: SocketAddr) -> Result<TcpStream, anyhow::Error> {
    match timeout(TIMEOUT, TcpStream::connect(address)).await {
        Ok(Ok(stream)) => Ok(stream),
        _ => Err(anyhow::anyhow!(NO_ANSWER)),
    }
}

async fn tcp(address: SocketAddr) -> Result<Status, anyhow::Error> {
    let started = Instant::now();
    connect(address).await?;

    Ok(Status {
        online: true,
        ping: elapsed(started),
        ..Default::default()
    })
}

pub fn varint(value: i32) -> Vec<u8> {
    let mut value = value as u32;
    let mut out = Vec::with_capacity(5);
    loop {
        if value & !0x7F == 0 {
            out.push(value as u8);
            return out;
        }
        out.push((value as u8 & 0x7F) | 0x80);
        value >>= 7;
    }
}

fn varint_from(data: &[u8], offset: &mut usize) -> Result<i32, anyhow::Error> {
    let mut value: u32 = 0;
    for shift in 0..5 {
        let byte = *data
            .get(*offset)
            .ok_or_else(|| anyhow::anyhow!(UNEXPECTED))?;
        *offset += 1;
        value |= ((byte & 0x7F) as u32) << (7 * shift);
        if byte & 0x80 == 0 {
            return Ok(value as i32);
        }
    }

    Err(anyhow::anyhow!(UNEXPECTED))
}

async fn read_varint(stream: &mut TcpStream) -> Result<i32, anyhow::Error> {
    let mut value: u32 = 0;
    for shift in 0..5 {
        let byte = stream.read_u8().await?;
        value |= ((byte & 0x7F) as u32) << (7 * shift);
        if byte & 0x80 == 0 {
            return Ok(value as i32);
        }
    }

    Err(anyhow::anyhow!(UNEXPECTED))
}

/// Drops Minecraft's § colour and style codes.
pub fn strip_minecraft_formatting(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '§' {
            chars.next();
        } else {
            out.push(c);
        }
    }

    out.trim().to_string()
}

/// A chat component's text with its children's, as plain text.
fn flatten_chat(component: &serde_json::Value) -> String {
    match component {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Object(map) => {
            let mut text = map
                .get("text")
                .and_then(|t| t.as_str())
                .unwrap_or_default()
                .to_string();
            if let Some(serde_json::Value::Array(extra)) = map.get("extra") {
                for child in extra {
                    text.push_str(&flatten_chat(child));
                }
            }
            text
        }
        _ => String::new(),
    }
}

async fn minecraft(address: SocketAddr) -> Result<Status, anyhow::Error> {
    let started = Instant::now();
    let mut stream = connect(address).await?;
    let host = address.ip().to_string();

    let json: serde_json::Value = timeout(TIMEOUT, async {
        // Handshake (protocol -1, next state 1: status), then the status request.
        let mut handshake = vec![0x00];
        handshake.extend(varint(-1));
        handshake.extend(varint(host.len() as i32));
        handshake.extend(host.as_bytes());
        handshake.extend(address.port().to_be_bytes());
        handshake.push(0x01);

        let mut packet = varint(handshake.len() as i32);
        packet.extend(handshake);
        packet.extend([0x01, 0x00]);
        stream.write_all(&packet).await?;

        let length = read_varint(&mut stream).await?;
        if !(1..=1 << 21).contains(&length) {
            return Err(anyhow::anyhow!(UNEXPECTED));
        }
        let mut reply = vec![0; length as usize];
        stream.read_exact(&mut reply).await?;

        // Packet id 0, then the status as a length-prefixed JSON string.
        let mut offset = 0;
        if varint_from(&reply, &mut offset)? != 0 {
            return Err(anyhow::anyhow!(UNEXPECTED));
        }
        let size = usize::try_from(varint_from(&reply, &mut offset)?)?;
        let body = reply
            .get(offset..offset.saturating_add(size))
            .ok_or_else(|| anyhow::anyhow!(UNEXPECTED))?;

        serde_json::from_slice(body).map_err(|_| anyhow::anyhow!(UNEXPECTED))
    })
    .await
    .map_err(|_| anyhow::anyhow!(NO_ANSWER))??;

    let players = at(&json, "players");

    Ok(Status {
        online: true,
        name: Some(strip_minecraft_formatting(&flatten_chat(at(
            &json,
            "description",
        )))),
        version: at(at(&json, "version"), "name").as_str().map(String::from),
        players: amount(at(players, "online")),
        max: amount(at(players, "max")),
        list: at(players, "sample")
            .as_array()
            .map(|sample| {
                sample
                    .iter()
                    .filter(|p| p.is_object())
                    .map(|p| Player {
                        name: strip_minecraft_formatting(
                            at(p, "name").as_str().unwrap_or_default(),
                        ),
                        id: at(p, "id").as_str().map(String::from),
                        ..Default::default()
                    })
                    .collect()
            })
            .unwrap_or_default(),
        ping: elapsed(started),
        ..Default::default()
    })
}

/// Sends one UDP packet and returns the reply.
async fn udp(address: SocketAddr, packet: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
    let bind: SocketAddr = if address.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(address).await?;
    socket.send(packet).await?;

    let mut buffer = vec![0; 65535];
    match timeout(TIMEOUT, socket.recv(&mut buffer)).await {
        Ok(Ok(size)) if size > 0 => {
            buffer.truncate(size);
            Ok(buffer)
        }
        _ => Err(anyhow::anyhow!(NO_ANSWER)),
    }
}

const RAKNET_MAGIC: [u8; 16] = [
    0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
];

async fn bedrock(address: SocketAddr) -> Result<Status, anyhow::Error> {
    let started = Instant::now();
    let mut packet = vec![0x01];
    packet.extend(
        (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or_default())
        .to_be_bytes(),
    );
    packet.extend(RAKNET_MAGIC);
    packet.extend(2i64.to_be_bytes());

    let reply = udp(address, &packet).await?;
    if reply.first() != Some(&0x1c) || reply.len() < 35 {
        return Err(anyhow::anyhow!(UNEXPECTED));
    }

    // MCPE;motd;protocol;version;players;max;server id;world;game mode;...
    let text = String::from_utf8_lossy(reply.get(35..).unwrap_or_default()).to_string();
    let fields: Vec<&str> = text.split(';').collect();
    let field = |i: usize| fields.get(i).map(|f| f.to_string());

    Ok(Status {
        online: true,
        name: Some(strip_minecraft_formatting(
            fields.get(1).copied().unwrap_or_default(),
        )),
        map: field(7),
        version: field(3),
        players: fields.get(4).and_then(|f| f.trim().parse().ok()),
        max: fields.get(5).and_then(|f| f.trim().parse().ok()),
        ping: elapsed(started),
        ..Default::default()
    })
}

fn cstring(data: &[u8], offset: &mut usize) -> String {
    let start = (*offset).min(data.len());
    let rest = data.get(start..).unwrap_or_default();
    let length = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
    *offset = start + length + 1;

    String::from_utf8_lossy(rest.get(..length).unwrap_or_default()).to_string()
}

fn byte(data: &[u8], offset: &mut usize) -> u8 {
    let value = data.get(*offset).copied().unwrap_or(0);
    *offset += 1;
    value
}

/// A2S requests, answering a challenge when the game asks for one.
async fn a2s(
    address: SocketAddr,
    request: &[u8],
    challenge_suffix: bool,
) -> Result<Vec<u8>, anyhow::Error> {
    let reply = udp(address, request).await?;
    if reply.get(4) == Some(&b'A')
        && let Some(challenge) = reply.get(5..9)
    {
        let mut retry = if challenge_suffix {
            request.to_vec()
        } else {
            request.get(..5).unwrap_or(request).to_vec()
        };
        retry.extend(challenge);
        return udp(address, &retry).await;
    }

    Ok(reply)
}

fn keyword(keywords: &str, prefix: &str) -> Option<u32> {
    keywords
        .split(',')
        .find_map(|k| k.strip_prefix(prefix).and_then(|n| n.parse().ok()))
}

async fn source(address: SocketAddr) -> Result<Status, anyhow::Error> {
    let mut status = source_info(address).await?;
    status.list = source_players(address).await;
    Ok(status)
}

async fn source_info(address: SocketAddr) -> Result<Status, anyhow::Error> {
    let started = Instant::now();
    let reply = a2s(address, b"\xFF\xFF\xFF\xFFTSource Engine Query\x00", true).await?;
    let ping = elapsed(started);
    if !reply.starts_with(b"\xFF\xFF\xFF\xFFI") {
        return Err(anyhow::anyhow!(UNEXPECTED));
    }

    let mut offset = 6;
    let name = cstring(&reply, &mut offset);
    let map = cstring(&reply, &mut offset);
    cstring(&reply, &mut offset); // folder
    let game = cstring(&reply, &mut offset);
    offset += 2; // app id
    if reply.len() < offset + 3 {
        return Err(anyhow::anyhow!(UNEXPECTED));
    }
    let mut players = byte(&reply, &mut offset) as u32;
    let mut max = byte(&reply, &mut offset) as u32;
    let bots = byte(&reply, &mut offset) as u32;
    offset += 4; // server type, environment, visibility, VAC
    let version = cstring(&reply, &mut offset);
    let flags = byte(&reply, &mut offset);
    if flags & 0x80 != 0 {
        offset += 2;
    }
    if flags & 0x10 != 0 {
        offset += 8;
    }
    if flags & 0x40 != 0 {
        offset += 2;
        cstring(&reply, &mut offset);
    }
    // Some games (Rust, ARK) report more than 255 players in the keywords instead.
    if flags & 0x20 != 0 {
        let keywords = cstring(&reply, &mut offset);
        players = keyword(&keywords, "cp").unwrap_or(players);
        max = keyword(&keywords, "mp").unwrap_or(max);
    }

    Ok(Status {
        online: true,
        name: Some(name),
        map: (!map.is_empty()).then_some(map),
        version: (!version.is_empty()).then_some(version),
        game: Some(game),
        players: Some(players.saturating_sub(bots)),
        bots: Some(bots),
        max: Some(max),
        list: Vec::new(),
        ping,
    })
}

/// A2S_PLAYER, which many games turn off; an empty list then.
async fn source_players(address: SocketAddr) -> Vec<Player> {
    let Ok(reply) = a2s(address, b"\xFF\xFF\xFF\xFFU\xFF\xFF\xFF\xFF", false).await else {
        return Vec::new();
    };
    if reply.get(4) != Some(&b'D') {
        return Vec::new();
    }

    let count = reply.get(5).copied().unwrap_or(0);
    let mut offset = 6;
    let mut list = Vec::new();
    for _ in 0..count {
        if offset >= reply.len() {
            break;
        }
        offset += 1; // index
        let name = cstring(&reply, &mut offset);
        let int = |at: usize| {
            reply
                .get(at..at + 4)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .unwrap_or_default()
        };
        let score = i32::from_le_bytes(int(offset));
        let time = f32::from_le_bytes(int(offset + 4));
        offset += 8;
        // Players still connecting have no name.
        if !name.is_empty() {
            list.push(Player {
                name,
                score: Some(score),
                time: Some(time.max(0.0) as u32),
                ..Default::default()
            });
        }
    }

    list
}

/// Drops FiveM's ^0-^9 colour codes.
pub fn strip_cfx_colours(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '^' && chars.peek().is_some_and(|n| n.is_ascii_digit()) {
            chars.next();
        } else {
            out.push(c);
        }
    }

    out.trim().to_string()
}

async fn cfx(address: SocketAddr) -> Result<Status, anyhow::Error> {
    let started = Instant::now();
    let get = |path: &'static str| async move { http_json(address, path).await };

    let info = get("info.json")
        .await
        .filter(|i| i.is_object())
        .ok_or_else(|| anyhow::anyhow!(NO_ANSWER))?;
    let ping = elapsed(started);
    let listed = get("players.json")
        .await
        .and_then(|p| p.as_array().cloned());
    let count = match &listed {
        Some(players) => u32::try_from(players.len()).ok(),
        None => get("dynamic.json")
            .await
            .and_then(|d| amount(at(&d, "clients"))),
    };
    let players = listed.unwrap_or_default();
    let vars = at(&info, "vars");
    let name = at(vars, "sv_projectName")
        .as_str()
        .or_else(|| at(vars, "sv_hostname").as_str())
        .map(strip_cfx_colours)
        .filter(|n| !n.is_empty());

    Ok(Status {
        online: true,
        name,
        map: at(vars, "mapname").as_str().map(String::from),
        version: at(&info, "server").as_str().map(String::from),
        players: count,
        max: amount(at(vars, "sv_maxClients")),
        list: players
            .iter()
            .filter(|p| p.is_object())
            .map(|p| Player {
                name: at(p, "name").as_str().unwrap_or_default().to_string(),
                id: at(p, "id")
                    .as_i64()
                    .map(|id| id.to_string())
                    .or_else(|| at(p, "id").as_str().map(String::from)),
                ping: at(p, "ping").as_i64(),
                ..Default::default()
            })
            .collect(),
        ping,
        ..Default::default()
    })
}

async fn http_json(address: SocketAddr, path: &str) -> Option<serde_json::Value> {
    let exchange = async {
        let mut stream = connect(address).await.ok()?;
        let request = format!(
            "GET /{path} HTTP/1.0\r\nHost: {address}\r\nUser-Agent: imperiumd\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut reply = Vec::new();
        stream
            .take(4 * 1024 * 1024)
            .read_to_end(&mut reply)
            .await
            .ok()?;
        let split = reply.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = std::str::from_utf8(&reply[..split]).ok()?;
        if !head
            .split_whitespace()
            .nth(1)
            .is_some_and(|code| code == "200")
        {
            return None;
        }
        serde_json::from_slice(&reply[split + 4..]).ok()
    };
    timeout(TIMEOUT, exchange).await.ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn varints_round_trip() {
        assert_eq!(varint(0), vec![0]);
        assert_eq!(varint(300), vec![0xac, 0x02]);
        assert_eq!(varint(-1), vec![0xff, 0xff, 0xff, 0xff, 0x0f]);

        let mut offset = 0;
        assert_eq!(varint_from(&varint(25565), &mut offset).unwrap(), 25565);
    }

    #[test]
    fn strips_formatting() {
        assert_eq!(
            strip_minecraft_formatting("§aGreen §lBold§r "),
            "Green Bold"
        );
        assert_eq!(strip_cfx_colours("^1Red ^7RP^"), "Red RP^");
        assert_eq!(
            flatten_chat(&serde_json::json!({"text": "A", "extra": [{"text": "B"}, "C"]})),
            "ABC"
        );
    }

    #[test]
    fn reads_player_keywords() {
        assert_eq!(keyword("mp300,cp42,v2500", "cp"), Some(42));
        assert_eq!(keyword("mp300,cp42", "mp"), Some(300));
        assert_eq!(keyword("cp", "cp"), None);
    }

    async fn minecraft_that_says(json: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let length = read_varint(&mut stream).await.unwrap();
                let mut skip = vec![0; length as usize + 2];
                stream.read_exact(&mut skip).await.unwrap();
                let mut body = vec![0x00];
                body.extend(varint(json.len() as i32));
                body.extend(json.as_bytes());
                let mut packet = varint(body.len() as i32);
                packet.extend(body);
                stream.write_all(&packet).await.unwrap();
            }
        });
        address
    }

    #[tokio::test]
    async fn players_the_game_does_not_tell_are_unknown_and_not_zero() {
        let quiet = minecraft_that_says(r#"{"version":{"name":"Paper"}}"#).await;
        let status = query(Protocol::Minecraft, quiet).await.unwrap();
        assert_eq!((status.players, status.max), (None, None));
        assert_eq!(count(Protocol::Minecraft, quiet).await, None);
        let empty = minecraft_that_says(r#"{"players":{"online":0,"max":20}}"#).await;
        assert_eq!(
            count(Protocol::Minecraft, empty).await,
            Some(Count {
                players: 0,
                slots: Some(20)
            })
        );
        assert_eq!(count(Protocol::Tcp, empty).await, None);
    }

    #[tokio::test]
    async fn a_game_that_is_not_there_has_no_count() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        assert_eq!(count(Protocol::Minecraft, address).await, None);
        assert_eq!(count(Protocol::Cfx, address).await, None);
    }

    async fn cfx_with(pages: &'static [(&'static str, &'static str)]) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut head = vec![0; 1024];
                let size = stream.read(&mut head).await.unwrap();
                let head = String::from_utf8_lossy(&head[..size]).into_owned();
                let page = pages
                    .iter()
                    .find(|(path, _)| head.starts_with(&format!("GET /{path} ")));
                let reply = match page {
                    Some((_, body)) => format!("HTTP/1.0 200 OK\r\n\r\n{body}"),
                    None => "HTTP/1.0 404 Not Found\r\n\r\n".to_string(),
                };
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        address
    }

    #[tokio::test]
    async fn fivem_players_come_from_the_list_or_the_counter() {
        const INFO: (&str, &str) = ("info.json", r#"{"vars":{"sv_maxClients":"48"}}"#);
        let listed = cfx_with(&[INFO, ("players.json", r#"[{"name":"a"},{"name":"b"}]"#)]).await;
        let counted = cfx_with(&[INFO, ("dynamic.json", r#"{"clients":5}"#)]).await;
        let silent = cfx_with(&[INFO]).await;
        let slots = Some(48);
        assert_eq!(
            count(Protocol::Cfx, listed).await,
            Some(Count { players: 2, slots })
        );
        assert_eq!(
            count(Protocol::Cfx, counted).await,
            Some(Count { players: 5, slots })
        );
        assert_eq!(count(Protocol::Cfx, silent).await, None);
    }

    #[tokio::test]
    async fn half_an_answer_from_a_source_game_is_no_count() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0; 1400];
            while let Ok((_, from)) = socket.recv_from(&mut buffer).await {
                let reply = b"\xFF\xFF\xFF\xFFI\x11name\0map\0dir\0game\0";
                socket.send_to(reply, from).await.unwrap();
            }
        });
        assert_eq!(count(Protocol::Source, address).await, None);
    }

    #[test]
    fn only_ports_of_the_server_are_asked() {
        let spec: crate::ServerSpec = serde_json::from_value(serde_json::json!({
            "uuid": uuid::Uuid::new_v4(), "image": "a", "startup": "x",
            "ports": [{"ip": "0.0.0.0", "port": 25565}, {"ip": "10.0.0.5", "port": 27016}]
        }))
        .unwrap();
        let shown = |port| address(&spec, port).map(|a| a.to_string());
        assert_eq!(shown(25565).as_deref(), Some("127.0.0.1:25565"));
        assert_eq!(shown(27016).as_deref(), Some("10.0.0.5:27016"));
        assert_eq!(shown(22), None);
    }

    #[tokio::test]
    async fn queries_a_minecraft_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            // Skip the handshake and request.
            let length = read_varint(&mut stream).await.unwrap();
            let mut skip = vec![0; length as usize + 2];
            stream.read_exact(&mut skip).await.unwrap();

            let json = br#"{"version":{"name":"Paper 1.21.4"},"players":{"online":2,"max":40,"sample":[{"name":"Notch","id":"069a79f4"}]},"description":{"text":"\u00a7aArctic ","extra":[{"text":"Survival"}]}}"#;
            let mut body = vec![0x00];
            body.extend(varint(json.len() as i32));
            body.extend(json);
            let mut packet = varint(body.len() as i32);
            packet.extend(body);
            stream.write_all(&packet).await.unwrap();
        });

        let status = query(Protocol::Minecraft, address).await.unwrap();
        assert!(status.online);
        assert_eq!(status.name.as_deref(), Some("Arctic Survival"));
        assert_eq!(status.version.as_deref(), Some("Paper 1.21.4"));
        assert_eq!((status.players, status.max), (Some(2), Some(40)));
        assert_eq!(status.list[0].name, "Notch");
    }

    #[tokio::test]
    async fn queries_a_source_server_with_a_challenge() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0; 1400];
            loop {
                let (size, from) = socket.recv_from(&mut buffer).await.unwrap();
                let request = &buffer[..size];
                let challenged = request.ends_with(b"\x01\x02\x03\x04");
                let reply: Vec<u8> = if !challenged {
                    b"\xFF\xFF\xFF\xFFA\x01\x02\x03\x04".to_vec()
                } else if request[4] == b'T' {
                    let mut r = b"\xFF\xFF\xFF\xFFI\x11".to_vec();
                    r.extend(b"Arctic Rust\0Procedural Map\0rust\0Rust\0");
                    r.extend([0xd2, 0x03]); // app id
                    r.extend([10, 200, 1]); // players, max, bots
                    r.extend([b'd', b'l', 0, 1]);
                    r.extend(b"2500\0");
                    r.push(0x20); // keywords follow
                    r.extend(b"mp300,cp57\0");
                    r
                } else {
                    let mut r = b"\xFF\xFF\xFF\xFFD\x02".to_vec();
                    r.push(0);
                    r.extend(b"Alice\0");
                    r.extend(12i32.to_le_bytes());
                    r.extend(90.5f32.to_le_bytes());
                    r.push(1);
                    r.extend(b"\0");
                    r.extend(0i32.to_le_bytes());
                    r.extend(1f32.to_le_bytes());
                    r
                };
                socket.send_to(&reply, from).await.unwrap();
            }
        });

        let status = query(Protocol::Source, address).await.unwrap();
        assert_eq!(status.name.as_deref(), Some("Arctic Rust"));
        assert_eq!(status.map.as_deref(), Some("Procedural Map"));
        assert_eq!(
            (status.players, status.max, status.bots),
            (Some(56), Some(300), Some(1))
        );
        assert_eq!(status.list.len(), 1);
        assert_eq!(status.list[0].name, "Alice");
        assert_eq!(status.list[0].score, Some(12));
        assert_eq!(status.list[0].time, Some(90));
    }

    #[tokio::test]
    async fn reports_a_closed_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        let error = query(Protocol::Tcp, address).await.unwrap_err();
        assert_eq!(error.to_string(), NO_ANSWER);
    }
}
