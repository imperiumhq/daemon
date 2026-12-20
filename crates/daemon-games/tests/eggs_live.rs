use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use daemon_games::console::Event;
use daemon_games::egg::{Egg, FromEgg};
use daemon_games::runtime::Runtime;
use daemon_games::{Manager, PowerAction, ServerState, Store};
use tokio::sync::broadcast;

struct Live {
    socket: String,
    eggs: PathBuf,
}

fn live() -> Option<Live> {
    let socket = std::env::var("IMPERIUM_LIVE_DOCKER")
        .ok()
        .filter(|s| !s.is_empty())?;
    let eggs = std::env::var("IMPERIUM_LIVE_EGGS")
        .ok()
        .filter(|s| !s.is_empty())?;
    Some(Live {
        socket,
        eggs: PathBuf::from(eggs),
    })
}

fn wanted(name: &str) -> bool {
    std::env::var("IMPERIUM_LIVE_EGG_ONLY")
        .map(|only| only.split(',').any(|o| o == name))
        .unwrap_or(true)
}

async fn run_egg(
    live: &Live,
    file: &str,
    request: serde_json::Value,
    before_start: impl FnOnce(&std::path::Path),
    install_timeout: u64,
    start_timeout: u64,
    ready_line: Option<&str>,
) {
    let egg = Egg::parse(&std::fs::read_to_string(live.eggs.join(file)).unwrap()).unwrap();
    let request: FromEgg = serde_json::from_value(request).unwrap();
    let spec = egg.server(request).unwrap();
    let uuid = spec.uuid;

    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::connect(&live.socket).unwrap();
    let manager: Arc<Manager> = Manager::new(Store::open(dir.path()).unwrap(), runtime, None);
    let server = manager.create(spec).await.unwrap();
    let mut events = server.console.subscribe();
    let label = file.to_string();
    tokio::spawn(async move {
        while let Ok(event) = events.recv().await {
            eprintln!("[{label}] {event:?}");
        }
    });

    let mut state = server.watch_state();
    tokio::time::timeout(
        Duration::from_secs(install_timeout),
        state.wait_for(|s| *s == ServerState::Offline),
    )
    .await
    .expect("install took too long")
    .unwrap();
    assert_eq!(server.install_error(), None, "{file} failed to install");

    before_start(&manager.store.volume(uuid));
    let mut console = server.console.subscribe();
    manager.power(uuid, PowerAction::Start).await.unwrap();
    let reached = match ready_line {
        None => tokio::time::timeout(
            Duration::from_secs(start_timeout),
            state.wait_for(|s| {
                matches!(
                    s,
                    ServerState::Running | ServerState::Crashed | ServerState::Offline
                )
            }),
        )
        .await
        .map(|s| *s.unwrap()),
        Some(want) => {
            tokio::time::timeout(Duration::from_secs(start_timeout), async {
                loop {
                    match console.recv().await {
                        Ok(Event::Console(line)) if line.contains(want) => return server.state(),
                        Ok(Event::Status(s)) if !s.is_up() => return s,
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => return server.state(),
                    }
                }
            })
            .await
        }
    };
    let expected = if ready_line.is_some() {
        ServerState::Starting
    } else {
        ServerState::Running
    };
    let end = server.state();
    manager.power(uuid, PowerAction::Stop).await.ok();
    tokio::time::timeout(
        Duration::from_secs(90),
        state.wait_for(|s| matches!(s, ServerState::Offline | ServerState::Crashed)),
    )
    .await
    .ok();
    manager.delete(uuid).await.ok();
    assert_eq!(reached.ok(), Some(expected), "{file} ended {end:?}");
}

#[tokio::test]
async fn paper_installs_and_boots() {
    let Some(live) = live() else { return };
    if !wanted("paper") {
        return;
    }
    run_egg(
        &live,
        "minecraft/egg-paper.json",
        serde_json::json!({
            "image": "Java 25",
            "user": "0",
            "limits": {"memory_mb": 2048},
            "ports": [{"ip": "127.0.0.1", "port": 25599}]
        }),
        |volume| std::fs::write(volume.join("eula.txt"), "eula=true\n").unwrap(),
        600,
        300,
        None,
    )
    .await;
}

#[tokio::test]
async fn fivem_with_txadmin_installs_and_boots() {
    let Some(live) = live() else { return };
    if !wanted("fivem") {
        return;
    }
    run_egg(
        &live,
        "gta/egg-pterodactyl-five-m.json",
        serde_json::json!({
            "user": "0",
            "variables": {"FIVEM_LICENSE": "cfxk_imperium_live_test", "TXADMIN_ENABLE": "1"},
            "limits": {"memory_mb": 4096},
            "ports": [{"ip": "127.0.0.1", "port": 30120, "protocol": "both"}, {"ip": "127.0.0.1", "port": 40120}]
        }),
        |_| {},
        900,
        300,
        Some("txAdmin"),
    )
    .await;
}

#[tokio::test]
async fn garrys_mod_installs_and_boots() {
    let Some(live) = live() else { return };
    if !wanted("gmod") {
        return;
    }
    run_egg(
        &live,
        "source-engine/egg-garrys-mod.json",
        serde_json::json!({
            "user": "0",
            "limits": {"memory_mb": 4096},
            "ports": [{"ip": "127.0.0.1", "port": 27515, "protocol": "both"}]
        }),
        |_| {},
        3600,
        600,
        None,
    )
    .await;
}

#[tokio::test]
async fn rust_installs_and_boots() {
    let Some(live) = live() else { return };
    if !wanted("rust") {
        return;
    }
    run_egg(
        &live,
        "rust/egg-rust.json",
        serde_json::json!({
            "user": "0",
            "variables": {"RCON_PASS": "imperiumlive", "WORLD_SIZE": "1000"},
            "limits": {"memory_mb": 12288},
            "ports": [{"ip": "127.0.0.1", "port": 28515, "protocol": "both"}]
        }),
        |_| {},
        7200,
        1800,
        None,
    )
    .await;
}
