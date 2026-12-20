use std::sync::Arc;
use std::time::Duration;

use daemon_games::console::Event;
use daemon_games::runtime::Runtime;
use daemon_games::{Manager, PowerAction, ServerSpec, ServerState, Store};
use tokio::sync::broadcast;
use uuid::Uuid;

fn socket() -> Option<String> {
    std::env::var("IMPERIUM_LIVE_DOCKER")
        .ok()
        .filter(|s| !s.is_empty())
}

fn image() -> String {
    std::env::var("IMPERIUM_LIVE_IMAGE")
        .unwrap_or_else(|_| "docker.io/library/alpine:latest".into())
}

fn spec(startup: &str) -> ServerSpec {
    serde_json::from_value(serde_json::json!({
        "uuid": Uuid::new_v4(),
        "name": "live test",
        "image": image(),
        "startup": startup,
        "env": {"GREETING": "ready"},
        "stop": {"method": {"type": "command", "value": "stop"}, "timeout_secs": 10},
        "install": {
            "image": image(),
            "script": "echo installing\necho hello > /mnt/server/installed.txt\n"
        }
    }))
    .unwrap()
}

async fn until(events: &mut broadcast::Receiver<Event>, want: impl Fn(&Event) -> bool) {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match events.recv().await {
                Ok(event) if want(&event) => return,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(e) => panic!("events ended: {e}"),
            }
        }
    })
    .await
    .expect("timed out waiting for an event");
}

async fn manager(dir: &std::path::Path) -> Arc<Manager> {
    let runtime = Runtime::connect(&socket().unwrap()).unwrap();
    runtime.ping().await.unwrap();
    Manager::new(Store::open(dir).unwrap(), runtime, None)
}

const ECHO: &str = r#"echo {{GREETING}}; while read line; do [ "$line" = stop ] && echo bye && exit 0; echo "got $line"; done"#;

#[tokio::test]
async fn installs_starts_takes_commands_and_stops() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let spec = spec(ECHO);
    let uuid = spec.uuid;

    let server = manager.create(spec).await.unwrap();
    let mut state = server.watch_state();
    tokio::time::timeout(
        Duration::from_secs(120),
        state.wait_for(|s| *s == ServerState::Offline),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(server.install_error(), None);
    assert_eq!(
        std::fs::read_to_string(manager.store.volume(uuid).join("installed.txt")).unwrap(),
        "hello\n"
    );

    let mut events = server.console.subscribe();
    manager.power(uuid, PowerAction::Start).await.unwrap();
    until(&mut events, |e| e == &Event::Console("ready".into())).await;
    assert_eq!(server.state(), ServerState::Running);

    manager.send_command(uuid, "hello").await.unwrap();
    until(&mut events, |e| e == &Event::Console("got hello".into())).await;
    until(&mut events, |e| matches!(e, Event::Stats(_))).await;

    manager.power(uuid, PowerAction::Stop).await.unwrap();
    assert_eq!(server.state(), ServerState::Offline);
    assert!(server.console.history(10).contains(&"bye".to_string()));

    manager.power(uuid, PowerAction::Restart).await.unwrap();
    assert_eq!(server.state(), ServerState::Running);
    manager.power(uuid, PowerAction::Kill).await.unwrap();
    assert_eq!(server.state(), ServerState::Offline);

    manager.delete(uuid).await.unwrap();
    assert!(!manager.store.volume(uuid).exists());
}

#[tokio::test]
async fn a_server_that_exits_by_itself_has_crashed() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let mut spec = spec("echo going; exit 3");
    spec.install = None;
    let uuid = spec.uuid;
    let server = manager.create(spec).await.unwrap();
    let mut state = server.watch_state();

    manager.power(uuid, PowerAction::Start).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(30),
        state.wait_for(|s| *s == ServerState::Crashed),
    )
    .await
    .unwrap()
    .unwrap();
    manager.delete(uuid).await.unwrap();
}

#[tokio::test]
async fn a_daemon_restart_picks_running_servers_back_up() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let first = manager(dir.path()).await;
    let mut spec = spec(ECHO);
    spec.install = None;
    let uuid = spec.uuid;
    first.create(spec).await.unwrap();
    first.power(uuid, PowerAction::Start).await.unwrap();
    first.shutdown().await;

    let second = manager(dir.path()).await;
    assert_eq!(second.load().await.unwrap(), 1);
    let server = second.get(uuid).unwrap();
    assert_eq!(server.state(), ServerState::Running);
    let mut events = server.console.subscribe();
    second.send_command(uuid, "again").await.unwrap();
    until(&mut events, |e| e == &Event::Console("got again".into())).await;

    second.power(uuid, PowerAction::Stop).await.unwrap();
    second.delete(uuid).await.unwrap();
}
