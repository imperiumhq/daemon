use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::backup::Backups;
use crate::console::Event;
use crate::egg::{Egg, FromEgg};
use crate::files::VolumeFiles;
use crate::model::{PowerAction, ServerSpec, ServerState};
use crate::{Error, Manager};

pub struct Api {
    pub manager: Arc<Manager>,
    pub backups: Backups,
    pub token: String,
    pub version: String,
}

type Shared = State<Arc<Api>>;

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = match &self {
            Error::NotFound(_) => StatusCode::NOT_FOUND,
            Error::Invalid(_) => StatusCode::BAD_REQUEST,
            Error::Conflict(_) => StatusCode::CONFLICT,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, Json(json!({"error": self.to_string()}))).into_response()
    }
}

type Reply<T> = std::result::Result<T, Error>;

pub fn router(api: Arc<Api>) -> Router {
    let servers = Router::new()
        .route("/", get(list_servers).post(create_server))
        .route("/from-egg", post(create_from_egg))
        .route(
            "/{uuid}",
            get(get_server).put(update_server).delete(delete_server),
        )
        .route("/{uuid}/power", post(power))
        .route("/{uuid}/commands", post(commands))
        .route("/{uuid}/logs", get(logs))
        .route("/{uuid}/reinstall", post(reinstall))
        .route("/{uuid}/ws", get(websocket))
        .route("/{uuid}/files/list-directory", get(list_directory))
        .route("/{uuid}/files/contents", get(file_contents))
        .route(
            "/{uuid}/files/write",
            post(write_file).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route("/{uuid}/files/delete", post(delete_files))
        .route("/{uuid}/files/create-directory", post(create_directory))
        .route("/{uuid}/backups", get(list_backups))
        .route("/{uuid}/backup", post(take_backup))
        .route("/{uuid}/backups/{id}/restore", post(restore_backup))
        .route("/{uuid}/backups/{id}", delete(delete_backup));

    Router::new()
        .route("/api/system", get(system))
        .route("/api/eggs/parse", post(parse_egg))
        .nest("/api/servers", servers)
        .layer(middleware::from_fn_with_state(Arc::clone(&api), authorise))
        .with_state(api)
}

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

async fn authorise(
    State(api): Shared,
    Query(query): Query<TokenQuery>,
    request: Request,
    next: Next,
) -> Response {
    let header = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    let given = header.or(query.token).unwrap_or_default();
    if api.token.is_empty() || !same(given.as_bytes(), api.token.as_bytes()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorised"})),
        )
            .into_response();
    }
    next.run(request).await
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn system(State(api): Shared) -> Json<Value> {
    let runtime = api.manager.runtime.ping().await.is_ok();
    Json(json!({
        "version": api.version,
        "servers": api.manager.list().len(),
        "container_runtime": runtime,
    }))
}

async fn list_servers(State(api): Shared) -> Json<Value> {
    let all: Vec<_> = api.manager.list().iter().map(|s| s.summary()).collect();
    Json(json!(all))
}

async fn create_server(
    State(api): Shared,
    Json(spec): Json<ServerSpec>,
) -> Reply<impl IntoResponse> {
    let server = api.manager.create(spec).await?;
    Ok((StatusCode::CREATED, Json(server.summary())))
}

#[derive(Deserialize)]
struct EggRequest {
    egg: Value,
    #[serde(flatten)]
    server: FromEgg,
}

async fn parse_egg(Json(egg): Json<Value>) -> Reply<impl IntoResponse> {
    Ok(Json(Egg::parse(&egg.to_string())?))
}

async fn create_from_egg(
    State(api): Shared,
    Json(request): Json<EggRequest>,
) -> Reply<impl IntoResponse> {
    let spec = Egg::parse(&request.egg.to_string())?.server(request.server)?;
    let server = api.manager.create(spec).await?;
    Ok((StatusCode::CREATED, Json(server.summary())))
}

async fn get_server(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<impl IntoResponse> {
    Ok(Json(api.manager.get(uuid)?.summary()))
}

async fn update_server(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(spec): Json<ServerSpec>,
) -> Reply<impl IntoResponse> {
    if spec.uuid != uuid {
        return Err(Error::Invalid(
            "the uuid in the body doesn't match the path".into(),
        ));
    }
    Ok(Json(api.manager.update(spec).await?.summary()))
}

async fn delete_server(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<StatusCode> {
    api.manager.delete(uuid).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PowerBody {
    action: PowerAction,
}

async fn power(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<PowerBody>,
) -> Reply<impl IntoResponse> {
    api.manager.power(uuid, body.action).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"state": api.manager.get(uuid)?.state()})),
    ))
}

#[derive(Deserialize)]
struct CommandsBody {
    commands: Vec<String>,
}

async fn commands(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<CommandsBody>,
) -> Reply<StatusCode> {
    for command in &body.commands {
        api.manager.send_command(uuid, command).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct LogsQuery {
    size: Option<usize>,
}

async fn logs(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(q): Query<LogsQuery>,
) -> Reply<Json<Value>> {
    let server = api.manager.get(uuid)?;
    Ok(Json(
        json!({"data": server.console.history(q.size.unwrap_or(100).min(500))}),
    ))
}

async fn reinstall(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<StatusCode> {
    api.manager.reinstall(uuid).await?;
    Ok(StatusCode::ACCEPTED)
}

fn volume(api: &Api, uuid: Uuid) -> Reply<VolumeFiles> {
    api.manager.get(uuid)?;
    let root = api.manager.store.volume(uuid);
    std::fs::create_dir_all(&root)?;
    let root = std::fs::canonicalize(root)?;
    Ok(VolumeFiles::new(root))
}

#[derive(Deserialize)]
struct DirectoryQuery {
    directory: Option<String>,
}

async fn list_directory(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(q): Query<DirectoryQuery>,
) -> Reply<Json<Value>> {
    let files = volume(&api, uuid)?;
    Ok(Json(json!(
        files.list(q.directory.as_deref().unwrap_or("/"))?
    )))
}

#[derive(Deserialize)]
struct FileQuery {
    file: String,
}

async fn file_contents(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(q): Query<FileQuery>,
) -> Reply<Response> {
    let files = volume(&api, uuid)?;
    let bytes = files.read(&q.file)?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response())
}

async fn write_file(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(q): Query<FileQuery>,
    body: Bytes,
) -> Reply<StatusCode> {
    volume(&api, uuid)?.write(&q.file, &body)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct DeleteBody {
    #[serde(default)]
    root: String,
    files: Vec<String>,
}

async fn delete_files(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<DeleteBody>,
) -> Reply<StatusCode> {
    volume(&api, uuid)?.delete(&body.root, &body.files)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct DirectoryBody {
    name: String,
    #[serde(default)]
    path: String,
}

async fn create_directory(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<DirectoryBody>,
) -> Reply<StatusCode> {
    volume(&api, uuid)?.create_directory(&body.path, &body.name)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_backups(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<Json<Value>> {
    api.manager.get(uuid)?;
    Ok(Json(json!(api.backups.list(uuid))))
}

async fn take_backup(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<impl IntoResponse> {
    api.manager.get(uuid)?;
    let manifest = api
        .backups
        .take(uuid, api.manager.store.volume(uuid), "manual")
        .await?;
    Ok((StatusCode::CREATED, Json(manifest)))
}

async fn restore_backup(
    State(api): Shared,
    Path((uuid, id)): Path<(Uuid, String)>,
) -> Reply<Json<Value>> {
    let server = api.manager.get(uuid)?;
    if server.state().is_up() || server.state() == ServerState::Installing {
        return Err(Error::Conflict(
            "stop the server before restoring a backup".into(),
        ));
    }
    let manifest = api
        .backups
        .restore(uuid, api.manager.store.volume(uuid), &id)
        .await?;
    Ok(Json(json!(manifest)))
}

async fn delete_backup(
    State(api): Shared,
    Path((uuid, id)): Path<(Uuid, String)>,
) -> Reply<StatusCode> {
    api.manager.get(uuid)?;
    api.backups.delete(uuid, &id)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn websocket(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    ws: WebSocketUpgrade,
) -> Reply<Response> {
    api.manager.get(uuid)?;
    Ok(ws.on_upgrade(move |socket| console_socket(api, uuid, socket)))
}

#[derive(Deserialize)]
struct Inbound {
    event: String,
    #[serde(default)]
    args: Vec<String>,
}

pub fn outbound(event: &Event) -> Value {
    match event {
        Event::Console(line) => json!({"event": "console output", "args": [line]}),
        Event::Install(line) => json!({"event": "install output", "args": [line]}),
        Event::Status(state) => json!({"event": "status", "args": [state]}),
        Event::Stats(stats) => json!({
            "event": "stats",
            "args": [serde_json::to_string(stats).unwrap_or_default()],
        }),
        Event::Daemon(line) => json!({"event": "daemon message", "args": [line]}),
    }
}

async fn send(socket: &mut WebSocket, value: Value) -> bool {
    socket
        .send(Message::Text(value.to_string().into()))
        .await
        .is_ok()
}

async fn console_socket(api: Arc<Api>, uuid: Uuid, mut socket: WebSocket) {
    let Ok(server) = api.manager.get(uuid) else {
        return;
    };
    let mut events = server.console.subscribe();
    if !send(&mut socket, outbound(&Event::Status(server.state()))).await {
        return;
    }
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Ok(event) => {
                    if !send(&mut socket, outbound(&event)).await {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            },
            message = socket.recv() => {
                let Some(Ok(message)) = message else {
                    return;
                };
                let Message::Text(text) = message else {
                    continue;
                };
                let Ok(inbound) = serde_json::from_str::<Inbound>(text.as_str()) else {
                    continue;
                };
                if let Some(reply) = handle(&api, uuid, inbound).await
                    && !send(&mut socket, reply).await {
                        return;
                    }
            }
        }
    }
}

async fn handle(api: &Arc<Api>, uuid: Uuid, inbound: Inbound) -> Option<Value> {
    let server = api.manager.get(uuid).ok()?;
    let result = match inbound.event.as_str() {
        "send command" => match inbound.args.first() {
            Some(command) => api.manager.send_command(uuid, command).await,
            None => Ok(()),
        },
        "set state" => {
            let action = inbound
                .args
                .first()
                .and_then(|a| serde_json::from_value::<PowerAction>(json!(a)).ok());
            match action {
                Some(action) => {
                    let manager = Arc::clone(&api.manager);
                    let target = Arc::clone(&server);
                    tokio::spawn(async move {
                        if let Err(e) = manager.power(uuid, action).await {
                            target.console.emit(Event::Daemon(e.to_string()));
                        }
                    });
                    Ok(())
                }
                None => Err(Error::Invalid("unknown power action".into())),
            }
        }
        "send logs" => {
            for line in server.console.history(100) {
                server.console.emit(Event::Console(line));
            }
            return None;
        }
        "send stats" => return Some(outbound(&Event::Stats(server.stats()))),
        _ => return None,
    };
    result
        .err()
        .map(|e| json!({"event": "daemon error", "args": [e.to_string()]}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_compare_whole() {
        assert!(same(b"secret", b"secret"));
        assert!(!same(b"secret", b"secreT"));
        assert!(!same(b"secret", b"secret2"));
        assert!(!same(b"", b"x"));
    }

    #[test]
    fn events_go_out_as_an_event_and_its_args() {
        assert_eq!(
            outbound(&Event::Console("hi".into())),
            json!({"event": "console output", "args": ["hi"]})
        );
        assert_eq!(
            outbound(&Event::Status(ServerState::Crashed)),
            json!({"event": "status", "args": ["crashed"]})
        );
        let stats = outbound(&Event::Stats(Default::default()));
        let inner: Value = serde_json::from_str(stats["args"][0].as_str().unwrap()).unwrap();
        assert_eq!(inner["memory_bytes"], 0);
    }
}
