use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine;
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
    pub signer: Arc<crate::tokens::Signer>,
    pub backups: Backups,
    pub sftp_users: Arc<crate::sftp_users::Users>,
    pub schedules: Arc<crate::schedule::Runner>,
    pub transfers: Arc<crate::transfer::Transfers>,
    pub activity: Arc<crate::activity::Activity>,
    pub ws: Arc<crate::ws_control::Control>,
    pub tasks: Arc<crate::tasks::Tasks>,
    pub uploads: crate::upload::Uploads,
    pub updates: Arc<crate::update::Updates>,
    pub reporter: Arc<crate::report::Reporter>,
    pub sftp: Arc<crate::sftp::Desk>,
    pub logs: crate::logs::Logs,
    pub jobs: Arc<crate::jobs::Jobs>,
    pub token: crate::secure::Channel,
    pub version: String,
}

pub(crate) type Shared = State<Arc<Api>>;

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(json!({"error": self.to_string()}))).into_response()
    }
}

pub(crate) type Reply<T> = std::result::Result<T, Error>;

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
        .route("/{uuid}/query", post(query))
        .route("/{uuid}/crashes", get(crashes))
        .route("/{uuid}/reinstall", post(reinstall))
        .route("/{uuid}/install/abort", post(abort_install))
        .route("/{uuid}/ws", get(websocket))
        .route("/{uuid}/ws/deny", post(ws_deny))
        .route("/{uuid}/ws/permissions", post(ws_permissions))
        .route("/{uuid}/ws/broadcast", post(ws_broadcast))
        .route("/{uuid}/files/list-directory", get(list_directory))
        .route("/{uuid}/files/contents", get(file_contents))
        .route("/{uuid}/files/bytes", get(file_bytes))
        .route(
            "/{uuid}/files/write",
            post(write_file).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route("/{uuid}/files/delete", post(delete_files))
        .route("/{uuid}/files/rename", put(rename_files))
        .route("/{uuid}/files/copy", post(copy_file))
        .route("/{uuid}/files/chmod", post(chmod_files))
        .route("/{uuid}/files/compress", post(compress_files))
        .route("/{uuid}/files/decompress", post(decompress_file))
        .route("/{uuid}/files/pull", post(pull_file))
        .route(
            "/{uuid}/tasks/{id}",
            get(get_task).delete(crate::jobs::stop),
        )
        .route("/{uuid}/files/search", get(search_files))
        .route("/{uuid}/files/directory-sizes", get(directory_sizes))
        .route("/{uuid}/files/trash", get(list_trash).delete(empty_trash))
        .route("/{uuid}/files/trash/{id}/restore", post(restore_trash))
        .route("/{uuid}/files/trash/{id}", delete(delete_trash))
        .route("/{uuid}/files/create-directory", post(create_directory))
        .route("/{uuid}/tokens", post(crate::links::mint))
        .route("/{uuid}/schedules", get(list_schedules).post(put_schedule))
        .route(
            "/{uuid}/schedules/{id}",
            put(update_schedule).delete(delete_schedule),
        )
        .route("/{uuid}/schedules/{id}/run", post(run_schedule))
        .route(
            "/{uuid}/transfer",
            get(crate::transfer::status).post(crate::transfer::start),
        )
        .route("/{uuid}/sftp/users", get(list_sftp_users))
        .route(
            "/{uuid}/sftp/users/{username}",
            put(set_sftp_user).delete(delete_sftp_user),
        )
        .route("/{uuid}/backups", get(list_backups))
        .route("/{uuid}/backup", post(take_backup))
        .route("/{uuid}/backups/{id}/restore", post(restore_backup))
        .route("/{uuid}/backups/{id}", delete(delete_backup))
        .route(
            "/{uuid}/backups/{id}/upload",
            get(upload_status)
                .post(start_upload)
                .layer(DefaultBodyLimit::max(32 * 1024 * 1024)),
        )
        .route("/{uuid}/activity", get(list_activity))
        .layer(middleware::from_fn_with_state(Arc::clone(&api), record));

    let public = Router::new()
        .route("/download/file", get(crate::links::download_file))
        .route("/download/backup", get(crate::links::download_backup))
        .route(
            "/upload/file",
            post(crate::links::upload).layer(DefaultBodyLimit::max(
                api.manager
                    .node()
                    .upload_limit_mb
                    .saturating_mul(1024 * 1024),
            )),
        )
        .route(
            "/api/transfers",
            post(crate::transfer::receive).layer(DefaultBodyLimit::disable()),
        )
        .merge(crate::wings::public())
        .merge(crate::secure::public())
        .with_state(Arc::clone(&api));

    Router::new()
        .route("/api/system", get(system))
        .route(
            crate::update::PATH,
            get(crate::update::status).post(crate::update::start),
        )
        .route("/api/backups/scheduled", get(scheduled_backups))
        .route("/api/backups/test", post(test_storage))
        .route("/api/transfers/token", post(crate::transfer::mint))
        .route("/api/eggs/parse", post(parse_egg))
        .merge(crate::sftp::routes())
        .merge(crate::jobs::routes())
        .merge(crate::parts::routes())
        .merge(crate::logs::routes())
        .merge(crate::wings::routes())
        .merge(crate::secure::routes())
        .nest("/api/servers", servers)
        .layer(middleware::from_fn_with_state(Arc::clone(&api), authorise))
        .with_state(Arc::clone(&api))
        .merge(public)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&api),
            crate::update::track,
        ))
        .layer(middleware::from_fn_with_state(api, crate::secure::guard))
}

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

async fn record(State(api): Shared, request: Request, next: Next) -> Response {
    let method = request.method().as_str().to_string();
    let rest = request.uri().path().to_string();
    let query = request.uri().query().map(str::to_string);
    let user = request
        .headers()
        .get(crate::activity::USER_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(200).collect::<String>())
        .or_else(|| {
            request
                .extensions()
                .get::<crate::tokens::Claims>()
                .and_then(|c| c.user.clone())
        });
    let ip = request
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|s| s.trim().to_string());
    let response = next.run(request).await;
    let Some(event) = crate::activity::event_for(&method, &rest) else {
        return response;
    };
    let server = rest
        .split('/')
        .find(|p| !p.is_empty())
        .and_then(|p| Uuid::parse_str(p).ok());
    if let Some(server) = server
        && response.status().is_success()
        && event != "server:delete"
    {
        let metadata = match query {
            Some(q) => json!({"query": q}),
            None => Value::Null,
        };
        let entry = crate::activity::Entry {
            at: crate::crash::now(),
            event,
            user,
            ip,
            metadata,
        };
        if let Err(e) = api.activity.record(server, entry) {
            tracing::warn!(%server, error = %e, "couldn't keep the activity entry");
        }
    }
    response
}

#[derive(Deserialize)]
struct ActivityQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    before: Option<u64>,
}

async fn list_activity(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(query): Query<ActivityQuery>,
) -> Reply<Json<Value>> {
    api.manager.get(uuid)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 500);
    Ok(Json(json!(api.activity.list(uuid, limit, query.before))))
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
    if crate::tokens::looks_signed(&given) {
        let mut request = request;
        let claims = api.signer.verify(&given, crate::crash::now());
        let path = request.uri().path().to_string();
        return match claims {
            Ok(claims)
                if claims.kind == crate::tokens::Kind::Websocket
                    && path == format!("/api/servers/{}/ws", claims.server) =>
            {
                request.extensions_mut().insert(claims);
                known(next.run(request).await)
            }
            _ => (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorised"})),
            )
                .into_response(),
        };
    }
    let key = api.token.key();
    if key.is_empty() || !same(given.as_bytes(), key.as_bytes()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorised"})),
        )
            .into_response();
    }
    known(next.run(request).await)
}

fn known(mut response: Response) -> Response {
    response.extensions_mut().insert(crate::secure::Known);
    response
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn features(api: &Api) -> Vec<&'static str> {
    let mut on = vec![
        "backup-upload",
        "mounts",
        "suspend",
        "disk-limit",
        "install-state",
        "server-status",
    ];
    let known = api.manager.runtime.known();
    if known.is_none_or(|facts| facts.support.any()) {
        on.push("limits");
    }
    if api.updates.supported() {
        on.extend(["self-update", crate::update::FEATURE]);
    }
    on.extend(api.reporter.features());
    on.extend(crate::jobs::FEATURES);
    if api.logs.works() {
        on.push("logs");
    }
    if api.token.identity().is_some() {
        on.push(crate::secure::FEATURE);
    }
    on
}

async fn system(State(api): Shared) -> Json<Value> {
    let runtime = api.manager.runtime.ping().await.is_ok();
    let mut shown = json!({
        "version": api.version,
        "servers": api.manager.list().len(),
        "container_runtime": runtime,
        "allowed_mounts": api.manager.node().allowed_mounts,
        "features": features(&api),
        "key_from": api.token.key_from(),
        "update": api.updates.progress(),
    });
    for (key, value) in crate::host::system(&api).await {
        shown[key] = value;
    }
    Json(shown)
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

async fn parse_egg(egg: String) -> Reply<impl IntoResponse> {
    Ok(Json(Egg::parse(&egg)?))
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
    let deleted = match api.manager.delete(uuid).await {
        Err(e) if !matches!(e, Error::NotFound(_)) => return Err(e),
        deleted => deleted,
    };
    api.backups.forget_server(uuid);
    api.sftp_users.remove_server(uuid)?;
    api.schedules.schedules.forget_server(uuid);
    api.activity.forget_server(uuid);
    api.ws.forget_server(uuid);
    api.tasks.forget_server(uuid);
    deleted.map(|()| StatusCode::NO_CONTENT)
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
    let state = api.manager.power_soon(uuid, body.action).await?;
    Ok((StatusCode::ACCEPTED, Json(json!({"state": state}))))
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

#[derive(Deserialize)]
struct QueryRequest {
    protocol: crate::query::Protocol,
    port: u16,
}

async fn query(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(request): Json<QueryRequest>,
) -> Reply<Response> {
    let spec = api.manager.get(uuid)?.spec();
    let Some(binding) = spec.ports.iter().find(|p| p.port == request.port) else {
        return Err(Error::Invalid(
            "this port is not assigned to the server".into(),
        ));
    };
    let ip = match binding.ip.parse::<std::net::IpAddr>() {
        Ok(ip) if !ip.is_unspecified() => ip,
        _ => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    };
    let address = std::net::SocketAddr::new(ip, request.port);
    Ok(match crate::query::query(request.protocol, address).await {
        Ok(status) => Json(status).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    })
}

async fn crashes(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<impl IntoResponse> {
    api.manager.get(uuid)?;
    Ok(Json(api.manager.store.crashes(uuid).list()))
}

async fn reinstall(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<StatusCode> {
    api.manager.reinstall(uuid).await?;
    Ok(StatusCode::ACCEPTED)
}

async fn abort_install(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<StatusCode> {
    api.manager.abort_install(uuid).await?;
    Ok(StatusCode::ACCEPTED)
}

pub(crate) fn volume(api: &Api, uuid: Uuid) -> Reply<VolumeFiles> {
    let server = api.manager.get(uuid)?;
    api.manager.store.files(&server.spec())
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
    let found = blocking(move || files.list(q.directory.as_deref().unwrap_or("/")));
    Ok(Json(json!(found.await?)))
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
    let bytes = blocking(move || files.read(&q.file)).await?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response())
}

pub const MAX_RANGE: u64 = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct BytesQuery {
    file: String,
    #[serde(default)]
    offset: u64,
    length: Option<u64>,
}

async fn file_bytes(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(q): Query<BytesQuery>,
) -> Reply<Json<Value>> {
    let files = volume(&api, uuid)?;
    let length = q.length.unwrap_or(MAX_RANGE).min(MAX_RANGE);
    let (size, bytes) = blocking(move || files.read_range(&q.file, q.offset, length)).await?;
    let data = base64::engine::general_purpose::STANDARD.encode(&bytes);
    Ok(Json(
        json!({"size": size, "offset": q.offset, "length": bytes.len(), "data": data}),
    ))
}

async fn write_file(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(q): Query<FileQuery>,
    body: Bytes,
) -> Reply<StatusCode> {
    let files = volume(&api, uuid)?;
    blocking(move || files.write(&q.file, &body)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct DeleteBody {
    #[serde(default)]
    root: String,
    files: Vec<String>,
    #[serde(default)]
    trash: bool,
    #[serde(default)]
    offline: bool,
    #[serde(default)]
    spare: Option<u64>,
}

async fn delete_files(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<DeleteBody>,
) -> Reply<Response> {
    let files = volume(&api, uuid)?;
    let trash = api.manager.store.trash(uuid);
    let server = api.manager.get(uuid)?;
    let _off = if body.offline {
        let power = server.power.lock().await;
        if server.state().is_up() || server.state() == ServerState::Installing {
            return Err(Error::Conflict(
                "stop the server before deleting its files".into(),
            ));
        }
        Some(power)
    } else {
        None
    };
    let told = body.spare.is_some();
    let trashed = blocking(move || {
        if body.trash && body.spare.is_none_or(|spare| trash.has_room(spare)) {
            trash.put(&files, &body.root, &body.files)?;
            return Ok(true);
        }
        files.delete_all(&body.root, &body.files)?;
        Ok(false)
    })
    .await?;
    if told {
        return Ok(Json(json!({"trashed": trashed})).into_response());
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> crate::Result<T> + Send + 'static,
) -> Reply<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| Error::Runtime(e.to_string()))?
}

#[derive(Deserialize)]
struct Mode {
    #[serde(default)]
    background: bool,
}

async fn now_or_later(
    api: &Api,
    server: Uuid,
    kind: &'static str,
    mode: &Mode,
    work: impl Future<Output = Reply<Value>> + Send + 'static,
) -> Reply<Response> {
    if mode.background {
        let task = api.tasks.start(server, kind, work)?;
        return Ok((StatusCode::ACCEPTED, Json(task)).into_response());
    }
    Ok(Json(work.await?).into_response())
}

#[derive(Deserialize)]
struct TaskQuery {
    #[serde(default)]
    wait: u64,
}

async fn get_task(
    State(api): Shared,
    Path((uuid, id)): Path<(Uuid, Uuid)>,
    Query(q): Query<TaskQuery>,
) -> Reply<Response> {
    api.manager.get(uuid)?;
    let wait = std::time::Duration::from_secs(q.wait);
    Ok(match api.tasks.get(uuid, id, wait).await {
        Some(task) => Json(task).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "the node does not know this job any more"})),
        )
            .into_response(),
    })
}

#[derive(Deserialize)]
struct RenameBody {
    #[serde(default)]
    root: String,
    files: Vec<crate::fileops::Rename>,
}

async fn rename_files(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<RenameBody>,
) -> Reply<Json<Value>> {
    let files = volume(&api, uuid)?;
    let renamed = blocking(move || files.rename(&body.root, &body.files)).await?;
    Ok(Json(json!({"renamed": renamed})))
}

#[derive(Deserialize)]
struct CopyBody {
    location: String,
}

async fn copy_file(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(mode): Query<Mode>,
    Json(body): Json<CopyBody>,
) -> Reply<Response> {
    let files = volume(&api, uuid)?;
    let work = async move {
        let made = blocking(move || files.copy(&body.location)).await?;
        Ok(json!({"path": made}))
    };
    now_or_later(&api, uuid, "copy", &mode, work).await
}

#[derive(Deserialize)]
struct ChmodBody {
    #[serde(default)]
    root: String,
    files: Vec<crate::fileops::Chmod>,
}

async fn chmod_files(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<ChmodBody>,
) -> Reply<StatusCode> {
    let files = volume(&api, uuid)?;
    blocking(move || files.chmod(&body.root, &body.files)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CompressBody {
    #[serde(default)]
    root: String,
    files: Vec<String>,
    #[serde(default)]
    format: crate::archive::Format,
    name: Option<String>,
}

async fn compress_files(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(mode): Query<Mode>,
    Json(body): Json<CompressBody>,
) -> Reply<Response> {
    let files = volume(&api, uuid)?;
    let jobs = Arc::clone(&api.jobs);
    let work = async move {
        let turn = jobs.packing.turn(uuid).await?;
        let made = blocking(move || {
            let _turn = turn;
            crate::archive::compress(
                &files,
                &body.root,
                &body.files,
                body.format,
                body.name.as_deref(),
            )
        })
        .await?;
        Ok(json!({"path": made}))
    };
    now_or_later(&api, uuid, "compress", &mode, work).await
}

#[derive(Deserialize)]
struct DecompressBody {
    #[serde(default)]
    root: String,
    file: String,
    #[serde(default = "yes")]
    overwrite: bool,
}

fn yes() -> bool {
    true
}

async fn decompress_file(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(mode): Query<Mode>,
    Json(body): Json<DecompressBody>,
) -> Reply<Response> {
    let files = volume(&api, uuid)?;
    let jobs = Arc::clone(&api.jobs);
    let work = async move {
        let turn = jobs.unpacking.turn(uuid).await?;
        let unpack = move || {
            let _turn = turn;
            crate::archive::unpack(&files, &body.root, &body.file, body.overwrite)
        };
        Ok(json!(blocking(unpack).await?))
    };
    now_or_later(&api, uuid, "decompress", &mode, work).await
}

#[derive(Deserialize)]
struct PullBody {
    #[serde(default, alias = "directory")]
    root: String,
    url: String,
    file_name: Option<String>,
    sha256: Option<String>,
    sha512: Option<String>,
    #[serde(default = "yes")]
    overwrite: bool,
}

async fn pull_file(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(mode): Query<Mode>,
    Json(body): Json<PullBody>,
) -> Reply<Response> {
    let files = volume(&api, uuid)?;
    let expected = crate::pull::Expected::new(body.sha256.as_deref(), body.sha512.as_deref())?;
    let work = async move {
        let limits = crate::pull::Limits {
            max_bytes: crate::pull::MAX_BYTES,
            allow_private: false,
            overwrite: body.overwrite,
        };
        let pulled = crate::pull::pull_with(
            &files,
            &body.root,
            &body.url,
            body.file_name.as_deref(),
            expected,
            limits,
        )
        .await?;
        Ok(json!({"path": pulled.path, "bytes": pulled.bytes, "verified": pulled.verified}))
    };
    now_or_later(&api, uuid, "pull", &mode, work).await
}

#[derive(Deserialize)]
struct SearchQuery {
    #[serde(default)]
    root: String,
    query: String,
    #[serde(default)]
    include_content: bool,
    limit: Option<usize>,
}

async fn search_files(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(q): Query<SearchQuery>,
) -> Reply<Json<Value>> {
    let files = volume(&api, uuid)?;
    let turn = api.jobs.looking.turn(uuid).await?;
    let found = blocking(move || {
        let _turn = turn;
        crate::search::search(
            &files,
            &q.root,
            &q.query,
            q.include_content,
            q.limit.unwrap_or(100).min(1000),
        )
    })
    .await?;
    Ok(Json(json!(found)))
}

#[derive(Deserialize)]
struct RootQuery {
    #[serde(default)]
    root: String,
}

async fn directory_sizes(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(q): Query<RootQuery>,
) -> Reply<Json<Value>> {
    let files = volume(&api, uuid)?;
    let turn = api.jobs.looking.turn(uuid).await?;
    let sizes = blocking(move || {
        let _turn = turn;
        crate::search::directory_sizes(&files, &q.root)
    })
    .await?;
    Ok(Json(json!(sizes)))
}

async fn list_trash(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<Json<Value>> {
    api.manager.get(uuid)?;
    Ok(Json(json!(api.manager.store.trash(uuid).list())))
}

async fn empty_trash(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<Json<Value>> {
    api.manager.get(uuid)?;
    let room = api.manager.store.room(uuid);
    let removed = blocking(move || {
        let bytes = room.trash.bytes();
        let removed = room.trash.empty()?;
        room.gate.untrashed(bytes);
        room.gate.give(bytes);
        Ok(removed)
    })
    .await?;
    Ok(Json(json!({"removed": removed})))
}

async fn restore_trash(
    State(api): Shared,
    Path((uuid, id)): Path<(Uuid, String)>,
) -> Reply<Json<Value>> {
    let files = volume(&api, uuid)?;
    let trash = api.manager.store.trash(uuid);
    let path = blocking(move || trash.restore(&files, &id)).await?;
    Ok(Json(json!({"path": path})))
}

async fn delete_trash(
    State(api): Shared,
    Path((uuid, id)): Path<(Uuid, String)>,
) -> Reply<StatusCode> {
    api.manager.get(uuid)?;
    let room = api.manager.store.room(uuid);
    blocking(move || {
        let bytes = room
            .trash
            .list()
            .iter()
            .find(|t| t.id == id)
            .map_or(0, |t| t.bytes);
        room.trash.delete(&id)?;
        room.gate.untrashed(bytes);
        room.gate.give(bytes);
        Ok(())
    })
    .await?;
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

async fn list_schedules(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<Json<Value>> {
    api.manager.get(uuid)?;
    let all = api.schedules.schedules.list(uuid);
    let now = crate::crash::now();
    let shown: Vec<Value> = all
        .into_iter()
        .map(|s| {
            let mut v = json!(s);
            v["next_run_at"] = json!(s.next_run(now));
            v
        })
        .collect();
    Ok(Json(json!(shown)))
}

async fn put_schedule(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(mut schedule): Json<crate::schedule::Schedule>,
) -> Reply<(StatusCode, Json<Value>)> {
    api.manager.get(uuid)?;
    schedule.id = Uuid::new_v4();
    schedule.last_run = None;
    let saved = api.schedules.schedules.put(uuid, schedule)?;
    Ok((StatusCode::CREATED, Json(json!(saved))))
}

async fn update_schedule(
    State(api): Shared,
    Path((uuid, id)): Path<(Uuid, Uuid)>,
    Json(mut schedule): Json<crate::schedule::Schedule>,
) -> Reply<Json<Value>> {
    api.manager.get(uuid)?;
    if !api
        .schedules
        .schedules
        .list(uuid)
        .iter()
        .any(|s| s.id == id)
    {
        return Err(Error::Invalid(format!("no schedule {id}")));
    }
    schedule.id = id;
    Ok(Json(json!(api.schedules.schedules.put(uuid, schedule)?)))
}

async fn delete_schedule(
    State(api): Shared,
    Path((uuid, id)): Path<(Uuid, Uuid)>,
) -> Reply<StatusCode> {
    api.manager.get(uuid)?;
    api.schedules.schedules.remove(uuid, id)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn run_schedule(
    State(api): Shared,
    Path((uuid, id)): Path<(Uuid, Uuid)>,
) -> Reply<StatusCode> {
    api.manager.get(uuid)?;
    if !api
        .schedules
        .schedules
        .list(uuid)
        .iter()
        .any(|s| s.id == id)
    {
        return Err(Error::Invalid(format!("no schedule {id}")));
    }
    let runner = Arc::clone(&api.schedules);
    tokio::spawn(async move {
        if let Err(e) = runner.run(uuid, id).await {
            tracing::warn!(server = %uuid, schedule = %id, error = %e, "schedule didn't run");
        }
    });
    Ok(StatusCode::ACCEPTED)
}

async fn list_sftp_users(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<Json<Value>> {
    api.manager.get(uuid)?;
    Ok(Json(json!(api.sftp_users.for_server(uuid))))
}

async fn set_sftp_user(
    State(api): Shared,
    Path((uuid, username)): Path<(Uuid, String)>,
    Json(change): Json<crate::sftp_users::Change>,
) -> Reply<Json<Value>> {
    api.manager.get(uuid)?;
    let users = Arc::clone(&api.sftp_users);
    let shown = blocking(move || users.set(uuid, &username, change)).await?;
    Ok(Json(json!(shown)))
}

async fn delete_sftp_user(
    State(api): Shared,
    Path((uuid, username)): Path<(Uuid, String)>,
) -> Reply<StatusCode> {
    api.manager.get(uuid)?;
    api.sftp_users.remove(uuid, &username)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_backups(State(api): Shared, Path(uuid): Path<Uuid>) -> Reply<Json<Value>> {
    api.manager.get(uuid)?;
    let mut all: Vec<Value> = api
        .backups
        .list(uuid)
        .into_iter()
        .map(|m| {
            let mut v = json!(m);
            v["adapter"] = json!("snapshot");
            v
        })
        .collect();
    all.extend(api.backups.remote.list(uuid).into_iter().map(|e| json!(e)));
    Ok(Json(json!(all)))
}

#[derive(Deserialize, Default)]
struct BackupBody {
    #[serde(default)]
    adapter: Option<String>,
    #[serde(default)]
    ignore: String,
    #[serde(default)]
    id: Option<Uuid>,
}

fn adapter(name: Option<&str>) -> Reply<Option<crate::remote::Adapter>> {
    use crate::remote::Adapter;
    match name.unwrap_or("local") {
        "snapshot" => Ok(None),
        "local" | "wings" | "archive" => Ok(Some(Adapter::Archive)),
        "s3" => Ok(Some(Adapter::S3)),
        "restic" => Ok(Some(Adapter::Restic)),
        other => Err(Error::Invalid(format!("unknown backup adapter {other:?}"))),
    }
}

async fn take_backup(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Query(mode): Query<Mode>,
    body: Option<Json<BackupBody>>,
) -> Reply<Response> {
    let server = api.manager.get(uuid)?;
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let volume = api.manager.store.volume(uuid);
    let kind = adapter(body.adapter.as_deref())?;
    let backups = api.backups.clone();
    let progress = Arc::new(crate::jobs::Progress::default());
    let label = crate::remote::Label {
        id: body.id,
        schedule: String::new(),
        progress: Arc::clone(&progress),
    };
    let how_far: Option<crate::tasks::HowFar> = match kind {
        Some(crate::remote::Adapter::Archive | crate::remote::Adapter::S3) => {
            Some(Box::new(move || progress.view()))
        }
        _ => None,
    };
    let place = backups.remote.line.place(uuid)?;
    let work = async move {
        let turn = place.turn().await?;
        if server.held().is_some() {
            return Err(Error::Conflict(
                "the server is being moved or restored, so it can't be backed up right now".into(),
            ));
        }
        Ok(match kind {
            None => json!(backups.take_in(&turn, uuid, volume, "manual").await?),
            Some(kind) => json!(
                backups
                    .remote
                    .take_in(&turn, uuid, &volume, kind, &body.ignore, label)
                    .await?
            ),
        })
    };
    if mode.background {
        let task = api.tasks.start_with(uuid, "backup", how_far, work)?;
        return Ok((StatusCode::ACCEPTED, Json(task)).into_response());
    }
    Ok((StatusCode::CREATED, Json(work.await?)).into_response())
}

#[derive(Deserialize, Default)]
struct RestoreBody {
    #[serde(default)]
    truncate_directory: bool,
    #[serde(default)]
    source: Option<crate::remote::Source>,
}

async fn restore_backup(
    State(api): Shared,
    Path((uuid, id)): Path<(Uuid, String)>,
    Query(mode): Query<Mode>,
    body: Option<Json<RestoreBody>>,
) -> Reply<Response> {
    let server = api.manager.get(uuid)?;
    if server.state().is_up() || server.state() == ServerState::Installing {
        return Err(Error::Conflict(
            "stop the server before restoring a backup".into(),
        ));
    }
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let truncate = body.truncate_directory;
    let volume = api.manager.store.volume(uuid);
    let backups = api.backups.clone();
    let manager = Arc::clone(&api.manager);
    if let Some(source) = body.source {
        crate::upload::web(&source.url)?;
        let id =
            Uuid::parse_str(&id).map_err(|_| Error::Invalid(format!("bad backup id {id:?}")))?;
        let free = crate::quota::free(&volume).unwrap_or(u64::MAX);
        if free < source.bytes.saturating_add(crate::quota::KEEP_FREE) {
            return Err(Error::Full(
                "this node's disk has no room for that backup".into(),
            ));
        }
        let work = manager.restoring(uuid, async move {
            backups
                .remote
                .restore_from(&volume, id, &source, truncate)
                .await?;
            Ok(json!({"id": id, "bytes": source.bytes, "sha256": source.sha256}))
        })?;
        return now_or_later(&api, uuid, "restore", &mode, work).await;
    }
    let work = manager.restoring(uuid, async move {
        if backups.remote.find(uuid, &id).is_some() {
            let entry = backups.remote.restore(uuid, &volume, &id, truncate).await?;
            return Ok(json!(entry));
        }
        Ok(json!(backups.restore(uuid, volume, &id).await?))
    })?;
    now_or_later(&api, uuid, "restore", &mode, work).await
}

async fn delete_backup(
    State(api): Shared,
    Path((uuid, id)): Path<(Uuid, String)>,
) -> Reply<StatusCode> {
    api.uploads.cancel(uuid, &id);
    if api.backups.remote.find(uuid, &id).is_some() {
        api.backups.remote.delete(uuid, &id).await?;
    } else {
        api.manager.get(uuid)?;
        api.backups.delete(uuid, &id)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct UploadBody {
    #[serde(default)]
    own: bool,
    #[serde(default)]
    part_size: u64,
    #[serde(default)]
    parts: Vec<crate::upload::Part>,
    #[serde(default)]
    private: Option<bool>,
}

async fn start_upload(
    State(api): Shared,
    Path((uuid, id)): Path<(Uuid, String)>,
    Json(body): Json<UploadBody>,
) -> Reply<(StatusCode, Json<Value>)> {
    use crate::upload::{Fault, MAX_PARTS, Outcome, send_parts, web};
    let entry = api
        .backups
        .remote
        .find(uuid, &id)
        .ok_or_else(|| Error::Invalid(format!("backup {id} not found")))?;
    if body.own {
        if api.backups.remote.targets()?.s3.is_none() {
            return Err(Error::Invalid("no s3 bucket is set up for backups".into()));
        }
        let remote = api.backups.remote.clone();
        let backup = id.clone();
        let shown = api.uploads.start(uuid, &id, entry.bytes, |_| async move {
            Outcome {
                fault: remote.send_own(uuid, &backup).await.err().map(|e| Fault {
                    kind: "own",
                    message: e.to_string(),
                    ..Fault::default()
                }),
                ..Outcome::default()
            }
        });
        return Ok((StatusCode::ACCEPTED, Json(shown)));
    }
    if entry.adapter != crate::remote::Adapter::Archive {
        return Err(Error::Conflict(format!(
            "backup {id} is not kept on this node"
        )));
    }
    if body.part_size < 1024 * 1024 || body.parts.len() > MAX_PARTS {
        return Err(Error::Invalid(format!(
            "send up to {MAX_PARTS} parts of at least 1 MiB"
        )));
    }
    for part in &body.parts {
        web(&part.url)?;
    }
    let shown = api.uploads.start(uuid, &id, entry.bytes, move |meter| {
        send_parts(
            entry.location.into(),
            entry.sha256,
            body.part_size,
            body.parts,
            body.private,
            meter,
        )
    });
    Ok((StatusCode::ACCEPTED, Json(shown)))
}

async fn upload_status(State(api): Shared, Path((uuid, id)): Path<(Uuid, String)>) -> Response {
    match api.uploads.get(uuid, &id) {
        Some(status) => Json(status).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "the node does not know this upload any more"})),
        )
            .into_response(),
    }
}

async fn scheduled_backups(State(api): Shared) -> Reply<Json<Value>> {
    let remote = api.backups.remote.clone();
    let all = blocking(move || Ok(remote.scheduled())).await?;
    Ok(Json(json!(
        all.into_iter()
            .map(|(server, entry)| {
                let mut v = json!(entry);
                v["server"] = json!(server);
                v
            })
            .collect::<Vec<_>>()
    )))
}

async fn test_storage(Json(links): Json<crate::upload::Probe>) -> Reply<Json<Value>> {
    for link in [&links.put, &links.get, &links.delete] {
        crate::upload::web(link)?;
    }
    Ok(Json(crate::upload::probe(links).await))
}

async fn websocket(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    claims: Option<axum::Extension<crate::tokens::Claims>>,
    ws: WebSocketUpgrade,
) -> Reply<Response> {
    api.manager.get(uuid)?;
    let mut claims = claims.map(|axum::Extension(c)| c);
    if let Some(c) = claims.as_mut() {
        if api.ws.is_denied(c.id) {
            return Err(Error::Invalid("this token was revoked".into()));
        }
        if let Some(pushed) = c.user.as_deref().and_then(|u| api.ws.pushed(uuid, u)) {
            c.permissions = pushed;
        }
    }
    if let Some(c) = &claims
        && !c.can("websocket.connect")
    {
        return Err(Error::Invalid("this token can't open the console".into()));
    }
    Ok(ws.on_upgrade(move |socket| console_socket(api, uuid, socket, claims)))
}

async fn ws_deny(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<crate::ws_control::DenyBody>,
) -> Reply<StatusCode> {
    api.manager.get(uuid)?;
    api.ws.deny(uuid, body);
    Ok(StatusCode::NO_CONTENT)
}

async fn ws_permissions(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<crate::ws_control::PermissionsBody>,
) -> Reply<StatusCode> {
    api.manager.get(uuid)?;
    api.ws.push(uuid, body);
    Ok(StatusCode::NO_CONTENT)
}

async fn ws_broadcast(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<crate::ws_control::BroadcastBody>,
) -> Reply<StatusCode> {
    api.manager.get(uuid)?;
    api.ws.broadcast(uuid, body);
    Ok(StatusCode::NO_CONTENT)
}

fn allowed(claims: &Option<crate::tokens::Claims>, permission: &str) -> bool {
    claims.as_ref().is_none_or(|c| c.can(permission))
}

fn visible(claims: &Option<crate::tokens::Claims>, event: &Event) -> bool {
    match event {
        Event::Install(_) => allowed(claims, "admin.websocket.install"),
        _ => true,
    }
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
        Event::Condition(condition) => json!({
            "event": "server status",
            "args": [serde_json::to_string(condition).unwrap_or_default()],
        }),
    }
}

async fn send(socket: &mut WebSocket, value: Value) -> bool {
    socket
        .send(Message::Text(value.to_string().into()))
        .await
        .is_ok()
}

async fn console_socket(
    api: Arc<Api>,
    uuid: Uuid,
    mut socket: WebSocket,
    mut claims: Option<crate::tokens::Claims>,
) {
    let Ok(server) = api.manager.get(uuid) else {
        return;
    };
    let mut events = server.console.subscribe();
    let mut signals = api.ws.subscribe();
    let condition = Event::Condition(Box::new(server.condition()));
    for first in [Event::Status(server.state()), condition] {
        if !send(&mut socket, outbound(&first)).await {
            return;
        }
    }
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Ok(event) => {
                    if visible(&claims, &event) && !send(&mut socket, outbound(&event)).await {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            },
            signal = signals.recv() => match signal {
                Ok(signal) => match crate::ws_control::apply(signal, uuid, &mut claims) {
                    crate::ws_control::Effect::Nothing => {}
                    crate::ws_control::Effect::Send(message) => {
                        if !send(&mut socket, message).await {
                            return;
                        }
                    }
                    crate::ws_control::Effect::Close => {
                        let _ = send(
                            &mut socket,
                            json!({"event": "token revoked", "args": []}),
                        )
                        .await;
                        let _ = socket.send(Message::Close(None)).await;
                        return;
                    }
                },
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let _ = socket.send(Message::Close(None)).await;
                    return;
                }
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
                for reply in handle(&api, uuid, inbound, &claims).await {
                    if !send(&mut socket, reply).await {
                        return;
                    }
                }
            }
        }
    }
}

async fn handle(
    api: &Arc<Api>,
    uuid: Uuid,
    inbound: Inbound,
    claims: &Option<crate::tokens::Claims>,
) -> Vec<Value> {
    let Ok(server) = api.manager.get(uuid) else {
        return Vec::new();
    };
    let denied = || vec![json!({"event": "daemon error", "args": ["permission denied"]})];
    let result = match inbound.event.as_str() {
        "send command" if !allowed(claims, "control.console") => return denied(),
        "send command" => match inbound.args.first() {
            Some(command) => api.manager.send_command(uuid, command).await,
            None => Ok(()),
        },
        "set state" => {
            let action = inbound
                .args
                .first()
                .and_then(|a| serde_json::from_value::<PowerAction>(json!(a)).ok());
            let needed = match action {
                Some(PowerAction::Start) => "control.start",
                Some(PowerAction::Restart) => "control.restart",
                _ => "control.stop",
            };
            if !allowed(claims, needed) {
                return denied();
            }
            match action {
                Some(action) => api.manager.power_soon(uuid, action).await.map(|_| ()),
                None => Err(Error::Invalid("unknown power action".into())),
            }
        }
        "send logs" => {
            return server
                .console
                .dated(100)
                .into_iter()
                .map(|(at, line)| json!({"event": "console output", "args": [line, at]}))
                .collect();
        }
        "send stats" => return vec![outbound(&Event::Stats(server.stats()))],
        _ => return Vec::new(),
    };
    result
        .err()
        .map(|e| json!({"event": "daemon error", "args": [e.to_string()]}))
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_output_needs_its_own_right() {
        let claims = |permissions: &[&str]| {
            Some(crate::tokens::Claims {
                kind: crate::tokens::Kind::Websocket,
                server: Uuid::nil(),
                exp: 0,
                id: Uuid::nil(),
                user: None,
                permissions: permissions.iter().map(|p| p.to_string()).collect(),
                file: None,
                backup: None,
            })
        };
        let install = Event::Install("line".into());
        assert!(!visible(&claims(&["websocket.connect"]), &install));
        assert!(visible(&claims(&["admin.websocket.install"]), &install));
        assert!(visible(&None, &install));
        let console = Event::Console("line".into());
        assert!(visible(&claims(&["websocket.connect"]), &console));
    }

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
        let condition = outbound(&Event::Condition(Box::new(crate::server::Condition {
            status: crate::model::Status::Suspended,
            status_detail: None,
            work: None,
        })));
        assert_eq!(
            condition,
            json!({"event": "server status", "args": ["{\"status\":\"suspended\"}"]})
        );
        let stats = outbound(&Event::Stats(Default::default()));
        let inner: Value = serde_json::from_str(stats["args"][0].as_str().unwrap()).unwrap();
        assert_eq!(inner["memory_bytes"], 0);
    }
}
