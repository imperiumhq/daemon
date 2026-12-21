use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::Error;
use crate::api::{Api, Reply, Shared, volume};
use crate::tokens::{Claims, Kind, MAX_TTL};

#[derive(Deserialize)]
pub struct MintBody {
    kind: Kind,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    backup: Option<String>,
    #[serde(default)]
    ttl: Option<u64>,
}

pub async fn mint(
    State(api): Shared,
    Path(uuid): Path<Uuid>,
    Json(body): Json<MintBody>,
) -> Reply<Json<Value>> {
    api.manager.get(uuid)?;
    let ttl = body.ttl.unwrap_or(match body.kind {
        Kind::Websocket => 600,
        _ => 900,
    });
    if ttl == 0 || ttl > MAX_TTL {
        return Err(Error::Invalid(format!(
            "ttl must be 1 to {MAX_TTL} seconds"
        )));
    }
    match body.kind {
        Kind::Download if body.file.is_none() => {
            return Err(Error::Invalid("a download token needs a file".into()));
        }
        Kind::BackupDownload if body.backup.is_none() => {
            return Err(Error::Invalid(
                "a backup download token needs a backup".into(),
            ));
        }
        Kind::Transfer => {
            return Err(Error::Invalid(
                "transfer tokens come from the receiving node's /api/transfers/token".into(),
            ));
        }
        _ => {}
    }
    let claims = Claims {
        kind: body.kind,
        server: uuid,
        exp: crate::crash::now() + ttl,
        id: Uuid::new_v4(),
        user: body.user,
        permissions: body.permissions,
        file: body.file,
        backup: body.backup,
    };
    let token = api.signer.sign(&claims)?;
    let path = match claims.kind {
        Kind::Websocket => format!("/api/servers/{uuid}/ws?token={token}"),
        Kind::Download => format!("/download/file?token={token}"),
        Kind::BackupDownload => format!("/download/backup?token={token}"),
        Kind::Upload => format!("/upload/file?token={token}"),
        Kind::Transfer => format!("/api/transfers?token={token}"),
    };
    Ok(Json(
        json!({"token": token, "path": path, "expires_at": claims.exp}),
    ))
}

#[derive(Deserialize)]
pub struct TokenQuery {
    token: String,
    #[serde(default)]
    directory: Option<String>,
}

fn claims(api: &Api, token: &str, kind: Kind, single_use: bool) -> Reply<Claims> {
    let now = crate::crash::now();
    let claims = api.signer.verify(token, now)?;
    if claims.kind != kind {
        return Err(Error::Invalid("that token is for something else".into()));
    }
    api.manager.get(claims.server)?;
    if single_use {
        api.signer.spend(&claims, now)?;
    }
    Ok(claims)
}

async fn stream(path: std::path::PathBuf, name: &str) -> Reply<Response> {
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| Error::Invalid(format!("{name} does not exist")))?;
    let meta = file.metadata().await?;
    if !meta.is_file() {
        return Err(Error::Invalid(format!("{name} isn't a file")));
    }
    let safe: String = name
        .chars()
        .map(|c| {
            if c == '"' || c == '\\' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, meta.len().to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{safe}\""),
            ),
        ],
        Body::from_stream(tokio_util::io::ReaderStream::new(file)),
    )
        .into_response())
}

pub async fn download_file(
    State(api): State<Arc<Api>>,
    Query(q): Query<TokenQuery>,
) -> Reply<Response> {
    let claims = claims(&api, &q.token, Kind::Download, true)?;
    let file = claims.file.clone().unwrap_or_default();
    let files = volume(&api, claims.server)?;
    let path = files.real(&file)?;
    let real = std::fs::canonicalize(&path)
        .map_err(|_| Error::Invalid(format!("{file} does not exist")))?;
    if !real.starts_with(files.root()) {
        return Err(Error::Invalid(format!(
            "{file} is outside the server's files"
        )));
    }
    let name = real
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "download".into());
    stream(real, &name).await
}

pub async fn download_backup(
    State(api): State<Arc<Api>>,
    Query(q): Query<TokenQuery>,
) -> Reply<Response> {
    let claims = claims(&api, &q.token, Kind::BackupDownload, true)?;
    let id = claims.backup.clone().unwrap_or_default();
    let path = api
        .backups
        .archive(claims.server, &id)
        .or_else(|| api.backups.remote.archive_file(claims.server, &id))
        .ok_or_else(|| Error::Invalid(format!("backup {id} can't be downloaded from here")))?;
    let ext = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .and_then(|n| n.split_once('.').map(|(_, e)| e.to_string()))
        .unwrap_or_else(|| "tar.gz".into());
    stream(path, &format!("backup-{id}.{ext}")).await
}

pub async fn upload(
    State(api): State<Arc<Api>>,
    Query(q): Query<TokenQuery>,
    mut form: Multipart,
) -> Reply<(StatusCode, Json<Value>)> {
    let claims = claims(&api, &q.token, Kind::Upload, false)?;
    let files = volume(&api, claims.server)?;
    if files.suspended() {
        return Err(Error::Conflict("this server is suspended".into()));
    }
    files.writable()?;
    let directory = q.directory.unwrap_or_else(|| "/".into());
    let mut saved = Vec::new();
    while let Some(mut field) = form
        .next_field()
        .await
        .map_err(|e| Error::Invalid(format!("bad upload: {e}")))?
    {
        let Some(name) = field.file_name().map(str::to_string) else {
            continue;
        };
        let name = name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_string();
        if name.is_empty() || name == "." || name == ".." {
            return Err(Error::Invalid("bad file name".into()));
        }
        let shown = format!("{}/{name}", directory.trim_end_matches('/'));
        let target = files.real_new(&shown)?;
        if let Some(parent) = target.parent() {
            files.make_dirs(parent)?;
        }
        let partial = target.with_file_name(format!(".{name}.upload"));
        let mut out = tokio::fs::File::from_std(crate::fileops::fresh(&partial)?);
        let mut bytes = 0u64;
        let copied: Reply<()> = async {
            while let Some(chunk) = field
                .chunk()
                .await
                .map_err(|e| Error::Invalid(format!("upload stopped: {e}")))?
            {
                files.grow(chunk.len() as u64)?;
                bytes += chunk.len() as u64;
                out.write_all(&chunk).await?;
            }
            out.flush().await?;
            Ok(())
        }
        .await;
        if let Err(e) = copied {
            let _ = tokio::fs::remove_file(&partial).await;
            files.shrink(bytes);
            return Err(e);
        }
        let replaced = std::fs::symlink_metadata(&target)
            .map(|m| m.len())
            .unwrap_or(0);
        tokio::fs::rename(&partial, &target).await?;
        files.shrink(replaced);
        files.hand_over(&target);
        saved.push(json!({"path": files.inside(&target), "bytes": bytes}));
    }
    Ok((StatusCode::CREATED, Json(json!(saved))))
}
