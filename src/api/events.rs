//! Flux temps réel natif Server-Sent Events (SSE) multi-projets (V1.4.1, EROM / D015).
//!
//! - Bus léger `tokio::sync::broadcast<LiveEvent>` partagé dans `AppState`.
//! - Route `GET /v1/projects/{project_id}/events` avec heartbeat keep-alive 25 s,
//!   compatible mode local et OIDC (en-tête `Authorization: Bearer` ou query `?access_token=`).
//! - Zéro polling serveur, zéro dépendance lourde, zéro `unsafe`.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::Json;
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{broadcast, mpsc};

use crate::api::auth::{extract_actor, ApiErrorResponse};
use crate::api::AppState;

/// Capacité bornée du bus `broadcast` en mémoire (EROM / D015).
pub const LIVE_BUS_CAPACITY: usize = 256;

/// Capacité bornée du canal par client SSE connecté.
const CLIENT_CHANNEL_CAPACITY: usize = 64;

/// Heartbeat SSE anti-timeout reverse-proxy (Traefik, Nginx, Dokploy).
const SSE_KEEP_ALIVE_SECS: u64 = 25;

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Événement temps réel diffusé aux clients UI/SSE après chaque mutation persistée.
#[derive(Debug, Clone, Serialize)]
pub struct LiveEvent {
    pub seq: u64,
    pub project_id: String,
    pub kind: &'static str,
    pub action: String,
    pub entity_id: Option<String>,
    pub actor: String,
    pub ts_ms: u64,
    /// Charge utile facultative (V1.9.0 : avancement d'une réindexation), pour que l'UI se mette
    /// à jour sans recharger toutes ses données.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl LiveEvent {
    pub fn new(
        project_id: impl Into<String>,
        kind: &'static str,
        action: impl Into<String>,
        entity_id: Option<&str>,
        actor: &str,
    ) -> Self {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self {
            seq: EVENT_SEQ.fetch_add(1, Ordering::Relaxed),
            project_id: project_id.into(),
            kind,
            action: action.into(),
            entity_id: entity_id.map(str::to_string),
            actor: actor.to_string(),
            ts_ms,
            data: None,
        }
    }

    /// Ajoute une charge utile à l'événement.
    #[must_use]
    pub fn with_data(mut self, data: serde_json::Value) -> Self {
        self.data = Some(data);
        self
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct SseEventsQuery {
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
}

struct MpscSseStream {
    rx: mpsc::Receiver<Result<Event, Infallible>>,
}

impl Stream for MpscSseStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

/// `GET /v1/projects/{project_id}/events` : flux SSE temps réel scopé par projet (`*` inclus).
pub async fn project_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(query): Query<SseEventsQuery>,
) -> Result<impl IntoResponse, ApiErrorResponse> {
    // Authentification compatible OIDC (en-tête Bearer ou ?access_token= pour EventSource navigateur)
    // et mode local (sans OIDC).
    let effective_headers = build_sse_auth_headers(&headers, state.oidc.is_enabled(), &query)?;
    let _actor = extract_actor(&effective_headers, &state.oidc).await?;

    if state.packs.get(&project_id).is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("projet introuvable : '{project_id}'")
            })),
        ));
    }

    let mut bus_rx = state.events.subscribe();
    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(CLIENT_CHANNEL_CAPACITY);
    let target_project = project_id.clone();

    tokio::spawn(async move {
        let connected_payload = json!({
            "connected": true,
            "project_id": target_project,
            "seq": EVENT_SEQ.load(Ordering::Relaxed).saturating_sub(1),
        })
        .to_string();
        if tx
            .send(Ok(Event::default()
                .event("connected")
                .data(connected_payload)))
            .await
            .is_err()
        {
            return;
        }

        loop {
            tokio::select! {
                () = tx.closed() => break,
                recv = bus_rx.recv() => {
                    match recv {
                        Ok(ev) => {
                            if ev.project_id != target_project && ev.project_id != "*" {
                                continue;
                            }
                            let Ok(data) = serde_json::to_string(&ev) else {
                                continue;
                            };
                            let sse_ev = Event::default()
                                .id(ev.seq.to_string())
                                .event("mutation")
                                .data(data);
                            if tx.send(Ok(sse_ev)).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            let resync = json!({
                                "project_id": target_project,
                                "kind": "resync",
                                "skipped": skipped
                            })
                            .to_string();
                            let sse_ev = Event::default().event("resync").data(resync);
                            if tx.send(Ok(sse_ev)).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let sse = Sse::new(MpscSseStream { rx }).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(SSE_KEEP_ALIVE_SECS))
            .text("ping"),
    );

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    resp_headers.insert("x-accel-buffering", HeaderValue::from_static("no"));

    Ok((resp_headers, sse))
}

fn build_sse_auth_headers(
    headers: &HeaderMap,
    oidc_enabled: bool,
    query: &SseEventsQuery,
) -> Result<HeaderMap, ApiErrorResponse> {
    if !oidc_enabled || headers.contains_key(header::AUTHORIZATION) {
        return Ok(headers.clone());
    }
    let candidate = query
        .access_token
        .as_deref()
        .or(query.token.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(token) = candidate else {
        return Ok(headers.clone());
    };

    if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "unauthorized",
                "message": "jeton OIDC SSE malformé"
            })),
        ));
    }

    let mut merged = headers.clone();
    let bearer = format!("Bearer {token}");
    let val = HeaderValue::from_str(&bearer).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "unauthorized",
                "message": "en-tête Bearer OIDC SSE invalide"
            })),
        )
    })?;
    merged.insert(header::AUTHORIZATION, val);
    Ok(merged)
}
