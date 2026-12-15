//! Flux temps réel natif Server-Sent Events (SSE) multi-projets (V1.4.1, EROM / D015).
//!
//! - Bus léger `tokio::sync::broadcast<LiveEvent>` partagé dans `AppState`.
//! - Route `GET /v1/projects/{project_id}/events` avec heartbeat keep-alive 25 s,
//!   compatible mode local et OIDC (en-tête `Authorization: Bearer` ou query `?access_token=`).
//! - Zéro polling serveur, zéro dépendance lourde, zéro `unsafe`.

use std::collections::HashMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

/// Durée de vie maximale d'un ticket SSE à usage unique (anti-fuite JWT en URL, CWE-598).
const SSE_TICKET_TTL: Duration = Duration::from_secs(30);

/// Nombre maximal de tickets SSE en attente en mémoire (EROM / D015).
const MAX_SSE_TICKETS: usize = 256;

/// Durée maximale par défaut d'un flux SSE OIDC lorsque `exp` n'est pas connu.
const DEFAULT_OIDC_SSE_MAX_LIFETIME: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
struct SseTicket {
    project_id: String,
    issued_at: Instant,
    stream_deadline: Option<Instant>,
}

/// Magasin en mémoire de tickets SSE éphémères à usage unique (256 bits CSPRNG).
#[derive(Clone, Default)]
pub struct SseTicketStore {
    inner: Arc<Mutex<HashMap<String, SseTicket>>>,
}

impl SseTicketStore {
    pub fn issue(
        &self,
        project_id: &str,
        stream_deadline: Option<Instant>,
    ) -> Result<String, ApiErrorResponse> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": "internal_error",
                    "message": "échec de génération aléatoire du ticket SSE"
                })),
            )
        })?;
        let token = hex::encode(raw);
        let now = Instant::now();
        let mut guard = self.inner.lock().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": "internal_error",
                    "message": "verrou de tickets SSE indisponible"
                })),
            )
        })?;
        guard.retain(|_, t| t.issued_at.elapsed() < SSE_TICKET_TTL);
        if guard.len() >= MAX_SSE_TICKETS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, t)| t.issued_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            token.clone(),
            SseTicket {
                project_id: project_id.to_string(),
                issued_at: now,
                stream_deadline,
            },
        );
        Ok(token)
    }

    fn consume(&self, ticket: &str, project_id: &str) -> Option<Option<Instant>> {
        let mut guard = self.inner.lock().ok()?;
        guard.retain(|_, t| t.issued_at.elapsed() < SSE_TICKET_TTL);
        let entry = guard.remove(ticket)?;
        if entry.project_id != project_id || entry.issued_at.elapsed() >= SSE_TICKET_TTL {
            return None;
        }
        Some(entry.stream_deadline)
    }
}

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
    pub ticket: Option<String>,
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

/// `POST /v1/projects/{project_id}/events/ticket` : délivre un ticket SSE éphémère à usage unique
/// (30 s) afin d'ouvrir `EventSource` sans jamais exposer le JWT OIDC dans l'URL (CWE-598).
pub async fn issue_sse_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiErrorResponse> {
    let _actor = extract_actor(&headers, &state.oidc).await?;
    if state.packs.get(&project_id).is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": format!("projet introuvable : '{project_id}'")
            })),
        ));
    }
    let stream_deadline = if state.oidc.is_enabled() {
        Some(resolve_oidc_stream_deadline(&headers, &state.oidc).await)
    } else {
        None
    };
    let ticket = state.sse_tickets.issue(&project_id, stream_deadline)?;
    Ok(Json(json!({
        "ticket": ticket,
        "expires_in_seconds": SSE_TICKET_TTL.as_secs(),
        "project_id": project_id
    })))
}

async fn resolve_oidc_stream_deadline(
    headers: &HeaderMap,
    verifier: &crate::security::OidcVerifier,
) -> Instant {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.trim().split_once(char::is_whitespace))
        .map(|(_, t)| t.trim())
        .filter(|t| !t.is_empty());
    if let Some(tok) = token {
        if let Ok(id) = verifier.verify_bearer_token(tok).await {
            if let Some(exp) = id.expires_at {
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let remaining = exp.saturating_sub(now_secs).clamp(5, 86_400);
                return Instant::now() + Duration::from_secs(remaining);
            }
        }
    }
    Instant::now() + DEFAULT_OIDC_SSE_MAX_LIFETIME
}

/// `GET /v1/projects/{project_id}/events` : flux SSE temps réel scopé par projet (`*` inclus).
pub async fn project_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Query(query): Query<SseEventsQuery>,
) -> Result<impl IntoResponse, ApiErrorResponse> {
    if state.oidc.is_enabled()
        && (query
            .access_token
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
            || query
                .token
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty()))
    {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "unauthorized",
                "message": "jeton OIDC en paramètre d'URL interdit (CWE-598) : utilisez un ticket SSE éphémère (POST /events/ticket) ou l'en-tête Authorization: Bearer"
            })),
        ));
    }

    let stream_deadline = if let Some(ticket) = query
        .ticket
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        state
            .sse_tickets
            .consume(ticket, &project_id)
            .ok_or_else(|| {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": "unauthorized",
                        "message": "ticket SSE invalide, expiré ou déjà consommé"
                    })),
                )
            })?
    } else {
        let _actor = extract_actor(&headers, &state.oidc).await?;
        if state.oidc.is_enabled() {
            Some(resolve_oidc_stream_deadline(&headers, &state.oidc).await)
        } else {
            None
        }
    };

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

        let expiry_sleep = async {
            match stream_deadline {
                Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(expiry_sleep);

        loop {
            tokio::select! {
                () = tx.closed() => break,
                () = &mut expiry_sleep => break,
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
