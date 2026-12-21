use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde_json::{json, Value};

use crate::domain::ActorContext;
use crate::security::{ActorRole, OidcError, OidcVerifier};

pub type ApiErrorResponse = (StatusCode, Json<Value>);

/// Extrait et vérifie l'identité et le rôle (`human` vs `agent`) de la requête HTTP/MCP (D010).
/// - Lorsque OIDC est actif : valide cryptographiquement le jeton Bearer JWT via JWKS.
/// - Lorsque OIDC est inactif (mode local) : moindre privilège strict (`agent` par défaut).
pub async fn extract_actor(
    headers: &HeaderMap,
    verifier: &OidcVerifier,
) -> Result<ActorContext, ApiErrorResponse> {
    if verifier.is_enabled() {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim();
        let Some((scheme, raw_token)) = auth.split_once(char::is_whitespace) else {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "unauthorized",
                    "message": "jeton Bearer OIDC requis lorsque TRIMTAB_OIDC_ISSUER est actif"
                })),
            ));
        };
        let token = raw_token.trim();
        if !scheme.eq_ignore_ascii_case("bearer")
            || token.is_empty()
            || token.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "unauthorized",
                    "message": "jeton Bearer OIDC malformé ou vide"
                })),
            ));
        }

        let verified = verifier
            .verify_bearer_token(token)
            .await
            .map_err(oidc_error_to_response)?;

        let header_session = headers
            .get("x-trimtab-session")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let (session_id, session_locked) = match verified.session_id {
            Some(sid) => {
                let scoped = match verified.subject.as_deref() {
                    Some(sub) => format!("{sub}:{sid}"),
                    None => sid,
                };
                (Some(scoped), true)
            }
            None => (None, false),
        };

        let actor = ActorContext {
            actor: verified.actor,
            role: verified.role,
            session_id,
            subject: verified.subject,
            session_locked,
            groups: verified.groups,
        };
        return Ok(actor.with_caller_session(header_session.as_deref()));
    }

    let actor = headers
        .get("x-trimtab-actor")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("agent-local")
        .to_string();

    let role = headers
        .get("x-trimtab-role")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(ActorRole::from_str_slug)
        .unwrap_or(ActorRole::Agent);

    let session_id = headers
        .get("x-trimtab-session")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(ActorContext {
        actor,
        role,
        session_id,
        subject: None,
        session_locked: false,
        groups: Vec::new(),
    })
}

/// Garde-fou strict D027 : interdit toute mutation au rôle lecture seule `viewer`.
pub fn require_write_role(actor: &ActorContext, action: &str) -> Result<(), ApiErrorResponse> {
    if actor.role.can_write() {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden",
                "message": format!(
                    "action '{action}' refusée pour le rôle 'viewer' (lecture seule stricte, D027)"
                )
            })),
        ))
    }
}

/// Garde-fou strict D010 : seules les identités de rôle `human` peuvent exécuter
/// les opérations réservées aux humains (ex. résolution d'attentes).
pub fn require_human_admin(actor: &ActorContext) -> Result<(), ApiErrorResponse> {
    if actor.role.can_modify_config() {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden",
                "message": "action d'administration réservée au rôle 'human' (D010)"
            })),
        ))
    }
}

/// Garde-fou unifié d'administration d'instance : exige `human` ET l'appartenance au groupe
/// `TRIMTAB_ADMIN_GROUP` lorsque OIDC est actif (en mode local sans OIDC, tout `human` est admin).
pub fn require_instance_admin(
    state: &crate::api::AppState,
    actor: &ActorContext,
) -> Result<(), ApiErrorResponse> {
    if state.licensing.is_admin(actor) {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "forbidden",
                "message": format!(
                    "action d'administration réservée au groupe administrateur '{}' (rôle 'human' requis, D010)",
                    state.licensing.admin_group()
                )
            })),
        ))
    }
}

fn oidc_error_to_response(err: OidcError) -> ApiErrorResponse {
    let (status, code) = match err {
        OidcError::Http(_) | OidcError::InvalidJwks(_) => {
            (StatusCode::SERVICE_UNAVAILABLE, "oidc_provider_unavailable")
        }
        OidcError::UnsupportedAlgorithm => (StatusCode::UNAUTHORIZED, "oidc_unsupported_algorithm"),
        OidcError::KeyNotFound => (StatusCode::UNAUTHORIZED, "oidc_key_not_found"),
        OidcError::MissingRole => (StatusCode::FORBIDDEN, "oidc_role_required"),
        _ => (StatusCode::UNAUTHORIZED, "oidc_invalid_token"),
    };
    (
        status,
        Json(json!({
            "error": code,
            "message": err.to_string()
        })),
    )
}
