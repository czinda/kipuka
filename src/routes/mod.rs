//! HTTP routing for the Kipuka EST server.
//!
//! Builds the main axum [`Router`] with three route groups:
//!
//! 1. **EST endpoints** under `/.well-known/est/` (RFC 5785 + RFC 7030)
//! 2. **Per-label EST endpoints** under `/.well-known/est/{label}/` (RFC 7030 §3.2.2)
//! 3. **Admin API** under `/admin/` with separate authentication
//!
//! Middleware applied at the router level:
//! - Body size limit (`[server].max_body_size`, default 64 KiB)
//! - Request tracing (tracing spans per request)
//! - Audit logging for enrollment and admin operations

pub mod admin;
pub mod cacerts;
pub mod cmp;
pub mod cms_est;
pub mod coap;
pub mod csrattrs;
pub mod est;
pub mod fullcmc;
pub mod renewal_info;
pub mod serverkeygen;
pub mod simpleenroll;
pub mod simplereenroll;
pub mod star;

use std::sync::Arc;

use axum::Router;
use axum::extract::{FromRef, FromRequestParts, Path};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;

use crate::error::KipukaError;
use crate::state::AppState;

/// Build the complete Kipuka HTTP router.
///
/// # Route structure
///
/// ```text
/// /.well-known/est/
///     cacerts          GET   (§4.1)
///     simpleenroll     POST  (§4.2)
///     simplereenroll   POST  (§4.2.2)
///     fullcmc          POST  (§4.3)
///     serverkeygen     POST  (§4.4)
///     csrattrs         GET   (§4.5)
///
/// /.well-known/est/{label}/
///     (same endpoints as above, with per-label CA routing)
///
/// /admin/
///     health           GET
///     health/db        GET
///     health/hsm       GET
///     health/ca        GET
///     cas              GET
///     cas/{id}         GET
///     cas/{id}/health  GET
///     otp/generate     POST
///     otp              GET
///     otp/{id}         DELETE
///     certs            GET
///     certs/{serial}   GET
///     certs/{serial}/revoke POST
///
/// /.well-known/est/star/
///     POST                  Create STAR order (RFC 8739)
///     {order_id}       GET  Fetch current certificate
///     {order_id}       DELETE Cancel STAR order
///     {order_id}/history GET List certificate series
/// ```
pub fn build_router(state: Arc<AppState>) -> Router {
    let max_body = state.config.server.max_body_size;

    // EST routes for the default label.
    let est_routes = est::est_router();

    // Per-label EST routes: /.well-known/est/{label}/
    let labeled_est_routes = Router::new().nest("/{label}", est::est_router());

    // Admin routes with separate authentication.
    let admin_routes = if state
        .config
        .admin
        .as_ref()
        .is_some_and(|c| c.enabled && c.listen_addr.is_none())
    {
        admin::admin_router()
    } else {
        Router::new()
    };

    Router::new()
        .nest("/.well-known/est", est_routes)
        .nest("/.well-known/est", labeled_est_routes)
        .nest("/admin", admin_routes)
        // CMS-wrapped EST routes (RFC 8295) — disabled pending synta-cmc API update

        // STAR certificate routes (RFC 8739).
        .nest("/.well-known/est/star", star::star_router())
        // Renewal info (draft-ietf-lamps-est-renewal-info).
        // Intentionally label-independent: the cert_id (AKI + serial) uniquely
        // identifies a certificate regardless of which EST label was used for
        // enrollment.  Per-label renewal-info can be added later if needed.
        .route(
            "/.well-known/est/renewal-info/{cert_id}",
            get(renewal_info::get_renewal_info),
        )
        // CMP v3 endpoint (RFC 9810).
        .route("/.well-known/cmp", post(cmp::post_cmp))
        // Web dashboard (static files).
        .route("/", get(|| async { Redirect::permanent("/dashboard/") }))
        .nest_service(
            "/dashboard",
            ServeDir::new("/var/www/kipuka/web").append_index_html_on_directories(true),
        )
        .layer(axum::middleware::from_fn(crate::auth::gssapi::response_token))
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(|req: &axum::http::Request<_>| {
                    tracing::info_span!(
                        "http_request",
                        method = %req.method(),
                        path = %req.uri().path(),
                        version = ?req.version(),
                    )
                }),
        )
        .with_state(state)
}

/// Refuse an enrollment operation that its `[est]` switch turns off.
///
/// Called after admission, so the refusal is audited (FAU_GEN.1) with the
/// authenticated identity.  It is a policy refusal, hence 403 rather than 400.
async fn require_operation_enabled(
    state: &AppState,
    enabled: bool,
    operation: &str,
    denied_event: &str,
    ca_id: &str,
    identity: &str,
) -> Result<(), KipukaError> {
    if enabled {
        return Ok(());
    }
    let reason = format!("{operation} is not enabled on this server");
    tracing::warn!(%ca_id, %identity, %reason, "enrollment refused");
    state
        .record_audit_event_with_actor(
            denied_event,
            identity,
            &format!("ca_id={ca_id}, identity={identity}, reason={reason}"),
        )
        .await;
    Err(KipukaError::Forbidden(reason))
}

// ── Label extractor ──────────────────────────────────────────────────────────

/// Resolved EST label configuration for the current request.
///
/// Analogous to Akamu's `CaId` extractor — resolves the `{label}` path
/// segment to the corresponding `EstLabelConfig` entry, falling back
/// to the default label when no path segment is present.
///
/// # Usage
///
/// ```rust,ignore
/// async fn handler(label: LabelExtractor, ...) -> impl IntoResponse {
///     let ca_id = label.ca_id();
///     // ...
/// }
/// ```
#[derive(Debug, Clone)]
pub struct LabelExtractor {
    /// The resolved label name (empty string for the default label).
    pub label: String,
    /// The CA identifier to use for this label.
    pub ca_id: String,
    /// Whether the CSR must carry a SAN (`[est].require_san = true`).  Server
    /// wide, so it is set on every label including the default one.
    pub require_san: bool,
    /// Whether CN matching is required for this label (FDP_ACF.1).
    pub require_cn_match: bool,
    /// Whether the authenticated identity must appear in the CSR SAN (FDP_ACF.1).
    pub require_san_match: bool,
    /// Name-authorization allowlist: permitted dNSName patterns (RFC 6125).
    pub permitted_dns_names: Vec<String>,
    /// Name-authorization allowlist: permitted iPAddress SANs (textual form).
    pub permitted_ip_addresses: Vec<String>,
    /// Name-authorization allowlist: permitted rfc822Name patterns.
    pub permitted_emails: Vec<String>,
    /// Per-label CSR attribute OIDs (overrides global when non-empty).
    pub csr_attributes: Vec<String>,
    /// Per-label CSR template (RFC 9908); `None` means no template.
    pub csr_template: Option<crate::config::CsrTemplate>,
    /// Per-label maximum validity; see [`Self::enrollment_profile`].
    pub max_validity_days: Option<u32>,
    /// Per-label disconnected mode override.
    pub disconnected: Option<bool>,
}

impl LabelExtractor {
    /// The effective CA identifier for this label.
    pub fn ca_id(&self) -> &str {
        &self.ca_id
    }

    /// Borrow this label's enrollment-authorization policy (FDP_ACF.1).
    ///
    /// Single source of truth for every enrollment entry point — the direct
    /// `/simpleenroll` path and the CMS-EST wrappers all build the policy this
    /// way, so identity binding and name authorization stay consistent across
    /// transports.
    pub fn enroll_policy(&self) -> crate::auth::enroll_authz::EnrollAuthzPolicy<'_> {
        crate::auth::enroll_authz::EnrollAuthzPolicy {
            require_san: self.require_san,
            require_cn_match: self.require_cn_match,
            require_san_match: self.require_san_match,
            permitted_dns_names: &self.permitted_dns_names,
            permitted_ip_addresses: &self.permitted_ip_addresses,
            permitted_emails: &self.permitted_emails,
        }
    }

    /// The issuance profile for this label on `ca`.
    ///
    /// The validity is the smallest of the label's `max_validity_days`, the
    /// CA's `validity_days` and the CA/Browser Forum cap, so a label can
    /// shorten what its CA allows but never extend it.  Every transport builds
    /// its profile here.
    pub fn enrollment_profile(
        &self,
        ca: &crate::state::CaState,
    ) -> crate::ca::issue::EnrollmentProfile {
        crate::ca::issue::EnrollmentProfile {
            max_validity_days: self
                .max_validity_days
                .unwrap_or(u32::MAX)
                .min(ca.validity_days)
                .min(crate::ca::issue::cab_forum_max_validity_days()),
            ..Default::default()
        }
    }

    /// Resolve a label name into its effective enrollment configuration.
    ///
    /// This is the transport-agnostic core shared by the axum
    /// [`FromRequestParts`] extractor (HTTP/CMS-EST) and the CoAP bridge
    /// ([`crate::routes::coap`]).  Centralising it here means the per-label
    /// FDP_ACF.1 policy — identity binding and the name allowlist — resolves
    /// identically no matter which transport carried the request, closing the
    /// gap where EST-coaps issued certificates without applying any label
    /// policy at all.
    ///
    /// `label_name` is `None`/`Some("")` for the default (unlabeled) endpoint,
    /// which carries no per-label authorization policy and issues from the
    /// default CA.  The server-wide `[est].require_san` applies to it too.
    ///
    /// # Errors
    ///
    /// - [`KipukaError::NotFound`] when a non-empty label is not configured.
    /// - [`KipukaError::Config`] when a configured label points at a CA that
    ///   does not exist.
    pub fn resolve(app: &AppState, label_name: Option<&str>) -> Result<Self, KipukaError> {
        let est_config = &app.config.est;
        let require_san = est_config.require_san == Some(true);

        match label_name {
            Some(name) if !name.is_empty() => {
                // Look up the label in the configured labels.
                let label_config = est_config
                    .labels
                    .iter()
                    .find(|l| l.name == name)
                    .ok_or_else(|| {
                        tracing::debug!(label = %name, "unknown EST label");
                        KipukaError::NotFound
                    })?;

                // Resolve the CA ID: label-specific or default.
                let ca_id = if label_config.ca_pool.is_empty() {
                    label_config
                        .ca_id
                        .clone()
                        .unwrap_or_else(|| (*app.default_ca_id).clone())
                } else {
                    app.ha_manager
                        .as_ref()
                        .and_then(|manager| manager.pool().select_allowed(&label_config.ca_pool))
                        .map(|ca| ca.id.0)
                        .ok_or_else(|| {
                            KipukaError::ServiceUnavailable("no healthy CA in label pool".into())
                        })?
                };

                // Verify the CA exists.
                if app.get_ca(&ca_id).is_none() {
                    tracing::error!(
                        label = %name,
                        ca_id = %ca_id,
                        "label references unknown CA"
                    );
                    return Err(KipukaError::Config(format!(
                        "label {name:?} references unknown CA {ca_id:?}"
                    )));
                }

                Ok(LabelExtractor {
                    label: name.to_string(),
                    ca_id,
                    require_san,
                    require_cn_match: label_config.require_cn_match,
                    require_san_match: label_config.require_san_match,
                    permitted_dns_names: label_config.permitted_dns_names.clone(),
                    permitted_ip_addresses: label_config.permitted_ip_addresses.clone(),
                    permitted_emails: label_config.permitted_emails.clone(),
                    csr_attributes: label_config.csr_attributes.clone(),
                    csr_template: label_config.csr_template.clone(),
                    max_validity_days: label_config.max_validity_days,
                    disconnected: label_config.disconnected,
                })
            }
            _ => {
                // Default label — use the default CA.  No per-label policy;
                // only the server-wide `require_san`.
                Ok(LabelExtractor {
                    label: String::new(),
                    ca_id: (*app.default_ca_id).clone(),
                    require_san,
                    require_cn_match: false,
                    require_san_match: false,
                    permitted_dns_names: Vec::new(),
                    permitted_ip_addresses: Vec::new(),
                    permitted_emails: Vec::new(),
                    csr_attributes: est_config.csr_attributes.clone(),
                    csr_template: est_config.csr_template.clone(),
                    max_validity_days: None,
                    disconnected: None,
                })
            }
        }
    }
}

impl<S> FromRequestParts<S> for LabelExtractor
where
    S: Send + Sync,
    Arc<AppState>: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        if let Some(label) = parts.extensions.get::<LabelExtractor>() {
            return Ok(label.clone());
        }
        let app = Arc::<AppState>::from_ref(state);

        // Try to extract the {label} path parameter.
        let label_name: Option<String> =
            Path::<std::collections::HashMap<String, String>>::from_request_parts(parts, state)
                .await
                .ok()
                .and_then(|Path(params)| params.get("label").cloned());

        // Delegate to the transport-agnostic resolver so HTTP and CoAP share
        // one label-resolution path (and thus one FDP_ACF.1 policy source).
        let label =
            Self::resolve(&app, label_name.as_deref()).map_err(IntoResponse::into_response)?;
        parts.extensions.insert(label.clone());
        Ok(label)
    }
}

/// Dedicated management listener: excludes all EST enrollment routes.
pub fn build_admin_router(state: Arc<AppState>) -> Router {
    Router::new()
        .nest("/admin", admin::admin_router())
        .layer(RequestBodyLimitLayer::new(
            state.config.server.max_body_size,
        ))
        .with_state(state)
}
