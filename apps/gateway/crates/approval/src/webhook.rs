//! Optional outbound webhook notifications for manual approval lifecycle events.
//!
//! When [`URL_SETTING`] (`GATEWAY_APPROVAL_WEBHOOK_URL`) is configured, the
//! gateway delivers non-blocking `POST` notifications whenever a request is
//! held for manual approval (`approval.pending`) and whenever that hold ends
//! (`approval.resolved`). Decisions continue to flow through the existing
//! authenticated API (`PATCH /v2/approvals/{id}` with an `approve`-scoped key).
//!
//! Security boundaries:
//! - Payloads carry the same sanitized fields as `GET /v2/approvals` — never
//!   request headers, raw request bodies, or credentials.
//! - Redirects are disabled so signed headers and payloads cannot be bounced
//!   to another host.
//! - Delivery failures are logged and never block or fail-open a held request.

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use ring::hmac;
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::{format_unix_ts, unix_now, PendingApproval};

/// Target URL (`http://` or `https://`) for approval lifecycle webhooks.
pub const URL_SETTING: &str = "GATEWAY_APPROVAL_WEBHOOK_URL";
/// Optional HMAC-SHA256 signing secret (at least [`MIN_SECRET_LENGTH`] chars).
pub const SECRET_SETTING: &str = "GATEWAY_APPROVAL_WEBHOOK_SECRET";
/// Optional per-delivery HTTP timeout in seconds (`1..=30`, default `5`).
pub const TIMEOUT_SETTING: &str = "GATEWAY_APPROVAL_WEBHOOK_TIMEOUT_SECS";
/// Optional PEM CA certificate bundle for private/internal HTTPS endpoints.
pub const CA_CERT_SETTING: &str = "GATEWAY_APPROVAL_WEBHOOK_CA_CERT";

pub const DEFAULT_TIMEOUT_SECS: u64 = 5;
pub const MIN_TIMEOUT_SECS: u64 = 1;
pub const MAX_TIMEOUT_SECS: u64 = 30;
pub const MIN_SECRET_LENGTH: usize = 32;

const MAX_IN_FLIGHT: usize = 32;
const DETAILS_MAX: usize = 50;
const DETAIL_LABEL_MAX: usize = 120;
const DETAIL_TEXT_MAX: usize = 3000;

/// How a held approval ended, as reported in `approval.resolved`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedOutcome {
    Approved,
    Denied,
    Expired,
    Withdrawn,
    ShuttingDown,
    Cancelled,
}

impl ResolvedOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Withdrawn => "withdrawn",
            Self::ShuttingDown => "shutting_down",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Validated startup configuration for outbound approval webhooks.
#[derive(Clone, PartialEq, Eq)]
pub struct WebhookConfig {
    pub url: String,
    pub host_label: String,
    pub secret: Option<String>,
    pub timeout: Duration,
    pub ca_cert_path: Option<PathBuf>,
}

impl fmt::Debug for WebhookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookConfig")
            .field("host_label", &self.host_label)
            .field("signed", &self.secret.is_some())
            .field("timeout", &self.timeout)
            .field("ca_cert_path", &self.ca_cert_path)
            .finish()
    }
}

impl WebhookConfig {
    /// Parse webhook settings from process environment variables.
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_env_values(
            std::env::var(URL_SETTING).ok().as_deref(),
            std::env::var(SECRET_SETTING).ok().as_deref(),
            std::env::var(TIMEOUT_SETTING).ok().as_deref(),
            std::env::var(CA_CERT_SETTING).ok().as_deref(),
        )
    }

    /// Pure parser taking raw env values so tests never mutate process env.
    pub fn from_env_values(
        url: Option<&str>,
        secret: Option<&str>,
        timeout: Option<&str>,
        ca_cert: Option<&str>,
    ) -> Result<Option<Self>, String> {
        let Some(raw_url) = url.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(None);
        };
        let parsed = reqwest::Url::parse(raw_url)
            .map_err(|_| format!("{URL_SETTING} must be a valid http:// or https:// URL"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!("{URL_SETTING} must use http:// or https://"));
        }
        let Some(host) = parsed.host_str() else {
            return Err(format!("{URL_SETTING} must include a host"));
        };
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(format!(
                "{URL_SETTING} must not include embedded credentials; use {SECRET_SETTING} instead"
            ));
        }
        let host_label = match parsed.port() {
            Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
            None => format!("{}://{host}", parsed.scheme()),
        };

        let secret = match secret.map(str::trim).filter(|v| !v.is_empty()) {
            None => None,
            Some(s) if s.len() < MIN_SECRET_LENGTH => {
                return Err(format!(
                    "{SECRET_SETTING} must be at least {MIN_SECRET_LENGTH} characters"
                ));
            }
            Some(s) => Some(s.to_string()),
        };

        let timeout_secs = match timeout.map(str::trim).filter(|v| !v.is_empty()) {
            None => DEFAULT_TIMEOUT_SECS,
            Some(raw) => {
                let parsed_secs: u64 = raw.parse().map_err(|_| {
                    format!(
                        "{TIMEOUT_SETTING} must be a whole number of seconds between {MIN_TIMEOUT_SECS} and {MAX_TIMEOUT_SECS}"
                    )
                })?;
                if !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&parsed_secs) {
                    return Err(format!(
                        "{TIMEOUT_SETTING} must be between {MIN_TIMEOUT_SECS} and {MAX_TIMEOUT_SECS} seconds"
                    ));
                }
                parsed_secs
            }
        };

        let ca_cert_path = ca_cert
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);

        Ok(Some(Self {
            url: parsed.to_string(),
            host_label,
            secret,
            timeout: Duration::from_secs(timeout_secs),
            ca_cert_path,
        }))
    }
}

/// Non-blocking outbound webhook dispatcher for approval events.
pub struct ApprovalWebhook {
    client: reqwest::Client,
    url: String,
    host_label: String,
    secret: Option<String>,
    timeout: Duration,
    permits: Arc<Semaphore>,
}

impl fmt::Debug for ApprovalWebhook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalWebhook")
            .field("host_label", &self.host_label)
            .field("signed", &self.secret.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl ApprovalWebhook {
    /// Build the HTTP client, eagerly validating any configured CA bundle.
    pub fn build(config: WebhookConfig) -> Result<Self, String> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(config.timeout)
            .connect_timeout(config.timeout.min(Duration::from_secs(3)))
            .user_agent("onecli-gateway")
            .no_proxy();

        if let Some(path) = &config.ca_cert_path {
            let pem = std::fs::read(path).map_err(|e| {
                format!(
                    "{CA_CERT_SETTING} could not be read ({}): {e}",
                    path.display()
                )
            })?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| {
                format!(
                    "{CA_CERT_SETTING} is not a valid PEM certificate bundle ({}): {e}",
                    path.display()
                )
            })?;
            if certs.is_empty() {
                return Err(format!(
                    "{CA_CERT_SETTING} contained no certificates ({})",
                    path.display()
                ));
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }

        let client = builder
            .build()
            .map_err(|e| format!("failed to build approval webhook HTTP client: {e}"))?;

        Ok(Self {
            client,
            url: config.url,
            host_label: config.host_label,
            secret: config.secret,
            timeout: config.timeout,
            permits: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
        })
    }

    #[must_use]
    pub fn target_origin(&self) -> &str {
        &self.host_label
    }

    #[must_use]
    pub fn is_signed(&self) -> bool {
        self.secret.is_some()
    }

    #[must_use]
    pub fn timeout_secs(&self) -> u64 {
        self.timeout.as_secs()
    }

    /// Fire an `approval.pending` event asynchronously without blocking the caller.
    pub fn send_pending(&self, approval: &PendingApproval) {
        let payload = pending_payload(approval);
        self.spawn_delivery("approval.pending", approval.id.clone(), payload);
    }

    /// Fire an `approval.resolved` event asynchronously without blocking the caller.
    pub fn send_resolved(&self, id: &str, workspace_id: &str, outcome: ResolvedOutcome) {
        let payload = resolved_payload(id, workspace_id, outcome, unix_now());
        self.spawn_delivery("approval.resolved", id.to_string(), payload);
    }

    fn spawn_delivery(&self, event: &'static str, approval_id: String, payload: Value) {
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            warn!(
                event,
                approval_id = %approval_id,
                target = %self.host_label,
                "approval webhook queue saturated; dropping notification"
            );
            return;
        };
        let Ok(body) = serde_json::to_vec(&payload) else {
            warn!(event, approval_id = %approval_id, "failed to serialize approval webhook payload");
            return;
        };
        let client = self.client.clone();
        let url = self.url.clone();
        let host_label = self.host_label.clone();
        let secret = self.secret.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let delivery_id = uuid::Uuid::new_v4().to_string();
            let timestamp = unix_now();
            let mut req = client
                .post(&url)
                .header("Content-Type", "application/json")
                .header("X-OneCLI-Event", event)
                .header("X-OneCLI-Delivery", &delivery_id)
                .header("X-OneCLI-Timestamp", timestamp.to_string());

            if let Some(secret) = secret.as_deref() {
                req = req.header("X-OneCLI-Signature", sign_payload(secret, timestamp, &body));
            }

            match req.body(body).send().await {
                Ok(resp) if resp.status().is_success() => {}
                Ok(resp) => {
                    warn!(
                        event,
                        approval_id = %approval_id,
                        target = %host_label,
                        status = resp.status().as_u16(),
                        "approval webhook returned non-2xx status"
                    );
                }
                Err(err) => {
                    warn!(
                        event,
                        approval_id = %approval_id,
                        target = %host_label,
                        error = %err,
                        "approval webhook delivery failed"
                    );
                }
            }
        });
    }
}

static WEBHOOK: OnceLock<Arc<ApprovalWebhook>> = OnceLock::new();

/// Install the process-wide approval webhook dispatcher. Called once at startup.
pub fn install(webhook: ApprovalWebhook) {
    if WEBHOOK.set(Arc::new(webhook)).is_err() {
        panic!("approval webhook installed twice");
    }
}

pub(crate) fn notify_pending(approval: &PendingApproval) {
    if let Some(webhook) = WEBHOOK.get() {
        webhook.send_pending(approval);
    }
}

pub(crate) fn notify_resolved(id: &str, workspace_id: &str, outcome: ResolvedOutcome) {
    if let Some(webhook) = WEBHOOK.get() {
        webhook.send_resolved(id, workspace_id, outcome);
    }
}

/// Compute `sha256=<hex>` HMAC-SHA256 over `"{timestamp}.{raw_body}"`.
#[must_use]
pub fn sign_payload(secret: &str, timestamp: u64, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(timestamp.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(body);
    let tag = ctx.sign();
    format!("sha256={}", hex::encode(tag.as_ref()))
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let kept: String = text.chars().take(max_chars).collect();
    format!("{kept}… ({} more characters not shown)", count - max_chars)
}

fn summary_details(summary: Option<&summary::ApprovalSummary>) -> Vec<Value> {
    let Some(summary) = summary else {
        return Vec::new();
    };
    if let Some(bulk) = &summary.bulk {
        let mut rows = Vec::new();
        for (idx, row) in bulk.rows.iter().take(DETAILS_MAX).enumerate() {
            let label = row
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{} {}", bulk.object_label, idx + 1));
            let mut parts = Vec::new();
            if !matches!(bulk.kind, summary::bulk::BulkKind::Create) && !row.id.is_empty() {
                parts.push(format!("Record ID: {}", row.id));
            }
            for (field_idx, field) in bulk.fields.iter().enumerate() {
                let old = if bulk.old_values_read {
                    row.old
                        .get(field_idx)
                        .and_then(|v| v.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                } else {
                    None
                };
                let new = row.new.get(field_idx).and_then(|v| v.as_deref());
                let rendered = match bulk.kind {
                    summary::bulk::BulkKind::Delete => old.map(str::to_string),
                    summary::bulk::BulkKind::Create => new.map(|v| {
                        if v.trim().is_empty() {
                            "(empty)".to_string()
                        } else {
                            v.to_string()
                        }
                    }),
                    summary::bulk::BulkKind::Update => new.map(|v| {
                        let after = if v.trim().is_empty() { "(cleared)" } else { v };
                        match old {
                            None => after.to_string(),
                            Some(prev) if prev == v => format!("{v} (unchanged)"),
                            Some(prev) => format!("{prev} → {after}"),
                        }
                    }),
                };
                if let Some(val) = rendered {
                    parts.push(format!("{}: {val}", field.label));
                }
            }
            rows.push(json!({
                "label": truncate_chars(&label, DETAIL_LABEL_MAX),
                "text": truncate_chars(&parts.join("\n"), DETAIL_TEXT_MAX),
            }));
        }
        if bulk.rows.len() > DETAILS_MAX {
            rows.push(json!({
                "label": "Not shown",
                "text": format!("{} more records", bulk.rows.len() - DETAILS_MAX),
            }));
        }
        return rows;
    }

    summary
        .details
        .iter()
        .take(DETAILS_MAX)
        .map(|d| {
            json!({
                "label": truncate_chars(&d.label, DETAIL_LABEL_MAX),
                "text": truncate_chars(&d.value, DETAIL_TEXT_MAX),
            })
        })
        .collect()
}

/// Sanitized `approval.pending` webhook body, matching `GET /v2/approvals`.
/// Never carries request headers, raw bodies, or credentials.
#[must_use]
pub fn pending_payload(approval: &PendingApproval) -> Value {
    let service_id = approval
        .always_allow_tool
        .as_ref()
        .map(|t| t.service_id.as_str());
    let tool = approval
        .always_allow_tool
        .as_ref()
        .map(|t| t.tool_id.as_str());
    let action = approval.summary.as_ref().map(|s| s.action.as_str());

    json!({
        "event": "approval.pending",
        "id": approval.id,
        "vaultId": approval.workspace_id,
        "sessionId": approval.session_id,
        "sessionName": approval.session_name,
        "app": approval.app,
        "serviceId": service_id,
        "tool": tool,
        "request": {
            "method": approval.method,
            "host": approval.host,
            "path": approval.path,
            "action": action,
            "details": summary_details(approval.summary.as_ref()),
        },
        "createdAt": format_unix_ts(approval.created_at),
        "expiresAt": format_unix_ts(approval.expires_at),
    })
}

/// Sanitized `approval.resolved` webhook body.
#[must_use]
pub fn resolved_payload(
    id: &str,
    workspace_id: &str,
    outcome: ResolvedOutcome,
    resolved_at: u64,
) -> Value {
    json!({
        "event": "approval.resolved",
        "id": id,
        "vaultId": workspace_id,
        "outcome": outcome.as_str(),
        "resolvedAt": format_unix_ts(resolved_at),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::sync::mpsc;

    fn sample_approval() -> PendingApproval {
        let mut headers = HashMap::new();
        headers.insert(
            "authorization".to_string(),
            "Bearer super-secret-token".to_string(),
        );
        let mut summary = summary::ApprovalSummary::new("Create issue");
        summary.details.push(summary::ApprovalDetail {
            label: "Title".to_string(),
            value: "Fix bug".to_string(),
            url: None,
        });
        PendingApproval {
            id: "apr_123".to_string(),
            organization_id: "org_1".to_string(),
            workspace_id: "ws_1".to_string(),
            session_id: "sess_1".to_string(),
            session_name: "Ari".to_string(),
            method: "POST".to_string(),
            scheme: "https".to_string(),
            host: "api.github.com".to_string(),
            path: "/repos/acme/app/issues".to_string(),
            headers,
            body_preview: Some("raw-body-preview-must-not-leak".to_string()),
            summary: Some(summary),
            raw_body: Some(crate::RawBody {
                text: "raw-body-must-not-leak".to_string(),
                truncated: false,
                binary: false,
                redacted: false,
            }),
            app: Some("github".to_string()),
            batch: None,
            rule_id: Some("rule_1".to_string()),
            always_allow_tool: Some(common::always_allow_tool::AlwaysAllowTool {
                service_id: "svc_1".to_string(),
                tool_id: "create_issue".to_string(),
            }),
            created_at: 1_797_916_800,
            expires_at: 1_797_916_980,
        }
    }

    #[test]
    fn config_unset_or_blank_disables_webhook() {
        assert_eq!(
            WebhookConfig::from_env_values(None, None, None, None).unwrap(),
            None
        );
        assert_eq!(
            WebhookConfig::from_env_values(Some("   "), Some("short"), Some("bad"), None).unwrap(),
            None
        );
    }

    #[test]
    fn config_rejects_bad_url_credentials_short_secret_and_bad_timeout() {
        assert!(
            WebhookConfig::from_env_values(Some("ftp://example.com"), None, None, None).is_err()
        );
        assert!(WebhookConfig::from_env_values(Some("not-a-url"), None, None, None).is_err());
        assert!(WebhookConfig::from_env_values(
            Some("https://user:pass@example.com/hook"),
            None,
            None,
            None
        )
        .is_err());

        let short_secret = "too-short-secret-value";
        let err = WebhookConfig::from_env_values(
            Some("https://hooks.example.com/onecli"),
            Some(short_secret),
            None,
            None,
        )
        .unwrap_err();
        assert!(
            !err.contains(short_secret),
            "error must never echo secret: {err}"
        );

        for bad_timeout in ["0", "31", "-1", "abc"] {
            assert!(
                WebhookConfig::from_env_values(
                    Some("https://hooks.example.com/onecli"),
                    None,
                    Some(bad_timeout),
                    None
                )
                .is_err(),
                "{bad_timeout}"
            );
        }
    }

    #[test]
    fn config_accepts_valid_values_and_hides_secret_in_debug() {
        let secret = "a".repeat(32);
        let cfg = WebhookConfig::from_env_values(
            Some("https://hooks.example.com:8443/v1/onecli/webhook"),
            Some(&secret),
            Some("10"),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.host_label, "https://hooks.example.com:8443");
        assert_eq!(cfg.timeout, Duration::from_secs(10));
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(&secret));
        assert!(!dbg.contains("/v1/onecli/webhook"));
    }

    #[test]
    fn pending_payload_redacts_headers_and_raw_bodies() {
        let payload = pending_payload(&sample_approval());
        let serialized = payload.to_string();
        assert!(!serialized.contains("super-secret-token"));
        assert!(!serialized.contains("raw-body-must-not-leak"));
        assert!(!serialized.contains("raw-body-preview-must-not-leak"));
        assert_eq!(payload["event"], "approval.pending");
        assert_eq!(payload["id"], "apr_123");
        assert_eq!(payload["vaultId"], "ws_1");
        assert_eq!(payload["sessionName"], "Ari");
        assert_eq!(payload["app"], "github");
        assert_eq!(payload["serviceId"], "svc_1");
        assert_eq!(payload["tool"], "create_issue");
        assert_eq!(payload["request"]["method"], "POST");
        assert_eq!(payload["request"]["host"], "api.github.com");
        assert_eq!(payload["request"]["action"], "Create issue");
        assert_eq!(payload["request"]["details"][0]["label"], "Title");
        assert_eq!(payload["request"]["details"][0]["text"], "Fix bug");
    }

    #[test]
    fn resolved_payload_has_expected_shape() {
        let payload = resolved_payload("apr_123", "ws_1", ResolvedOutcome::Expired, 1_797_916_980);
        assert_eq!(payload["event"], "approval.resolved");
        assert_eq!(payload["id"], "apr_123");
        assert_eq!(payload["vaultId"], "ws_1");
        assert_eq!(payload["outcome"], "expired");
        assert!(payload["resolvedAt"].as_str().unwrap().ends_with('Z'));
    }

    #[tokio::test]
    async fn delivers_signed_pending_and_resolved_webhooks() {
        #[derive(Debug)]
        struct Captured {
            event: String,
            delivery: String,
            timestamp: String,
            signature: String,
            body: Vec<u8>,
        }

        let (tx, mut rx) = mpsc::channel::<Captured>(4);
        let app = axum::Router::new().route(
            "/hook",
            axum::routing::post(
                move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                    let tx = tx.clone();
                    async move {
                        let get = |name: &str| {
                            headers
                                .get(name)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or_default()
                                .to_string()
                        };
                        let _ = tx
                            .send(Captured {
                                event: get("x-onecli-event"),
                                delivery: get("x-onecli-delivery"),
                                timestamp: get("x-onecli-timestamp"),
                                signature: get("x-onecli-signature"),
                                body: body.to_vec(),
                            })
                            .await;
                        axum::http::StatusCode::NO_CONTENT
                    }
                },
            ),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let secret = "0123456789abcdef0123456789abcdef";
        let cfg = WebhookConfig::from_env_values(
            Some(&format!("http://{addr}/hook")),
            Some(secret),
            Some("5"),
            None,
        )
        .unwrap()
        .unwrap();
        let webhook = ApprovalWebhook::build(cfg).unwrap();

        webhook.send_pending(&sample_approval());
        let first = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.event, "approval.pending");
        assert!(!first.delivery.is_empty());
        let ts: u64 = first.timestamp.parse().unwrap();
        assert_eq!(first.signature, sign_payload(secret, ts, &first.body));
        let json_body: Value = serde_json::from_slice(&first.body).unwrap();
        assert_eq!(json_body["id"], "apr_123");
        assert_eq!(json_body["request"]["action"], "Create issue");

        webhook.send_resolved("apr_123", "ws_1", ResolvedOutcome::Approved);
        let second = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(second.event, "approval.resolved");
        let ts2: u64 = second.timestamp.parse().unwrap();
        assert_eq!(second.signature, sign_payload(secret, ts2, &second.body));
        let json_body2: Value = serde_json::from_slice(&second.body).unwrap();
        assert_eq!(json_body2["outcome"], "approved");

        server.abort();
    }
}
