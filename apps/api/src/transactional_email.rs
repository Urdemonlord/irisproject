use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use iris_auth as auth;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::SqlitePool;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IntegrationPrincipal {
    pub(crate) key_id: String,
    pub(crate) app_id: String,
    pub(crate) scopes: Vec<String>,
}

pub(crate) async fn authenticate(
    pool: &SqlitePool,
    token: &str,
    required_scope: &str,
) -> Result<IntegrationPrincipal, crate::ApiError> {
    // Auth failures stay 401/403 with generic codes. A database failure
    // surfaces through `ApiError::from` instead, so a pool outage
    // answers 503 `database_unavailable` rather than masquerading as a
    // 500, and the detail is logged server-side rather than dropped.
    // The key lookup and last-used touch are the sending repository's;
    // the expiry and scope decisions are pure and stay here.
    let unauthorized = || crate::ApiError(StatusCode::UNAUTHORIZED, "unauthorized");
    let parsed = auth::parse_api_key(token).ok_or_else(unauthorized)?;
    let Some(key) = iris_database::sending::load_active_key(pool, &parsed.key_id).await? else {
        return Err(unauthorized());
    };
    if !auth::ct_eq(&parsed.token_hash, &key.token_hash) {
        return Err(unauthorized());
    }
    if key.expires_at.as_deref().is_some_and(|value| {
        chrono::DateTime::parse_from_rfc3339(value)
            .map(|expiry| expiry <= chrono::Utc::now())
            .unwrap_or(true)
    }) {
        return Err(unauthorized());
    }
    let scopes: Vec<String> = serde_json::from_str(&key.scopes_json).map_err(|_| unauthorized())?;
    if !scopes.iter().any(|scope| scope == required_scope) {
        return Err(crate::ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    iris_database::sending::touch_key_last_used(pool, &parsed.key_id, &auth::now()).await?;
    Ok(IntegrationPrincipal {
        key_id: parsed.key_id,
        app_id: key.app_id,
        scopes,
    })
}

pub(crate) fn action_url_allowed(
    app: &crate::integration_apps::IntegrationApp,
    raw_url: &str,
) -> bool {
    let Ok(url) = reqwest::Url::parse(raw_url) else {
        return false;
    };

    url.scheme() == "https"
        && url.host_str() == Some(app.host.as_str())
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
}

/// Marker a template intro or closing may carry to opt in to a
/// caller-supplied `body_text`. The subject is never substituted:
/// it stays a fixed template header.
pub(crate) const BODY_MARKER: &str = "{{body}}";
/// Longest caller-supplied `body_text`, in chars. The route body
/// limit is sized so this cap is reachable for multibyte text.
pub(crate) const MAX_BODY_TEXT_CHARS: usize = 6000;
/// Longest rendered intro plus closing, in chars. A template with
/// many markers must not multiply one body_text without bound.
pub(crate) const MAX_RENDERED_CHARS: usize = 24_000;

pub(crate) fn render_message(
    app: &crate::integration_apps::IntegrationApp,
    template_id: &str,
    recipient: &str,
    action_url: &str,
    body_text: Option<&str>,
) -> Result<iris_mail::Compose, &'static str> {
    if !crate::email_address::valid_email_address(recipient) || !action_url_allowed(app, action_url)
    {
        return Err("invalid request");
    }
    let Some(template) = app.template(template_id) else {
        return Err("unknown template");
    };
    if let Some(body_text) = body_text {
        if body_text.chars().count() > MAX_BODY_TEXT_CHARS
            || body_text
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err("invalid body_text");
        }
    }
    let has_marker = template.intro.contains(BODY_MARKER) || template.closing.contains(BODY_MARKER);
    if body_text.is_some() && !has_marker {
        // The template did not opt in to caller text. Reject instead
        // of silently dropping it, so a caller never believes text
        // was sent when it was not.
        return Err("body_text not accepted by template");
    }
    // No body_text renders the marker empty, so the placeholder
    // itself never reaches a recipient.
    let body_text = body_text.unwrap_or("");
    let intro = template.intro.replace(BODY_MARKER, body_text);
    let closing = template.closing.replace(BODY_MARKER, body_text);
    if intro.chars().count() + closing.chars().count() > MAX_RENDERED_CHARS {
        return Err("rendered message too large");
    }
    Ok(iris_mail::Compose {
        to: vec![recipient.to_string()],
        subject: template.subject.to_string(),
        text: format!("{intro}\n\n{action_url}\n\n{closing}"),
        ..Default::default()
    })
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SendEmailBody {
    pub(crate) template_id: String,
    pub(crate) recipient: String,
    pub(crate) action_url: String,
    /// Optional plain text for templates whose intro or closing
    /// carries the `{{body}}` marker. Skipped when absent, so the
    /// idempotency request hash of a body without it is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) body_text: Option<String>,
}

pub(crate) fn send_response(
    status: StatusCode,
    request_id: &str,
    delivery_status: &str,
) -> crate::ApiResult {
    Ok((
        status,
        Json(json!({ "request_id": request_id, "status": delivery_status })),
    )
        .into_response())
}

pub async fn send(
    State(state): State<Arc<crate::AppState>>,
    headers: HeaderMap,
    Json(body): Json<SendEmailBody>,
) -> crate::ApiResult {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(crate::ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .ok_or(crate::ApiError(
            StatusCode::BAD_REQUEST,
            "invalid_idempotency_key",
        ))?;
    crate::apply::send_transactional_email(&state, token, body, idempotency_key).await
}

pub async fn status(
    State(state): State<Arc<crate::AppState>>,
    headers: HeaderMap,
    Path(request_id): Path<String>,
) -> crate::ApiResult {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(crate::ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    crate::apply::transactional_email_status(&state, token, &request_id).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_auth as auth;
    use serde_json::json;

    #[test]
    fn action_urls_are_restricted_to_the_exact_https_origin_for_each_app() {
        let apps = crate::integration_apps::default_registry();
        let alpha = crate::integration_apps::app(&apps, "alpha").unwrap();
        let beta = crate::integration_apps::app(&apps, "beta").unwrap();
        let gamma = crate::integration_apps::app(&apps, "gamma").unwrap();
        assert!(action_url_allowed(
            &alpha,
            "https://alpha.example.com/verify?token=abc"
        ));
        assert!(action_url_allowed(
            &beta,
            "https://beta.example.com/masuk#token=abc"
        ));
        assert!(!action_url_allowed(
            &alpha,
            "https://beta.example.com/verify?token=abc"
        ));
        assert!(!action_url_allowed(
            &alpha,
            "http://alpha.example.com/verify?token=abc"
        ));
        assert!(!action_url_allowed(
            &alpha,
            "https://alpha.example.com.attacker.invalid/verify"
        ));
        assert!(!action_url_allowed(
            &alpha,
            "https://alpha.example.com@attacker.invalid/verify"
        ));
        assert!(!action_url_allowed(
            &alpha,
            "https://alpha.example.com:8443/verify"
        ));
        assert!(action_url_allowed(
            &gamma,
            "https://gamma.example.com/reset-sandi/?token=abc"
        ));
        assert!(!action_url_allowed(
            &gamma,
            "https://alpha.example.com/reset-sandi/?token=abc"
        ));
    }

    #[test]
    fn renders_only_registered_auth_templates_for_the_owning_app() {
        let apps = crate::integration_apps::default_registry();
        let alpha = crate::integration_apps::app(&apps, "alpha").unwrap();
        let message = render_message(
            &alpha,
            "auth.verify",
            "user@example.test",
            "https://alpha.example.com/verify?token=abc",
            None,
        )
        .expect("registered template should render");
        assert_eq!(message.to, ["user@example.test"]);
        assert_eq!(message.subject, "Verify your email");
        assert!(message
            .text
            .contains("https://alpha.example.com/verify?token=abc"));

        assert!(render_message(
            &alpha,
            "auth.login_link",
            "user@example.test",
            "https://alpha.example.com/verify?token=abc",
            None,
        )
        .is_err());
    }

    fn marker_app(
        subject: &str,
        intro: &str,
        closing: &str,
    ) -> crate::integration_apps::IntegrationApp {
        crate::integration_apps::IntegrationApp {
            id: "alpha".into(),
            host: "alpha.example.com".into(),
            templates: vec![crate::integration_apps::Template {
                id: "notice.body".into(),
                subject: subject.into(),
                intro: intro.into(),
                closing: closing.into(),
            }],
        }
    }

    #[test]
    fn body_text_replaces_marker_in_intro_and_closing_only() {
        let app = marker_app(
            "Notice {{body}}",
            "Hello.\n\n{{body}}",
            "Again: {{body}}\n\nBye.",
        );
        let message = render_message(
            &app,
            "notice.body",
            "user@example.test",
            "https://alpha.example.com/verify?token=abc",
            Some("Line one.\n\tLine two."),
        )
        .expect("marker template should render body_text");
        // Subject is a fixed header: never substituted.
        assert_eq!(message.subject, "Notice {{body}}");
        assert_eq!(
            message.text,
            "Hello.\n\nLine one.\n\tLine two.\n\nhttps://alpha.example.com/verify?token=abc\n\nAgain: Line one.\n\tLine two.\n\nBye."
        );
    }

    #[test]
    fn body_text_is_rejected_when_template_has_no_marker() {
        let apps = crate::integration_apps::default_registry();
        let alpha = crate::integration_apps::app(&apps, "alpha").unwrap();
        assert!(render_message(
            &alpha,
            "auth.verify",
            "user@example.test",
            "https://alpha.example.com/verify?token=abc",
            Some("caller text"),
        )
        .is_err());
        // A marker in the subject alone does not opt in.
        let app = marker_app("Notice {{body}}", "Hello.", "Bye.");
        assert!(render_message(
            &app,
            "notice.body",
            "user@example.test",
            "https://alpha.example.com/verify?token=abc",
            Some("caller text"),
        )
        .is_err());
    }

    #[test]
    fn marker_renders_empty_when_body_text_is_omitted() {
        let app = marker_app("Notice", "Hello.\n\n{{body}}", "Bye.");
        let message = render_message(
            &app,
            "notice.body",
            "user@example.test",
            "https://alpha.example.com/verify?token=abc",
            None,
        )
        .expect("marker template should render without body_text");
        assert!(!message.text.contains(BODY_MARKER));
        assert_eq!(
            message.text,
            "Hello.\n\n\n\nhttps://alpha.example.com/verify?token=abc\n\nBye."
        );
    }

    #[test]
    fn body_text_length_and_control_chars_are_validated() {
        let app = marker_app("Notice", "{{body}}", "Bye.");
        let render = |body: &str| {
            render_message(
                &app,
                "notice.body",
                "user@example.test",
                "https://alpha.example.com/verify?token=abc",
                Some(body),
            )
        };
        assert!(render(&"a".repeat(MAX_BODY_TEXT_CHARS)).is_ok());
        assert!(render(&"a".repeat(MAX_BODY_TEXT_CHARS + 1)).is_err());
        // Chars, not bytes: multibyte text counts once per char.
        assert!(render(&"é".repeat(MAX_BODY_TEXT_CHARS)).is_ok());
        for bad in ["a\0b", "a\rb", "a\u{1b}b", "a\u{7f}b"] {
            assert!(render(bad).is_err(), "must reject control char in {bad:?}");
        }
        assert!(render("a\nb\tc").is_ok());
    }

    #[test]
    fn rendered_size_is_capped_across_markers() {
        let app = marker_app("Notice", "{{body}}{{body}}{{body}}{{body}}{{body}}", "Bye.");
        let body = "a".repeat(MAX_BODY_TEXT_CHARS);
        assert!(render_message(
            &app,
            "notice.body",
            "user@example.test",
            "https://alpha.example.com/verify?token=<redacted>",
            Some(&body),
        )
        .is_err());
    }

    #[test]
    fn send_body_body_text_is_optional_and_skipped_when_absent() {
        let without: SendEmailBody = serde_json::from_value(json!({
            "template_id": "auth.verify",
            "recipient": "user@example.test",
            "action_url": "https://alpha.example.com/verify?token=abc",
        }))
        .expect("body without body_text should parse");
        assert_eq!(without.body_text, None);
        // Skipped on serialize, so the idempotency hash of an
        // existing request body does not change.
        assert_eq!(
            serde_json::to_value(&without).unwrap(),
            json!({
                "template_id": "auth.verify",
                "recipient": "user@example.test",
                "action_url": "https://alpha.example.com/verify?token=abc",
            })
        );
        let with: SendEmailBody = serde_json::from_value(json!({
            "template_id": "notice.body",
            "recipient": "user@example.test",
            "action_url": "https://alpha.example.com/verify?token=abc",
            "body_text": "hello",
        }))
        .expect("body with body_text should parse");
        assert_eq!(with.body_text.as_deref(), Some("hello"));
        assert_eq!(
            serde_json::to_value(&with).unwrap()["body_text"],
            json!("hello")
        );
    }

    #[test]
    fn rejects_invalid_recipient_local_part_syntax() {
        for recipient in [
            "bad,other@example.test",
            "bad;local@example.test",
            "bad..local@example.test",
            ".leading@example.test",
            "trailing.@example.test",
        ] {
            assert!(
                !crate::email_address::valid_email_address(recipient),
                "must reject {recipient}"
            );
        }
        assert!(crate::email_address::valid_email_address(
            "first.last+auth@example.test"
        ));
    }

    #[test]
    fn rejects_header_injection_in_recipient() {
        let apps = crate::integration_apps::default_registry();
        let alpha = crate::integration_apps::app(&apps, "alpha").unwrap();
        assert!(render_message(
            &alpha,
            "auth.verify",
            "user@example.test\r\nBcc: attacker@example.test",
            "https://alpha.example.com/verify?token=abc",
            None,
        )
        .is_err());
    }

    #[tokio::test]
    async fn accepts_an_active_key_with_the_required_scope() {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        let generated = auth::generate_api_key();
        let expiry = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
        sqlx::query("INSERT INTO integration_keys (key_id,app_id,token_hash,scopes_json,created_at,expires_at) VALUES (?,?,?,?,?,?)")
            .bind(&generated.key_id)
            .bind("alpha")
            .bind(&generated.token_hash)
            .bind(json!(["email:template:auth.verify"]).to_string())
            .bind(auth::now())
            .bind(expiry)
            .execute(&pool)
            .await
            .unwrap();

        let principal = authenticate(&pool, &generated.token, "email:template:auth.verify")
            .await
            .expect("valid scoped key must authenticate");
        assert_eq!(principal.key_id, generated.key_id);
        assert_eq!(principal.app_id, "alpha");
    }

    /// Minimal local stand-in for the Resend relay: answers one request
    /// with the given status line and JSON body, then closes.
    struct FakeRelay {
        endpoint: String,
        task: tokio::task::JoinHandle<()>,
    }

    /// Like `fake_relay`, but keeps the raw request bytes the relay
    /// received, so a test can prove which subject and body the send
    /// path actually rendered.
    struct CapturingRelay {
        endpoint: String,
        task: tokio::task::JoinHandle<()>,
        captured: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    }

    async fn fake_relay_capturing(
        status_line: &'static str,
        response_body: &'static str,
    ) -> CapturingRelay {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
            time::{timeout, Duration},
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_in_task = captured.clone();
        let task = tokio::spawn(async move {
            let Ok(Ok((mut stream, _))) = timeout(Duration::from_secs(5), listener.accept()).await
            else {
                return;
            };
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 1024];
            let mut expected = None;
            loop {
                let Ok(n) = stream.read(&mut chunk).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                bytes.extend_from_slice(&chunk[..n]);
                if expected.is_none() {
                    if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&bytes[..end]);
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected = Some(end + 4 + length);
                    }
                }
                if expected.is_some_and(|end| bytes.len() >= end) {
                    break;
                }
            }
            *captured_in_task.lock().unwrap() = bytes;
            let response = format!(
                "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{response_body}",
                response_body.len(),
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
        CapturingRelay {
            endpoint: format!("http://{address}"),
            task,
            captured,
        }
    }

    async fn fake_relay(status_line: &'static str, response_body: &'static str) -> FakeRelay {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
            time::{timeout, Duration},
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let Ok(Ok((mut stream, _))) = timeout(Duration::from_secs(5), listener.accept()).await
            else {
                return;
            };
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 1024];
            let mut expected = None;
            loop {
                let Ok(n) = stream.read(&mut chunk).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                bytes.extend_from_slice(&chunk[..n]);
                if expected.is_none() {
                    if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&bytes[..end]);
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected = Some(end + 4 + length);
                    }
                }
                if expected.is_some_and(|end| bytes.len() >= end) {
                    break;
                }
            }
            let response = format!(
                "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{response_body}",
                response_body.len(),
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
        FakeRelay {
            endpoint: format!("http://{address}"),
            task,
        }
    }

    async fn relay_state(relay: iris_mail::RelayChain) -> (Arc<crate::AppState>, String) {
        use iris_config::Config;
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        let generated = auth::generate_api_key();
        let expiry = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
        sqlx::query("INSERT INTO integration_keys (key_id,app_id,token_hash,scopes_json,created_at,expires_at,daily_send_limit) VALUES (?,?,?,?,?,?,1000)")
            .bind(&generated.key_id)
            .bind("alpha")
            .bind(&generated.token_hash)
            .bind(json!(["email:template:auth.verify"]).to_string())
            .bind(auth::now())
            .bind(expiry)
            .execute(&pool)
            .await
            .unwrap();
        let state = Arc::new(crate::AppState {
            pool,
            organize_lock: tokio::sync::Mutex::new(()),
            jmap: iris_mail::JmapClient::new("http://127.0.0.1:9".into()),
            http: reqwest::Client::new(),
            dns: crate::domains::default_resolver(),
            relay: Some(relay),
            registry: tokio::sync::RwLock::new(crate::integration_apps::default_registry()),
            html_bodies: crate::html_body::HtmlBodyStore::new(),
            heartbeat: crate::heartbeat::HeartbeatState::new(),
            mail_watch: crate::notify::MailWatch::from_limits(),
            config: Config {
                env: "test".into(),
                host: "127.0.0.1".into(),
                port: 8000,
                database_url: "sqlite::memory:".into(),
                session_secret: "test-secret".into(),
                turnstile_secret_key: String::new(),
                turnstile_hostnames: Vec::new(),
                turnstile_siteverify_url: String::new(),
                stalwart_api_url: "http://127.0.0.1:9".into(),
                stalwart_management_url: "http://127.0.0.1:9".into(),
                stalwart_admin_user: String::new(),
                stalwart_admin_password: String::new(),
                heartbeat_mailbox_user: String::new(),
                heartbeat_mailbox_password: String::new(),
                heartbeat_token: String::new(),
                temp_inbox_domain: "example.test".into(),
                temp_inbox_default_expiry_hours: 1,
                temp_inbox_mail_user: String::new(),
                temp_inbox_mail_password: String::new(),
                send_local_domains: vec![],
                send_external: false,
                resend_api_key: "test-resend-key".into(),
                brevo_api_key: String::new(),
                integration_email_from: "no-reply@example.com".into(),
                integration_email_enabled: true,
                password_reset_service_token: String::new(),
                password_reset_email_from: String::new(),
                password_reset_email_to: String::new(),
                password_reset_public_origin: String::new(),
                resend_api_url: String::new(),
                brevo_api_url: String::new(),
                mail_content_origin: String::new(),
                admin_emails: Vec::new(),
            },
        });
        (state, generated.token)
    }

    fn send_headers(token: &str, idempotency_key: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        headers.insert("idempotency-key", idempotency_key.parse().unwrap());
        headers
    }

    fn send_body() -> SendEmailBody {
        SendEmailBody {
            template_id: "auth.verify".into(),
            recipient: "user@example.test".into(),
            action_url: "https://alpha.example.com/verify?token=abc".into(),
            body_text: None,
        }
    }

    #[tokio::test]
    async fn replay_with_the_same_idempotency_key_answers_the_stored_request() {
        let relay = fake_relay("200 OK", r#"{"id":"prov-1"}"#).await;
        let (state, token) =
            relay_state(iris_mail::RelayChain::new(vec![iris_mail::Relay::Resend(
                iris_mail::ResendClient::with_endpoint("test-key".into(), relay.endpoint.clone()),
            )]))
            .await;
        let first = send(
            State(state.clone()),
            send_headers(&token, "replay-001"),
            Json(send_body()),
        )
        .await
        .expect("the first send answers, it does not raise");
        assert_eq!(first.status(), StatusCode::ACCEPTED);
        let first_body: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(first.into_body(), 4096).await.unwrap())
                .unwrap();
        let second = send(
            State(state.clone()),
            send_headers(&token, "replay-001"),
            Json(send_body()),
        )
        .await
        .expect("the replay answers, it does not raise");
        assert_eq!(second.status(), StatusCode::ACCEPTED);
        let second_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(second.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        relay.task.abort();
        // The replay is the same request, not a second send: same id,
        // same stored status, one row in the table.
        assert_eq!(first_body["request_id"], second_body["request_id"]);
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM integration_email_requests WHERE idempotency_key='replay-001'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn relay_rejection_stores_the_reason_and_stays_failed() {
        let relay = fake_relay(
            "400 Bad Request",
            r#"{"message":"recipient address rejected"}"#,
        )
        .await;
        let (state, token) =
            relay_state(iris_mail::RelayChain::new(vec![iris_mail::Relay::Resend(
                iris_mail::ResendClient::with_endpoint("test-key".into(), relay.endpoint.clone()),
            )]))
            .await;
        let resp = send(
            State(state.clone()),
            send_headers(&token, "rej-001"),
            Json(send_body()),
        )
        .await
        .expect("a relay rejection answers, it does not raise");
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        relay.task.abort();
        let row: (String, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT status, provider, error_message FROM integration_email_requests WHERE idempotency_key='rej-001'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(row.0, "failed");
        // The reason names the relay that refused it.
        assert_eq!(row.1.as_deref(), Some("resend"));
        assert_eq!(row.2.as_deref(), Some("resend: recipient address rejected"));
    }

    #[tokio::test]
    async fn relay_error_stores_the_reason_and_stays_unknown() {
        let relay = fake_relay(
            "500 Internal Server Error",
            r#"{"message":"relay exploded"}"#,
        )
        .await;
        let (state, token) =
            relay_state(iris_mail::RelayChain::new(vec![iris_mail::Relay::Resend(
                iris_mail::ResendClient::with_endpoint("test-key".into(), relay.endpoint.clone()),
            )]))
            .await;
        let resp = send(
            State(state.clone()),
            send_headers(&token, "unk-001"),
            Json(send_body()),
        )
        .await
        .expect("a relay error answers, it does not raise");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        relay.task.abort();
        let row: (String, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT status, provider, error_message FROM integration_email_requests WHERE idempotency_key='unk-001'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(row.0, "unknown");
        assert_eq!(row.1.as_deref(), Some("resend"));
        // The relay formats the Resend message value as JSON, so the
        // stored reason keeps its quotes; the chain prefixes the relay
        // that produced the error.
        assert_eq!(
            row.2.as_deref(),
            Some("relay failed: resend: relay HTTP 500: \"relay exploded\"")
        );
    }

    #[tokio::test]
    async fn send_uses_a_database_registered_app_host_and_template() {
        // The app exists only in the database (registered from the
        // dashboard), never in the env seed or the example registry.
        let relay = fake_relay_capturing("200 OK", r#"{"id":"prov-1"}"#).await;
        let (state, _) = relay_state(iris_mail::RelayChain::new(vec![iris_mail::Relay::Resend(
            iris_mail::ResendClient::with_endpoint("test-key".into(), relay.endpoint.clone()),
        )]))
        .await;
        let now = auth::now();
        sqlx::query("INSERT INTO integration_apps (id, host, created_at) VALUES ('dbapp','dbapp.example.com',?)")
            .bind(&now).execute(&state.pool).await.unwrap();
        sqlx::query("INSERT INTO integration_app_templates (app_id, template_id, subject, intro, closing) VALUES ('dbapp','auth.verify','Verify via DB App','Open this link to verify.','Ignore this if it was not you.')")
            .execute(&state.pool).await.unwrap();
        *state.registry.write().await = crate::integration_apps::load_apps(&state.pool)
            .await
            .unwrap();
        let apps = state.registry.read().await.clone();
        let generated = crate::integration_keys::issue(
            &state.pool,
            &apps,
            "dbapp",
            "email:template:auth.verify,email:status",
            30,
            1000,
        )
        .await
        .expect("a key for the database app must be mintable");
        let headers = send_headers(&generated.token, "db-001");
        let body = SendEmailBody {
            template_id: "auth.verify".into(),
            recipient: "user@example.test".into(),
            action_url: "https://dbapp.example.com/verify?token=abc".into(),
            body_text: None,
        };
        let resp = send(State(state.clone()), headers, Json(body))
            .await
            .expect("the send answers, it does not raise");
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        relay.task.abort();
        // The relay received the database app's template, not the
        // example registry's wording: its host rule accepted the
        // dbapp host, and the rendered subject and intro are the
        // ones stored in the database.
        let raw = relay.captured.lock().unwrap().clone();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("Verify via DB App"));
        assert!(text.contains("Open this link to verify."));
        assert!(text.contains("https://dbapp.example.com/verify?token=abc"));
        let row: (String, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT status, provider, provider_message_id FROM integration_email_requests WHERE idempotency_key='db-001'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(row.0, "accepted");
        assert_eq!(row.1.as_deref(), Some("resend"));
        assert_eq!(row.2.as_deref(), Some("prov-1"));
        // And the same send to the example host is refused for this
        // app: the host rule follows the database row.
        let body = SendEmailBody {
            template_id: "auth.verify".into(),
            recipient: "user@example.test".into(),
            action_url: "https://alpha.example.com/verify?token=abc".into(),
            body_text: None,
        };
        let err = send(
            State(state.clone()),
            send_headers(&generated.token, "db-002"),
            Json(body),
        )
        .await
        .expect_err("a send to another app's host must be refused");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert_eq!(err.1, "invalid_request");
    }

    #[tokio::test]
    async fn empty_provider_id_stores_a_reason_and_stays_unknown() {
        let relay = fake_relay("200 OK", r#"{"id":""}"#).await;
        let (state, token) =
            relay_state(iris_mail::RelayChain::new(vec![iris_mail::Relay::Resend(
                iris_mail::ResendClient::with_endpoint("test-key".into(), relay.endpoint.clone()),
            )]))
            .await;
        let resp = send(
            State(state.clone()),
            send_headers(&token, "empty-001"),
            Json(send_body()),
        )
        .await
        .expect("an empty provider id answers, it does not raise");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        relay.task.abort();
        let row: (String, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT status, provider, error_message FROM integration_email_requests WHERE idempotency_key='empty-001'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(row.0, "unknown");
        assert_eq!(row.1.as_deref(), Some("resend"));
        assert_eq!(
            row.2.as_deref(),
            Some("relay returned an empty provider id")
        );
    }

    fn failover_chain(resend: &FakeRelay, brevo: &CapturingRelay) -> iris_mail::RelayChain {
        iris_mail::RelayChain::new(vec![
            iris_mail::Relay::Resend(iris_mail::ResendClient::with_endpoint(
                "test-key".into(),
                resend.endpoint.clone(),
            )),
            iris_mail::Relay::Brevo(iris_mail::BrevoClient::with_endpoint(
                "test-key".into(),
                brevo.endpoint.clone(),
            )),
        ])
    }

    #[tokio::test]
    async fn failover_on_rate_limit_sends_through_brevo() {
        let resend = fake_relay("429 Too Many Requests", r#"{"message":"rate limited"}"#).await;
        let brevo = fake_relay_capturing("201 Created", r#"{"messageId":"brevo-1"}"#).await;
        let (state, token) = relay_state(failover_chain(&resend, &brevo)).await;
        let resp = send(
            State(state.clone()),
            send_headers(&token, "fo-001"),
            Json(send_body()),
        )
        .await
        .expect("a failover send answers, it does not raise");
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        resend.task.abort();
        brevo.task.abort();
        // Brevo received the rendered message: the failover really sent it.
        let raw = brevo.captured.lock().unwrap().clone();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("Verify your email"));
        assert!(text.contains("https://alpha.example.com/verify?token=abc"));
        let row: (String, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT status, provider, provider_message_id FROM integration_email_requests WHERE idempotency_key='fo-001'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(row.0, "accepted");
        assert_eq!(row.1.as_deref(), Some("brevo"));
        assert_eq!(row.2.as_deref(), Some("brevo-1"));
    }

    #[tokio::test]
    async fn no_failover_on_rejection() {
        let resend = fake_relay(
            "400 Bad Request",
            r#"{"message":"recipient address rejected"}"#,
        )
        .await;
        let brevo = fake_relay_capturing("201 Created", r#"{"messageId":"brevo-1"}"#).await;
        let (state, token) = relay_state(failover_chain(&resend, &brevo)).await;
        let resp = send(
            State(state.clone()),
            send_headers(&token, "nfr-001"),
            Json(send_body()),
        )
        .await
        .expect("a relay rejection answers, it does not raise");
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        resend.task.abort();
        brevo.task.abort();
        // Brevo was never called: a permanent refusal fails on every provider.
        assert!(brevo.captured.lock().unwrap().is_empty());
        let row: (String, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT status, provider, error_message FROM integration_email_requests WHERE idempotency_key='nfr-001'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(row.0, "failed");
        assert_eq!(row.1.as_deref(), Some("resend"));
        assert_eq!(row.2.as_deref(), Some("resend: recipient address rejected"));
    }

    #[tokio::test]
    async fn no_failover_on_transport_error() {
        // Resend points at a closed port: no HTTP response at all, so
        // the outcome is unknown and the chain must not try Brevo.
        let brevo = fake_relay_capturing("201 Created", r#"{"messageId":"brevo-1"}"#).await;
        let (state, token) = relay_state(iris_mail::RelayChain::new(vec![
            iris_mail::Relay::Resend(iris_mail::ResendClient::with_endpoint(
                "test-key".into(),
                "http://127.0.0.1:9".into(),
            )),
            iris_mail::Relay::Brevo(iris_mail::BrevoClient::with_endpoint(
                "test-key".into(),
                brevo.endpoint.clone(),
            )),
        ]))
        .await;
        let resp = send(
            State(state.clone()),
            send_headers(&token, "nft-001"),
            Json(send_body()),
        )
        .await
        .expect("a transport error answers, it does not raise");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        brevo.task.abort();
        assert!(brevo.captured.lock().unwrap().is_empty());
        let row: (String, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT status, provider, error_message FROM integration_email_requests WHERE idempotency_key='nft-001'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(row.0, "unknown");
        assert_eq!(row.1.as_deref(), Some("resend"));
        assert!(row
            .2
            .as_deref()
            .unwrap()
            .starts_with("mail server unavailable: resend: "));
    }

    #[tokio::test]
    async fn brevo_only_chain_sends() {
        let brevo = fake_relay_capturing("201 Created", r#"{"messageId":"brevo-2"}"#).await;
        let (state, token) =
            relay_state(iris_mail::RelayChain::new(vec![iris_mail::Relay::Brevo(
                iris_mail::BrevoClient::with_endpoint("test-key".into(), brevo.endpoint.clone()),
            )]))
            .await;
        let resp = send(
            State(state.clone()),
            send_headers(&token, "bo-001"),
            Json(send_body()),
        )
        .await
        .expect("a Brevo-only send answers, it does not raise");
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        brevo.task.abort();
        // Brevo's payload shape: sender object, recipient objects, textContent.
        let raw = brevo.captured.lock().unwrap().clone();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("\"sender\":{\"email\":\"no-reply@example.com\"}"));
        assert!(text.contains("\"textContent\""));
        let row: (String, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT status, provider, provider_message_id FROM integration_email_requests WHERE idempotency_key='bo-001'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(row.0, "accepted");
        assert_eq!(row.1.as_deref(), Some("brevo"));
        assert_eq!(row.2.as_deref(), Some("brevo-2"));
    }
}
