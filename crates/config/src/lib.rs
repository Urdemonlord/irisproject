pub mod limits;

use serde::{Deserialize, Serialize};

/// Cloudflare's Turnstile token-validation endpoint. Single source of
/// truth: `Config::turnstile_siteverify_url` defaults to it (and the
/// production config pins it to this URL — see
/// `turnstile_siteverify_endpoint`).
pub const TURNSTILE_SITEVERIFY_URL: &str =
    "https://challenges.cloudflare.com/turnstile/v0/siteverify";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub env: String,
    pub host: String,
    pub port: u16,
    pub database_url: String,
    pub session_secret: String,
    /// Cloudflare Turnstile secret key for login verification. Empty =
    /// disabled: logins skip the Turnstile check (see
    /// `apps/api/src/turnstile.rs`). Read from `TURNSTILE_SECRET_KEY`
    /// (trimmed — a stray space would make Siteverify reject every
    /// login); never ship it to the browser — the public half is the
    /// `VITE_TURNSTILE_SITE_KEY` build-time variable of the web app.
    pub turnstile_secret_key: String,
    /// Frontend hostnames a Turnstile token must have been minted on.
    /// Read from `TURNSTILE_HOSTNAMES` (comma-separated, lowercased).
    /// While the secret is set, an empty list fails closed: every login
    /// is rejected (see `apps/api/src/turnstile.rs`). In production,
    /// loopback hostnames are rejected at startup by
    /// `parse_turnstile_hostnames` — a token minted on `localhost` must
    /// never pass this check; outside production they are allowed, so
    /// localhost Turnstile testing works.
    pub turnstile_hostnames: Vec<String>,
    /// Siteverify endpoint for Turnstile token checks. Read from
    /// `TURNSTILE_SITEVERIFY_URL`; unset = the real Cloudflare
    /// endpoint. Production is pinned to the official endpoint by
    /// `turnstile_siteverify_endpoint`; outside production an override
    /// is honoured only with an `https://` scheme, so the secret key
    /// is never POSTed to an arbitrary or plaintext URL.
    pub turnstile_siteverify_url: String,
    pub stalwart_api_url: String,
    /// Stalwart management (JMAP) API. In the packaged deployment it
    /// shares the single loopback HTTP listener on 127.0.0.1:8080 with
    /// the user JMAP API above (the installer binds one HTTP listener
    /// there and points both URLs at it; see
    /// `packaging/src/usr/lib/iris/iris-setup.py`). Outside that
    /// deployment the two need not share a port: the user JMAP API
    /// defaults to `http://localhost:8092` (`STALWART_API_URL`), so a
    /// local or manual install keeps the management API on 8080 while
    /// user JMAP stays on 8092. Only the alias and catch-all
    /// endpoints talk to it, with the admin credential below. Read
    /// from `STALWART_MANAGEMENT_URL`.
    pub stalwart_management_url: String,
    /// Stalwart admin credential for the management API (alias and
    /// catch-all changes). Read from `STALWART_ADMIN_USER` /
    /// `STALWART_ADMIN_PASSWORD`. Both must be set for the alias and
    /// catch-all endpoints to answer; when either is empty those
    /// endpoints fail closed with 503 `aliases_unavailable` (see
    /// `stalwart_admin_configured`). The account must hold the
    /// `sysAccountGet`, `sysAccountUpdate`, `sysDomainGet` and
    /// `sysDomainUpdate` permissions (a System Administrator role
    /// account). Never shipped to the browser.
    pub stalwart_admin_user: String,
    pub stalwart_admin_password: String,
    /// Dedicated mailbox for the heartbeat mail roundtrip
    /// (`GET /heartbeat?roundtrip=true`): the probe sends a test
    /// message from this mailbox to itself and deletes it after
    /// delivery is confirmed. Read from
    /// `IRIS_HEARTBEAT_MAILBOX_USER` / `IRIS_HEARTBEAT_MAILBOX_PASSWORD`.
    /// Both must be set for the roundtrip to run; when either is
    /// empty the roundtrip check reports `disabled` and never fails
    /// the endpoint (see `heartbeat_mailbox_configured`). Never the
    /// demo mailbox: the roundtrip deletes what it sends, and the
    /// demo account must not be disturbed. Never shipped to the
    /// browser.
    pub heartbeat_mailbox_user: String,
    pub heartbeat_mailbox_password: String,
    /// Shared secret that authorizes the heartbeat mail roundtrip.
    /// Read from `IRIS_HEARTBEAT_TOKEN` (trimmed). The monitor sends
    /// it in the `x-heartbeat-token` header; while this is empty the
    /// roundtrip never runs, so a public probe cannot make IRIS send
    /// mail. Never shipped to the browser.
    pub heartbeat_token: String,
    pub temp_inbox_domain: String,
    pub temp_inbox_default_expiry_hours: u32,
    /// Catch-all sink mailbox for the temp domain (not an admin account).
    pub temp_inbox_mail_user: String,
    pub temp_inbox_mail_password: String,
    /// Domains IRIS may send to while no outbound relay is configured.
    pub send_local_domains: Vec<String>,
    /// Allow sending to any domain (set once the mail server has a working outbound relay).
    pub send_external: bool,
    /// Resend API key; when set, mail to other domains is relayed through Resend.
    pub resend_api_key: String,
    /// Brevo API key; when set, Brevo is the second provider in the
    /// outbound relay chain (after Resend), tried when Resend answers
    /// with a definitive HTTP refusal.
    pub brevo_api_key: String,
    /// Fixed sender identity for the Iris transactional-email API.
    pub integration_email_from: String,
    /// Explicit opt-in for integration email delivery; defaults to disabled.
    pub integration_email_enabled: bool,
    /// Bearer token that authorizes the optional password-reset webhook
    /// (`POST /internal/v1/password-reset-webhook`). Read from
    /// `IRIS_PASSWORD_RESET_SERVICE_TOKEN`, falling back to the deprecated
    /// `IRIS_TIMELESS_SERVICE_TOKEN`.
    pub password_reset_service_token: String,
    /// Fixed sender identity for password-reset messages. Read from
    /// `IRIS_PASSWORD_RESET_EMAIL_FROM`, falling back to the deprecated
    /// `IRIS_TIMELESS_EMAIL_FROM`.
    pub password_reset_email_from: String,
    /// Fixed recipient loaded from a server-side secret, never from request
    /// data. Read from `IRIS_PASSWORD_RESET_EMAIL_TO`, falling back to the
    /// deprecated `IRIS_TIMELESS_EMAIL_TO`.
    pub password_reset_email_to: String,
    /// DNS name only (no scheme/path) of the companion app that serves the
    /// reset page; Iris always uses HTTPS for reset links. Read from
    /// `IRIS_PASSWORD_RESET_PUBLIC_ORIGIN`, falling back to the deprecated
    /// `TIMELESS_PUBLIC_ORIGIN`.
    pub password_reset_public_origin: String,
    /// Relay endpoint; production is pinned to the official Resend endpoint.
    pub resend_api_url: String,
    /// Brevo relay endpoint; production is pinned to the official
    /// Brevo endpoint, mirroring `resend_api_url`.
    pub brevo_api_url: String,
    /// Separate origin that serves HTML mail bodies (e.g.
    /// `https://mail-content.example.com`). Empty = disabled: the web keeps
    /// rendering HTML mail in a same-origin srcdoc iframe. Only used to
    /// build one-time render URLs; never a secret.
    pub mail_content_origin: String,
    /// Owner-bootstrap list, read from `IRIS_ADMIN_EMAILS`
    /// (comma-separated, lowercased). The first listed email to sign
    /// in while no owner exists becomes the company owner, once;
    /// after that the list is inert and `app_users.role`
    /// (owner/admin/member) is the only authorization source.
    pub admin_emails: Vec<String>,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        dotenvy::dotenv().ok();
        let env = std::env::var("IRIS_ENV").unwrap_or_else(|_| "development".to_string());
        let resend_api_url =
            resend_api_endpoint(&env, std::env::var("IRIS_RESEND_API_URL").ok().as_deref());
        let brevo_api_url =
            brevo_api_endpoint(&env, std::env::var("IRIS_BREVO_API_URL").ok().as_deref());
        let turnstile_siteverify_url = turnstile_siteverify_endpoint(
            &env,
            std::env::var("TURNSTILE_SITEVERIFY_URL").ok().as_deref(),
        );
        let turnstile_hostnames = parse_turnstile_hostnames(
            &env,
            &std::env::var("TURNSTILE_HOSTNAMES").unwrap_or_default(),
        )?;
        let stalwart_management_url = validate_stalwart_management_url(
            &std::env::var("STALWART_MANAGEMENT_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8080".to_string()),
        )?;
        Ok(Self {
            env,
            host: std::env::var("IRIS_HOST").unwrap_or_else(|_| "127.0.0.1".to_string()),
            port: std::env::var("IRIS_PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(8000),
            database_url: std::env::var("DATABASE_URL")
                .unwrap_or_else(|_| "sqlite:iris.db".to_string()),
            session_secret: std::env::var("SESSION_SECRET")
                .unwrap_or_else(|_| "dev-secret-change-in-prod".to_string()),
            turnstile_secret_key: std::env::var("TURNSTILE_SECRET_KEY")
                .map(|v| v.trim().to_owned())
                .unwrap_or_default(),
            turnstile_hostnames,
            turnstile_siteverify_url,
            stalwart_api_url: std::env::var("STALWART_API_URL")
                .unwrap_or_else(|_| "http://localhost:8092".to_string()),
            stalwart_management_url,
            stalwart_admin_user: std::env::var("STALWART_ADMIN_USER")
                .map(|v| v.trim().to_owned())
                .unwrap_or_default(),
            stalwart_admin_password: std::env::var("STALWART_ADMIN_PASSWORD").unwrap_or_default(),
            heartbeat_mailbox_user: std::env::var("IRIS_HEARTBEAT_MAILBOX_USER")
                .map(|v| v.trim().to_owned())
                .unwrap_or_default(),
            heartbeat_mailbox_password: std::env::var("IRIS_HEARTBEAT_MAILBOX_PASSWORD")
                .unwrap_or_default(),
            heartbeat_token: std::env::var("IRIS_HEARTBEAT_TOKEN")
                .map(|v| v.trim().to_owned())
                .unwrap_or_default(),
            temp_inbox_domain: std::env::var("TEMP_INBOX_DOMAIN")
                .unwrap_or_else(|_| "inbox.example.com".to_string()),
            temp_inbox_default_expiry_hours: std::env::var("TEMP_INBOX_DEFAULT_EXPIRY_HOURS")
                .ok()
                .and_then(|h| h.parse().ok())
                .unwrap_or(1),
            temp_inbox_mail_user: std::env::var("TEMP_INBOX_MAIL_USER").unwrap_or_default(),
            temp_inbox_mail_password: std::env::var("TEMP_INBOX_MAIL_PASSWORD").unwrap_or_default(),
            send_local_domains: std::env::var("SEND_LOCAL_DOMAINS")
                .unwrap_or_else(|_| "example.com".to_string())
                .split(',')
                .map(|d| d.trim().to_lowercase())
                .filter(|d| !d.is_empty())
                .collect(),
            send_external: std::env::var("SEND_EXTERNAL")
                .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
            resend_api_key: std::env::var("RESEND_API_KEY").unwrap_or_default(),
            brevo_api_key: std::env::var("BREVO_API_KEY").unwrap_or_default(),
            integration_email_from: std::env::var("IRIS_INTEGRATION_EMAIL_FROM")
                .unwrap_or_default(),
            integration_email_enabled: std::env::var("IRIS_INTEGRATION_EMAIL_ENABLED")
                .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
            password_reset_service_token: resolve_env_var(
                std::env::var("IRIS_PASSWORD_RESET_SERVICE_TOKEN").ok(),
                std::env::var("IRIS_TIMELESS_SERVICE_TOKEN").ok(),
            ),
            password_reset_email_from: resolve_env_var(
                std::env::var("IRIS_PASSWORD_RESET_EMAIL_FROM").ok(),
                std::env::var("IRIS_TIMELESS_EMAIL_FROM").ok(),
            ),
            password_reset_email_to: resolve_env_var(
                std::env::var("IRIS_PASSWORD_RESET_EMAIL_TO").ok(),
                std::env::var("IRIS_TIMELESS_EMAIL_TO").ok(),
            ),
            password_reset_public_origin: resolve_env_var(
                std::env::var("IRIS_PASSWORD_RESET_PUBLIC_ORIGIN").ok(),
                std::env::var("TIMELESS_PUBLIC_ORIGIN").ok(),
            ),
            resend_api_url,
            brevo_api_url,
            mail_content_origin: normalize_mail_content_origin(
                std::env::var("MAIL_CONTENT_ORIGIN").ok().as_deref(),
            ),
            admin_emails: parse_admin_emails(
                &std::env::var("IRIS_ADMIN_EMAILS").unwrap_or_default(),
            ),
        })
    }
}

/// True when the Stalwart admin credential is fully configured: both
/// the user and the password are set. The alias and catch-all endpoints
/// fail closed (503 `aliases_unavailable`) while this is false.
pub fn stalwart_admin_configured(user: &str, password: &str) -> bool {
    !user.trim().is_empty() && !password.is_empty()
}

impl Config {
    /// True when this config carries a usable Stalwart admin credential
    /// (see `stalwart_admin_configured`).
    pub fn stalwart_admin_configured(&self) -> bool {
        stalwart_admin_configured(&self.stalwart_admin_user, &self.stalwart_admin_password)
    }

    /// True when this config carries a usable heartbeat mailbox
    /// credential (see `heartbeat_mailbox_configured`).
    pub fn heartbeat_mailbox_configured(&self) -> bool {
        heartbeat_mailbox_configured(
            &self.heartbeat_mailbox_user,
            &self.heartbeat_mailbox_password,
        )
    }
}

/// True when the heartbeat roundtrip mailbox credential is fully
/// configured: both the user and the password are set. The roundtrip
/// check reports `disabled` while this is false, and never fails the
/// endpoint — unlike the admin credential, which fails closed.
pub fn heartbeat_mailbox_configured(user: &str, password: &str) -> bool {
    !user.trim().is_empty() && !password.is_empty()
}

/// Parse `IRIS_ADMIN_EMAILS` (comma-separated, lowercased, trimmed).
/// Pure so it can be unit-tested without touching process env.
pub fn parse_admin_emails(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|e| e.trim().to_lowercase())
        .filter(|e| !e.is_empty())
        .collect()
}

/// True when `email` is on the admin allow-list. The comparison is
/// case-insensitive (both sides lowercased); an empty list never
/// matches, so an unset `IRIS_ADMIN_EMAILS` fails closed.
pub fn is_admin_email(admin_emails: &[String], email: &str) -> bool {
    let email = email.trim().to_lowercase();
    !email.is_empty() && admin_emails.iter().any(|a| a == &email)
}

/// Resolve an env value from its current name, falling back to a deprecated
/// name when the current one is unset or empty. The deprecated name keeps
/// existing deployments working; new deployments should use the current
/// name. Pure (takes already-read values) so it can be unit-tested without
/// touching process env.
fn resolve_env_var(primary: Option<String>, fallback: Option<String>) -> String {
    match primary {
        Some(value) if !value.is_empty() => value,
        _ => fallback.unwrap_or_default(),
    }
}

/// Normalise the optional separate mail-content origin. Empty / unset means
/// the feature is off. Anything else must be a bare `https://host[:port]`
/// origin — no path, query, fragment or userinfo — so it can be dropped
/// into an iframe `src` without smuggling a path or credentials.
/// `http://` is accepted only for loopback, so a local dev server can
/// stand in for the content origin without a certificate. An invalid
/// value fails closed to empty (disabled), never to a guess.
pub fn normalize_mail_content_origin(raw: Option<&str>) -> String {
    let raw = match raw.map(str::trim) {
        Some(raw) if !raw.is_empty() => raw,
        _ => return String::new(),
    };
    let Some((scheme, rest)) = raw.split_once("://") else {
        return String::new();
    };
    if scheme != "https" && scheme != "http" {
        return String::new();
    }
    // No userinfo, path, query or fragment: the rest must be host[:port].
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', '\\']) {
        return String::new();
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (host, Some(port))
        }
        _ => (rest, None),
    };
    let host = host.to_lowercase();
    if host.is_empty() || host.contains([':', ' ']) {
        return String::new();
    }
    // Plain http is only ever a loopback dev stand-in.
    if scheme == "http" && !matches!(host.as_str(), "localhost" | "127.0.0.1") {
        return String::new();
    }
    match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

fn is_local_http_endpoint(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains(['@', '?', '#', '\\']) {
        return false;
    }
    let Some((host, port)) = authority.rsplit_once(':') else {
        return false;
    };
    matches!(host, "localhost" | "127.0.0.1") && port.parse::<u16>().is_ok_and(|port| port > 0)
}

/// Parse `TURNSTILE_HOSTNAMES` (comma-separated, lowercased). In
/// production a loopback hostname is rejected: a token minted on
/// `localhost` must never pass the hostname check on a live deploy —
/// a deploy that copied a dev allowlist would otherwise accept
/// tokens from a local widget. Outside production loopback hostnames
/// are allowed, so localhost Turnstile testing works. Fails at
/// startup (`from_env` returns `Err`, and `main` panics on it),
/// never silently. `env` uses the same `IRIS_ENV` value as
/// `turnstile_siteverify_endpoint` / `resend_api_endpoint`
/// (`"production"` = production).
fn parse_turnstile_hostnames(env: &str, raw: &str) -> anyhow::Result<Vec<String>> {
    let hostnames: Vec<String> = raw
        .split(',')
        .map(|h| h.trim().to_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if env.eq_ignore_ascii_case("production") {
        for host in &hostnames {
            if is_loopback_hostname(host) {
                return Err(anyhow::anyhow!(
                    "TURNSTILE_HOSTNAMES contains loopback hostname '{host}'; remove it — a Turnstile token minted on localhost must never be accepted in production"
                ));
            }
        }
    }
    Ok(hostnames)
}

/// Validate `STALWART_MANAGEMENT_URL` at startup. The admin client
/// sends the Stalwart admin credential (Basic auth) to this URL, so it
/// must stay loopback-only: an `http`/`https` scheme, a loopback host
/// (`127.0.0.0/8`, bracketed `::1`, or `localhost`), no embedded
/// userinfo, no query or fragment (either would swallow the `/jmap/`
/// path the admin client appends), and a port in range when one is
/// given. A bare IPv6 authority is not a valid HTTP URL, so it is
/// rejected in favour of the bracketed form; a bracketed IPv4
/// address is rejected too, since no URL parser accepts it even
/// though it reads as loopback. The whole value must also parse with
/// the same URL parser the admin HTTP client (reqwest) uses, so a
/// host no real parser accepts — e.g. `bad space.localhost`, which
/// slips past the `.localhost` suffix check — is rejected here
/// instead of failing every request later. Anything else fails
/// startup (`from_env` returns `Err`), never silently. The error
/// message never echoes the supplied value, so a rejected URL cannot
/// leak embedded credentials into startup logs. Pure so it can be
/// unit-tested without touching process env.
fn validate_stalwart_management_url(raw: &str) -> anyhow::Result<String> {
    let url = raw.trim();
    let err = || {
        anyhow::anyhow!(
            "STALWART_MANAGEMENT_URL must be an http(s) URL with a loopback host and no userinfo, e.g. http://127.0.0.1:8080"
        )
    };
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(err());
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(err());
    }
    // Authority is everything up to the first path/query/fragment mark.
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return Err(err());
    }
    // A query or fragment would swallow the `/jmap/` path the admin
    // client appends (`crates/mail/src/admin.rs`), so reject it even
    // though the authority itself is fine.
    if rest[authority_end..].contains(['?', '#']) {
        return Err(err());
    }
    // Split off the port, if any. A bracketed IPv6 literal keeps its
    // brackets here; a bare IPv6 literal is rejected outright (see
    // below). Anything else with one ':' is host:port.
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, after)) = bracketed.split_once(']') else {
            return Err(err());
        };
        // Brackets are only for IPv6 literals: `[127.0.0.1]` reads
        // as loopback below (the brackets strip off and the IPv4
        // parses) but no URL parser accepts it — reqwest rejects it
        // as an invalid IPv6 address — so every request would fail.
        // The same holds for any other bracketed non-IPv6 host such
        // as `[localhost]`, so the diagnostic names the general case.
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(anyhow::anyhow!(
                "STALWART_MANAGEMENT_URL has a bracketed host that is not a valid IPv6 address; brackets are only for IPv6 literals, e.g. http://127.0.0.1:8080"
            ));
        }
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return Err(err());
            };
            if !valid_port(port) {
                return Err(err());
            }
        }
        format!("[{host}]")
    } else if authority.matches(':').count() > 1 {
        // Bare IPv6 authority (e.g. `http://::1`): not a valid HTTP
        // URL, so reqwest would fail every request against it. Use
        // the bracketed form instead.
        return Err(anyhow::anyhow!(
            "STALWART_MANAGEMENT_URL has a bare IPv6 authority; use the bracketed form, e.g. http://[::1]:8080"
        ));
    } else if let Some((host, port)) = authority.split_once(':') {
        if !valid_port(port) {
            return Err(err());
        }
        host.to_string()
    } else {
        authority.to_string()
    };
    // The parse gate above strips ASCII tab/newline from the input
    // before parsing (WHATWG rule), so a tab inside the host would
    // still parse — as a different, shorter hostname. Reject any
    // whitespace or control character in the raw host outright, so
    // the hostname the validator sees is the one the client uses.
    if host
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(err());
    }
    if !is_loopback_hostname(&host.to_lowercase()) {
        return Err(err());
    }
    // Parse gate, last: the admin client hands this string to
    // reqwest, so it must parse with the same URL parser reqwest
    // uses. This rejects hosts no parser accepts (a space in the
    // host, ...) that the hand-rolled checks above would otherwise
    // let through. It runs after those checks so their specific
    // diagnostics (bare IPv6, bracketed non-IPv6) are kept. The
    // parsed URL is only a gate: the trimmed raw string is still
    // what is returned and handed to the client, so accepted URLs
    // keep their exact spelling.
    if url::Url::parse(url).is_err() {
        return Err(err());
    }
    Ok(url.to_string())
}

/// True when `port` is a usable listener port: all digits, fits in a
/// `u16`, and not 0 (port 0 is never a listener, matching
/// `is_local_http_endpoint` below).
fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port > 0)
}

/// True for hostnames that point at this machine: `localhost` (and
/// `*.localhost`), the whole `127.0.0.0/8` range, and IPv6 loopback
/// `::1` in any textual form (including `[::1]` and the expanded
/// `0:0:0:0:0:0:0:1`). `IpAddr::is_loopback` covers the IP forms;
/// the name forms need a string check.
fn is_loopback_hostname(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    // Bracketed IPv6 literal: "[::1]" does not parse as IpAddr.
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Siteverify endpoint for Turnstile token checks. Mirrors
/// `resend_api_endpoint`: production is pinned to Cloudflare's
/// official endpoint, so a misconfigured deploy can never POST the
/// secret key to an arbitrary host (and a mock answering
/// `success:true` can never disable the gate). Outside production an
/// override is honoured only with an `https://` scheme — an `http://`
/// override, a bare host, or no override all fall back to the
/// official endpoint.
fn turnstile_siteverify_endpoint(env: &str, override_url: Option<&str>) -> String {
    if env.eq_ignore_ascii_case("production") {
        return TURNSTILE_SITEVERIFY_URL.to_string();
    }
    match override_url
        .map(str::trim)
        .filter(|url| url.starts_with("https://") && url.len() > "https://".len())
    {
        Some(url) => url.to_string(),
        None => TURNSTILE_SITEVERIFY_URL.to_string(),
    }
}

fn resend_api_endpoint(env: &str, override_url: Option<&str>) -> String {
    const RESEND_URL: &str = "https://api.resend.com/emails";
    if env.eq_ignore_ascii_case("production") {
        return RESEND_URL.to_string();
    }
    match override_url
        .map(str::trim)
        .filter(|url| is_local_http_endpoint(url))
    {
        Some(url) => url.to_string(),
        None => RESEND_URL.to_string(),
    }
}

/// Brevo relay endpoint. Mirrors `resend_api_endpoint`: production
/// is pinned to Brevo's official send endpoint, so a misconfigured
/// deploy can never POST the secret key to an arbitrary host.
fn brevo_api_endpoint(env: &str, override_url: Option<&str>) -> String {
    const BREVO_URL: &str = "https://api.brevo.com/v3/smtp/email";
    if env.eq_ignore_ascii_case("production") {
        return BREVO_URL.to_string();
    }
    match override_url
        .map(str::trim)
        .filter(|url| is_local_http_endpoint(url))
    {
        Some(url) => url.to_string(),
        None => BREVO_URL.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_ignores_local_relay_override() {
        assert_eq!(
            resend_api_endpoint("production", Some("http://127.0.0.1:8765")),
            "https://api.resend.com/emails"
        );
    }

    #[test]
    fn development_uses_configured_local_relay_override() {
        assert_eq!(
            resend_api_endpoint("development", Some("http://127.0.0.1:8765")),
            "http://127.0.0.1:8765"
        );
    }

    #[test]
    fn brevo_production_ignores_local_relay_override() {
        assert_eq!(
            brevo_api_endpoint("production", Some("http://127.0.0.1:8765")),
            "https://api.brevo.com/v3/smtp/email"
        );
    }

    #[test]
    fn brevo_development_uses_configured_local_relay_override() {
        assert_eq!(
            brevo_api_endpoint("development", Some("http://127.0.0.1:8765")),
            "http://127.0.0.1:8765"
        );
    }

    #[test]
    fn brevo_rejects_localhost_userinfo_tricks_that_target_remote_hosts() {
        for url in [
            "http://localhost:8765@attacker.invalid/smtp/email",
            "http://127.0.0.1:8765@attacker.invalid/smtp/email",
        ] {
            assert_eq!(
                brevo_api_endpoint("development", Some(url)),
                "https://api.brevo.com/v3/smtp/email"
            );
        }
    }

    #[test]
    fn rejects_localhost_userinfo_tricks_that_target_remote_hosts() {
        for url in [
            "http://localhost:8765@attacker.invalid/emails",
            "http://127.0.0.1:8765@attacker.invalid/emails",
        ] {
            assert_eq!(
                resend_api_endpoint("development", Some(url)),
                "https://api.resend.com/emails"
            );
        }
    }

    #[test]
    fn turnstile_hostnames_reject_loopback() {
        // Production rejects every loopback form.
        for bad in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "foo.localhost",
            "127.0.0.1",
            "127.0.0.2",
            "127.9.9.9",
            "::1",
            "[::1]",
            "0:0:0:0:0:0:0:1",
        ] {
            assert!(
                parse_turnstile_hostnames("production", bad).is_err(),
                "{bad} must be rejected in production"
            );
        }
        // One loopback entry poisons the whole list in production.
        assert!(parse_turnstile_hostnames("production", "mail.example.com, localhost").is_err());
        // Outside production loopback hostnames are allowed, so
        // localhost Turnstile testing works.
        for env in ["development", "test", "staging"] {
            for host in ["localhost", "127.0.0.1", "::1", "[::1]"] {
                assert_eq!(
                    parse_turnstile_hostnames(env, host).unwrap(),
                    vec![host.to_string()],
                    "{host} must be allowed in {env}"
                );
            }
        }
        // Ordinary hostnames still parse (lowercased, trimmed).
        assert_eq!(
            parse_turnstile_hostnames("production", "mail.example.com, APP.Example.com ").unwrap(),
            vec!["mail.example.com", "app.example.com"]
        );
        // Empty stays empty (fails closed later, at verify time).
        assert!(parse_turnstile_hostnames("production", "")
            .unwrap()
            .is_empty());
        assert!(parse_turnstile_hostnames("production", " , ")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn production_pins_siteverify_to_cloudflare() {
        for override_url in [
            Some("https://mock.invalid/siteverify"),
            Some("http://127.0.0.1:8765"),
            Some("http://mock.invalid/siteverify"),
            None,
        ] {
            assert_eq!(
                turnstile_siteverify_endpoint("production", override_url),
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                "production must ignore {override_url:?}"
            );
        }
    }

    #[test]
    fn development_allows_only_https_siteverify_override() {
        assert_eq!(
            turnstile_siteverify_endpoint("development", Some("https://mock.invalid/siteverify")),
            "https://mock.invalid/siteverify"
        );
        // http (even loopback), bare hosts and empty all fall back.
        for bad in [
            "http://127.0.0.1:8765",
            "http://mock.invalid/siteverify",
            "mock.invalid",
            "https://",
            "",
        ] {
            assert_eq!(
                turnstile_siteverify_endpoint("development", Some(bad)),
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                "{bad} must fall back to the official endpoint"
            );
        }
        assert_eq!(
            turnstile_siteverify_endpoint("development", None),
            "https://challenges.cloudflare.com/turnstile/v0/siteverify"
        );
    }

    #[test]
    fn mail_content_origin_empty_means_disabled() {
        assert_eq!(normalize_mail_content_origin(None), "");
        assert_eq!(normalize_mail_content_origin(Some("")), "");
        assert_eq!(normalize_mail_content_origin(Some("   ")), "");
    }

    #[test]
    fn mail_content_origin_keeps_bare_https_origin() {
        assert_eq!(
            normalize_mail_content_origin(Some("https://mail-content.example.com")),
            "https://mail-content.example.com"
        );
        assert_eq!(
            normalize_mail_content_origin(Some("https://MAIL-Content.Example.COM")),
            "https://mail-content.example.com"
        );
    }

    #[test]
    fn mail_content_origin_rejects_paths_and_userinfo() {
        for bad in [
            "https://mail-content.example.com/",
            "https://mail-content.example.com/api",
            "https://mail-content.example.com?x=1",
            "https://user:pass@mail-content.example.com",
            "https://mail-content.example.com#frag",
            "mail-content.example.com",
            "ftp://mail-content.example.com",
        ] {
            assert_eq!(
                normalize_mail_content_origin(Some(bad)),
                "",
                "{bad} must fail closed"
            );
        }
    }

    #[test]
    fn mail_content_origin_http_only_for_loopback() {
        assert_eq!(
            normalize_mail_content_origin(Some("http://127.0.0.1:8000")),
            "http://127.0.0.1:8000"
        );
        assert_eq!(
            normalize_mail_content_origin(Some("http://localhost:5173")),
            "http://localhost:5173"
        );
        assert_eq!(
            normalize_mail_content_origin(Some("http://mail-content.example.com")),
            ""
        );
    }

    #[test]
    fn stalwart_management_url_accepts_loopback_forms() {
        for good in [
            "http://127.0.0.1:8080",
            "https://127.0.0.1:8080",
            "http://127.0.0.2:8080",
            "http://127.9.9.9:8080",
            "http://localhost:8080",
            "http://localhost",
            "http://127.0.0.1",
            "http://[::1]:8080",
            "http://[::1]",
        ] {
            assert!(
                validate_stalwart_management_url(good).is_ok(),
                "{good} must be accepted"
            );
        }
        // Surrounding whitespace is trimmed.
        assert_eq!(
            validate_stalwart_management_url("  http://127.0.0.1:8080  ").unwrap(),
            "http://127.0.0.1:8080"
        );
    }

    #[test]
    fn stalwart_management_url_error_never_echoes_credentials() {
        // A rejected URL may carry embedded credentials, and this error
        // is printed at startup by `Config::from_env().expect("config")`,
        // so the message must never contain the supplied value.
        for bad in [
            "http://user:s3cret-pass@127.0.0.1:8080",
            "http://admin:hunter2@example.com:8080",
        ] {
            let err = validate_stalwart_management_url(bad)
                .unwrap_err()
                .to_string();
            assert!(
                !err.contains("s3cret-pass") && !err.contains("hunter2"),
                "{bad} leaked its credential into the error: {err}"
            );
            assert!(
                !err.contains(bad),
                "error must not echo the rejected URL: {err}"
            );
            // The message still shows a correct example URL.
            assert!(
                err.contains("http://127.0.0.1:8080"),
                "error must show a correct example URL: {err}"
            );
        }
    }

    #[test]
    fn stalwart_management_url_rejects_query_and_fragment() {
        // The admin client appends `/jmap/` to this URL, so a query or
        // fragment would swallow that path and post to the wrong endpoint.
        for bad in [
            "http://127.0.0.1:8080?x=1",
            "http://127.0.0.1:8080/?x=1",
            "http://127.0.0.1:8080#frag",
            "http://127.0.0.1:8080/#frag",
            "http://127.0.0.1:8080/jmap?x=1",
            "http://localhost:8080/path?next=/jmap/",
        ] {
            assert!(
                validate_stalwart_management_url(bad).is_err(),
                "{bad} must be rejected"
            );
        }
        // A plain path is still accepted; only query/fragment are new
        // rejections here.
        assert!(validate_stalwart_management_url("http://127.0.0.1:8080/jmap").is_ok());
    }

    #[test]
    fn stalwart_management_url_rejects_out_of_range_ports() {
        for bad in [
            "http://127.0.0.1:65536",
            "http://127.0.0.1:99999",
            "http://[::1]:65536",
            "http://[::1]:99999",
            // Port 0 is never a listener (matches `is_local_http_endpoint`).
            "http://127.0.0.1:0",
            "http://[::1]:0",
        ] {
            assert!(
                validate_stalwart_management_url(bad).is_err(),
                "{bad} must be rejected"
            );
        }
        // Boundary: 65535 is the largest valid port.
        assert!(validate_stalwart_management_url("http://127.0.0.1:65535").is_ok());
        assert!(validate_stalwart_management_url("http://[::1]:65535").is_ok());
    }

    #[test]
    fn stalwart_management_url_rejects_bare_ipv6() {
        for bad in ["http://::1", "http://0:0:0:0:0:0:0:1", "http://::1:8080"] {
            let err = validate_stalwart_management_url(bad)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("[::1]"),
                "{bad} must point at the bracketed form: {err}"
            );
        }
        // The bracketed forms stay accepted.
        assert!(validate_stalwart_management_url("http://[::1]:8080").is_ok());
        assert!(validate_stalwart_management_url("http://[::1]").is_ok());
    }

    #[test]
    fn stalwart_management_url_rejects_bracketed_ipv4() {
        // `[127.0.0.1]` reads as loopback (the brackets strip off
        // and the IPv4 parses) but no URL parser accepts it:
        // reqwest rejects it as an invalid IPv6 address, so a URL
        // that passed validation would fail every request.
        for bad in ["http://[127.0.0.1]:8080", "http://[127.0.0.1]"] {
            let err = validate_stalwart_management_url(bad)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("http://127.0.0.1:8080"),
                "{bad} must point at the unbracketed form: {err}"
            );
        }
        // The diagnostic names the general case, so a bracketed
        // non-IPv6 hostname gets an accurate message too.
        let err = validate_stalwart_management_url("http://[localhost]:8080")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("bracketed host that is not a valid IPv6 address"),
            "[localhost] must get the general bracketed-host diagnostic: {err}"
        );
        // The bracketed IPv6 forms stay accepted.
        assert!(validate_stalwart_management_url("http://[::1]:8080").is_ok());
        assert!(validate_stalwart_management_url("http://[::1]").is_ok());
    }

    #[test]
    fn stalwart_management_url_rejects_whitespace_in_host() {
        // `bad space.localhost` ends with `.localhost`, so the suffix
        // check alone lets it through — but no URL parser accepts a
        // space in the host (Node and reqwest's `url` crate both
        // reject it), so a URL that passed validation would fail
        // every request. The validator now gates on the same parser
        // the admin HTTP client uses.
        for bad in [
            "http://bad space.localhost:8080",
            "http://bad space.localhost",
            // A tab is stripped by the WHATWG parser before parsing,
            // so the parse gate alone would accept this as
            // `badspace.localhost`; the raw host is rejected outright
            // instead, so the validated hostname is the one used.
            "http://bad\tspace.localhost:8080",
            "http://bad\nspace.localhost:8080",
        ] {
            assert!(
                validate_stalwart_management_url(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
        // The plain `.localhost` forms stay accepted.
        assert!(validate_stalwart_management_url("http://foo.localhost:8080").is_ok());
        assert!(validate_stalwart_management_url("http://localhost:8080").is_ok());
    }

    #[test]
    fn stalwart_management_url_rejects_non_loopback_and_userinfo() {
        for bad in [
            "",
            "127.0.0.1:8080",
            "ftp://127.0.0.1:8080",
            "http://",
            "http://example.com:8080",
            "http://192.168.1.1:8080",
            "http://10.0.0.1:8080",
            "http://stalwart:8080",
            "http://[::2]:8080",
            "http://user:pass@127.0.0.1:8080",
            "http://127.0.0.1:8080@attacker.invalid/",
            "http://localhost:8080@attacker.invalid/",
            "http://127.0.0.1:abc/",
            "http://127.0.0.1:/",
            "http://[::1/",
            "https://attacker.invalid@127.0.0.1:8080",
        ] {
            assert!(
                validate_stalwart_management_url(bad).is_err(),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn stalwart_admin_needs_both_user_and_password() {
        assert!(stalwart_admin_configured("admin", "secret"));
        assert!(!stalwart_admin_configured("", "secret"));
        assert!(!stalwart_admin_configured("   ", "secret"));
        assert!(!stalwart_admin_configured("admin", ""));
        assert!(!stalwart_admin_configured("", ""));
    }

    #[test]
    fn heartbeat_mailbox_needs_both_user_and_password() {
        assert!(heartbeat_mailbox_configured("hb@example.test", "secret"));
        assert!(!heartbeat_mailbox_configured("", "secret"));
        assert!(!heartbeat_mailbox_configured("   ", "secret"));
        assert!(!heartbeat_mailbox_configured("hb@example.test", ""));
        assert!(!heartbeat_mailbox_configured("", ""));
    }

    #[test]
    fn admin_emails_parse_lowercase_trim_and_drop_empty() {
        assert_eq!(
            parse_admin_emails("Admin@Example.com , ops@example.com,, "),
            vec!["admin@example.com", "ops@example.com"]
        );
        assert!(parse_admin_emails("").is_empty());
        assert!(parse_admin_emails(" , ").is_empty());
    }

    #[test]
    fn admin_check_is_case_insensitive_and_fails_closed() {
        let list = parse_admin_emails("admin@example.com");
        assert!(is_admin_email(&list, "admin@example.com"));
        assert!(is_admin_email(&list, "Admin@Example.COM"));
        assert!(is_admin_email(&list, "  admin@example.com  "));
        assert!(!is_admin_email(&list, "other@example.com"));
        assert!(!is_admin_email(&list, ""));
        // An empty allow-list never matches anyone.
        assert!(!is_admin_email(&[], "admin@example.com"));
    }

    #[test]
    fn resolve_env_var_prefers_primary_over_deprecated() {
        assert_eq!(
            resolve_env_var(Some("new".into()), Some("old".into())),
            "new"
        );
        // An empty primary is treated as unset, so the fallback still applies.
        assert_eq!(
            resolve_env_var(Some(String::new()), Some("old".into())),
            "old"
        );
        assert_eq!(resolve_env_var(None, Some("old".into())), "old");
        assert_eq!(resolve_env_var(None, None), "");
        assert_eq!(resolve_env_var(Some("new".into()), None), "new");
    }
}
