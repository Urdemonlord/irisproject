use chrono::{Duration, Utc};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub mod totp;

pub const SESSION_DAYS: i64 = 30;
pub const COOKIE_NAME: &str = "iris_session";
pub const CSRF_COOKIE: &str = "iris_csrf";
pub const CSRF_HEADER: &str = "x-csrf-token";

/// Random opaque token (UUIDv4 = 122 random bits). Only its hash is stored.
pub fn new_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

pub fn hash_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Newly issued integration key. Expose `token` once; never log or persist it in plaintext.
/// Intentionally does not implement `Debug` to reduce accidental secret disclosure.
pub struct GeneratedApiKey {
    pub key_id: String,
    pub token: String,
    pub token_hash: String,
}

/// Parsed bearer key metadata. Contains no plaintext secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedApiKey {
    pub key_id: String,
    pub token_hash: String,
}

pub fn generate_api_key() -> GeneratedApiKey {
    let mut secret = [0u8; 32];
    SystemRandom::new().fill(&mut secret).expect("rng");
    let secret_hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let key_id = Uuid::new_v4().simple().to_string();
    let token = format!("iris1_{key_id}_{secret_hex}");
    let token_hash = hash_token(&token);
    GeneratedApiKey {
        key_id,
        token,
        token_hash,
    }
}

pub fn parse_api_key(token: &str) -> Option<ParsedApiKey> {
    let mut parts = token.split('_');
    let prefix = parts.next()?;
    let key_id = parts.next()?;
    let secret = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if prefix != "iris1" {
        return None;
    }
    if key_id.len() != 32 || secret.len() != 64 {
        return None;
    }
    if !key_id
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || !secret
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let token_hash = hash_token(token);
    Some(ParsedApiKey {
        key_id: key_id.to_string(),
        token_hash,
    })
}

/// Newly issued agent key: `iris_agent_<key_id>_<secret64hex>`.
/// Same shape rules as the integration key, distinct prefix so the
/// two key families can never be confused at a parser. Expose
/// `token` once; only `token_hash` and `last4` are stored.
pub struct GeneratedAgentKey {
    pub key_id: String,
    pub token: String,
    pub token_hash: String,
    pub last4: String,
}

pub fn generate_agent_key() -> GeneratedAgentKey {
    let mut secret = [0u8; 32];
    SystemRandom::new().fill(&mut secret).expect("rng");
    let secret_hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let key_id = Uuid::new_v4().simple().to_string();
    let token = format!("iris_agent_{key_id}_{secret_hex}");
    let token_hash = hash_token(&token);
    let last4 = secret_hex[secret_hex.len() - 4..].to_string();
    GeneratedAgentKey {
        key_id,
        token,
        token_hash,
        last4,
    }
}

/// Parse an agent token. Returns the key id and the hash of the
/// whole token; the caller compares the hash with `ct_eq` against
/// the stored row. Anything malformed is `None` (generic 401).
pub fn parse_agent_key(token: &str) -> Option<ParsedApiKey> {
    let mut parts = token.split('_');
    if parts.next()? != "iris" || parts.next()? != "agent" {
        return None;
    }
    let key_id = parts.next()?;
    let secret = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if key_id.len() != 32 || secret.len() != 64 {
        return None;
    }
    if !key_id
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || !secret
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    Some(ParsedApiKey {
        key_id: key_id.to_string(),
        token_hash: hash_token(token),
    })
}

pub fn expiry_at() -> chrono::DateTime<Utc> {
    Utc::now() + Duration::days(SESSION_DAYS)
}

pub fn expiry() -> String {
    expiry_at().to_rfc3339()
}

pub fn now() -> String {
    Utc::now().to_rfc3339()
}

/// Extract a named cookie from a raw Cookie header.
pub fn cookie<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header
        .split(';')
        .map(str::trim)
        .find_map(|c| c.strip_prefix(name)?.strip_prefix('='))
}

/// Extract the session token from a raw Cookie header.
pub fn token_from_cookie(header: &str) -> Option<&str> {
    cookie(header, COOKIE_NAME)
}

/// Constant-time equality for secrets of public length.
pub fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// Double-submit CSRF: unsafe requests must echo the `iris_csrf` cookie in `X-CSRF-Token`.
pub fn csrf_ok(cookie_header: Option<&str>, header_token: Option<&str>) -> bool {
    match (
        cookie_header.and_then(|c| cookie(c, CSRF_COOKIE)),
        header_token,
    ) {
        (Some(c), Some(h)) => c.len() == 64 && ct_eq(c, h),
        _ => false,
    }
}

/// Readable by JS (not HttpOnly) so the SPA can echo it; SameSite=Strict keeps it first-party.
pub fn set_csrf_cookie(token: &str, secure: bool) -> String {
    format!(
        "{CSRF_COOKIE}={token}; Path=/; SameSite=Strict; Max-Age={}{}",
        SESSION_DAYS * 86400,
        if secure { "; Secure" } else { "" }
    )
}

/// Mail credential sealed with a key derived from the session cookie token. The DB only holds
/// the token hash, so a DB dump alone cannot recover the mail credential.
fn session_key(server_secret: &str, token: &str) -> LessSafeKey {
    let k = Sha256::digest(format!("iris-cred-v1:{server_secret}:{token}").as_bytes());
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &k).expect("32-byte key"))
}

/// Key for sealing values the server must open on its own later (pending
/// sends): derived from the server secret alone, so no session token is
/// needed at dispatch time. Distinct domain from `session_key`, so a
/// session-sealed value can never be opened as a server-sealed one.
fn server_key(server_secret: &str) -> LessSafeKey {
    let k = Sha256::digest(format!("iris-pending-v1:{server_secret}").as_bytes());
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &k).expect("32-byte key"))
}

fn seal_with(key: &LessSafeKey, plaintext: &str) -> String {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).expect("rng");
    let mut buf = plaintext.as_bytes().to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf)
        .expect("seal");
    nonce
        .iter()
        .chain(&buf)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn open_with(key: &LessSafeKey, sealed: &str) -> Option<String> {
    let bytes: Vec<u8> = (0..sealed.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(sealed.get(i..i + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    if bytes.len() < NONCE_LEN + 16 {
        return None;
    }
    let (nonce, ct) = bytes.split_at(NONCE_LEN);
    let mut ct = ct.to_vec();
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    let pt = key.open_in_place(nonce, Aad::empty(), &mut ct).ok()?;
    String::from_utf8(pt.to_vec()).ok()
}

pub fn seal(server_secret: &str, token: &str, plaintext: &str) -> String {
    seal_with(&session_key(server_secret, token), plaintext)
}

pub fn open(server_secret: &str, token: &str, sealed: &str) -> Option<String> {
    open_with(&session_key(server_secret, token), sealed)
}

/// Seal a value the background dispatcher opens later without a session
/// token (a pending send's mail credential). The sealed row lives at most
/// until dispatch, undo, or the retry deadline, and is deleted with it.
pub fn seal_server(server_secret: &str, plaintext: &str) -> String {
    seal_with(&server_key(server_secret), plaintext)
}

pub fn open_server(server_secret: &str, sealed: &str) -> Option<String> {
    open_with(&server_key(server_secret), sealed)
}

/// Key for sealing a user's TOTP secret: derived from the server
/// secret alone, because sign-in must open it before any session
/// exists. Distinct domain from `session_key` and `server_key`, so
/// a value sealed for one purpose can never be opened as another.
/// A database dump without the server secret cannot mint codes.
fn totp_key(server_secret: &str) -> LessSafeKey {
    let k = Sha256::digest(format!("iris-totp-v1:{server_secret}").as_bytes());
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &k).expect("32-byte key"))
}

/// Seal a TOTP secret for storage in `user_totp.secret_sealed`.
/// The plaintext is the hex of the raw secret bytes.
pub fn seal_totp(server_secret: &str, plaintext: &str) -> String {
    seal_with(&totp_key(server_secret), plaintext)
}

/// Open a sealed TOTP secret. `None` on a wrong server secret or
/// a tampered value; callers fail closed.
pub fn open_totp(server_secret: &str, sealed: &str) -> Option<String> {
    open_with(&totp_key(server_secret), sealed)
}

/// Key for sealing a mailbox credential behind an agent token:
/// derived from the server secret AND the full agent token, so
/// neither a database dump nor the token alone (without the
/// server secret) can open it. Distinct domain from every other
/// sealing, so values never cross purposes.
fn agent_key(server_secret: &str, token: &str) -> LessSafeKey {
    let k = Sha256::digest(format!("iris-agent-v1:{server_secret}:{token}").as_bytes());
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &k).expect("32-byte key"))
}

/// Seal the owner's mailbox credential for one agent key at
/// creation (or rotation, which reseals under the new token).
pub fn seal_agent(server_secret: &str, token: &str, plaintext: &str) -> String {
    seal_with(&agent_key(server_secret, token), plaintext)
}

/// Open an agent-sealed mailbox credential. `None` on a wrong
/// token, wrong server secret, or tampered value; fail closed.
pub fn open_agent(server_secret: &str, token: &str, sealed: &str) -> Option<String> {
    open_with(&agent_key(server_secret, token), sealed)
}

pub fn set_cookie(token: &str, secure: bool) -> String {
    format!(
        "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
        SESSION_DAYS * 86400,
        if secure { "; Secure" } else { "" }
    )
}

pub fn clear_cookie() -> String {
    format!("{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cookie_and_hash() {
        assert_eq!(token_from_cookie("a=1; iris_session=abc; b=2"), Some("abc"));
        assert_eq!(token_from_cookie("iris_sessionx=abc"), None);
        assert_eq!(hash_token("x").len(), 64);
        assert_ne!(new_token(), new_token());
    }

    #[test]
    fn csrf_double_submit() {
        let t = new_token();
        let c = format!("x=1; {CSRF_COOKIE}={t}");
        assert!(csrf_ok(Some(&c), Some(&t)));
        assert!(!csrf_ok(Some(&c), Some(&new_token())));
        assert!(!csrf_ok(Some(&c), None));
        assert!(!csrf_ok(None, Some(&t)));
        assert!(!csrf_ok(Some("iris_csrf=short"), Some("short")));
    }

    #[test]
    fn seal_roundtrip_and_binding() {
        let tok = new_token();
        let s = seal("srv", &tok, "app_secret");
        assert_eq!(open("srv", &tok, &s).as_deref(), Some("app_secret"));
        assert_eq!(open("srv", &new_token(), &s), None); // other session token
        assert_eq!(open("other", &tok, &s), None); // other server secret
        assert_eq!(open("srv", &tok, &s[..s.len() - 2]), None); // tampered
        assert_ne!(s, seal("srv", &tok, "app_secret")); // random nonce
    }

    #[test]
    fn server_seal_roundtrip_and_binding() {
        let s = seal_server("srv", "app_secret");
        assert_eq!(open_server("srv", &s).as_deref(), Some("app_secret"));
        assert_eq!(open_server("other", &s), None); // other server secret
        assert_eq!(open_server("srv", &s[..s.len() - 2]), None); // tampered
        assert_ne!(s, seal_server("srv", "app_secret")); // random nonce
                                                         // The two sealings are different domains: neither opens the other's values.
        let session_sealed = seal("srv", "tok", "app_secret");
        assert_eq!(open_server("srv", &session_sealed), None);
        assert_eq!(open("srv", "tok", &s), None);
    }

    #[test]
    fn totp_seal_roundtrip_and_domain_separation() {
        let s = seal_totp("srv", "00112233");
        assert_eq!(open_totp("srv", &s).as_deref(), Some("00112233"));
        assert_eq!(open_totp("other", &s), None);
        assert_eq!(open_totp("srv", &s[..s.len() - 2]), None);
        // Distinct domains: neither other sealing opens a TOTP value.
        assert_eq!(open_server("srv", &s), None);
        assert_eq!(open("srv", "tok", &s), None);
        assert_eq!(open_totp("srv", &seal_server("srv", "00112233")), None);
    }

    #[test]
    fn agent_key_roundtrip_and_domain_separation() {
        let generated = generate_agent_key();
        assert_eq!(generated.key_id.len(), 32);
        assert!(generated.token.starts_with("iris_agent_"));
        assert_eq!(generated.token_hash, hash_token(&generated.token));
        assert!(generated.token.ends_with(&generated.last4));
        assert_eq!(generated.last4.len(), 4);
        let parsed = parse_agent_key(&generated.token).expect("valid agent key parses");
        assert_eq!(parsed.key_id, generated.key_id);
        assert_eq!(parsed.token_hash, generated.token_hash);
        // The two key families never parse as each other.
        assert!(parse_api_key(&generated.token).is_none());
        assert!(parse_agent_key(&generate_api_key().token).is_none());
        let key_id = "a".repeat(32);
        let secret = "b".repeat(64);
        for token in [
            String::new(),
            format!("iris_agent_{}_{}", "a".repeat(31), secret),
            format!("iris_agent_{key_id}_{}", "b".repeat(63)),
            format!("iris_agent_{key_id}_{secret}_extra"),
            format!("iris_agent_{}_{secret}", key_id.to_uppercase()),
        ] {
            assert!(parse_agent_key(&token).is_none(), "accepted: {token}");
        }
        // Sealed credential opens only under its own token + secret.
        let sealed = seal_agent("srv", &generated.token, "app_secret");
        assert_eq!(
            open_agent("srv", &generated.token, &sealed).as_deref(),
            Some("app_secret")
        );
        assert_eq!(
            open_agent("srv", &generate_agent_key().token, &sealed),
            None
        );
        assert_eq!(open_agent("other", &generated.token, &sealed), None);
        assert_eq!(open("srv", &generated.token, &sealed), None);
        assert_eq!(open_server("srv", &sealed), None);
    }

    #[test]
    fn integration_api_key_roundtrip_and_rejects_malformed_tokens() {
        let generated = generate_api_key();
        assert_eq!(generated.key_id.len(), 32);
        assert!(generated
            .key_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_eq!(generated.token_hash, hash_token(&generated.token));

        let parts: Vec<_> = generated.token.split('_').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "iris1");
        assert_eq!(parts[1], generated.key_id);
        assert_eq!(parts[2].len(), 64);
        assert!(parts[2]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));

        let parsed = parse_api_key(&generated.token).expect("valid generated key parses");
        assert_eq!(parsed.key_id, generated.key_id);
        assert_eq!(parsed.token_hash, generated.token_hash);
        assert_ne!(generated.token, generate_api_key().token);

        let key_id = "a".repeat(32);
        let secret = "b".repeat(64);
        let valid = format!("iris1_{key_id}_{secret}");
        let malformed = [
            String::new(),
            "nope".to_string(),
            "iris1_bad".to_string(),
            format!("iris2_{key_id}_{secret}"),
            format!("iris1_{}_{}", "a".repeat(31), secret),
            format!("iris1_{key_id}_{}", "b".repeat(63)),
            format!("iris1_{}_{}", key_id.to_uppercase(), secret),
            format!("iris1_{key_id}_B{}", &secret[1..]),
            format!("iris1_{key_id}_{}x", secret),
            format!("{valid}_extra"),
        ];
        for token in malformed {
            assert!(
                parse_api_key(&token).is_none(),
                "accepted malformed token: {token}"
            );
        }
        assert!(parse_api_key(&valid).is_some());
    }
}
