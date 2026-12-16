//! TOTP second factor primitives (RFC 4226 HOTP, RFC 6238 TOTP)
//! and recovery codes. Pure functions plus the CSPRNG draws; the
//! database and HTTP layers live in `iris-database::two_factor`
//! and the API `two_factor` module.
//!
//! Parameters are the interoperable defaults every authenticator
//! app speaks: SHA-1, 6 digits, 30-second period. Stalwart's own
//! TOTP accepts the same `otpauth://` URL shape (secret at least
//! 128 bits); IRIS generates a 160-bit secret. HMAC-SHA1 comes
//! from `ring`, already in the tree for AEAD and the CSPRNG, so
//! this adds no dependency. SHA-1 here is the RFC 6238 MAC, not a
//! collision-resistance claim.

use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};

/// TOTP period in seconds.
pub const PERIOD_SECS: i64 = 30;
/// Digits in one code.
pub const DIGITS: u32 = 6;
/// Secret length in bytes (160 bits, 32 base32 characters).
pub const SECRET_BYTES: usize = 20;
/// Recovery codes issued at confirm time.
pub const RECOVERY_CODE_COUNT: usize = 10;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// A fresh TOTP shared secret. Shown once at enroll (base32 and
/// inside the `otpauth://` URL); stored only sealed.
pub fn generate_secret() -> [u8; SECRET_BYTES] {
    let mut secret = [0u8; SECRET_BYTES];
    SystemRandom::new().fill(&mut secret).expect("rng");
    secret
}

/// RFC 4648 base32, uppercase, no padding: the form authenticator
/// apps accept in a manually typed secret and in `otpauth://`.
pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    for chunk in bytes.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let n = u64::from_be_bytes([0, 0, 0, buf[0], buf[1], buf[2], buf[3], buf[4]]);
        let chars = match chunk.len() {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 8,
        };
        for i in 0..chars {
            let shift = 35 - 5 * i;
            out.push(BASE32[((n >> shift) & 31) as usize] as char);
        }
    }
    out
}

/// The `otpauth://totp/...` URL an authenticator app reads from a
/// QR code or a paste. Label is `issuer:account`; neither part may
/// contain `:` (the account is an email address, the issuer is the
/// fixed product name), and the `issuer` parameter repeats it, as
/// Stalwart's accepted-URL rules require when both are present.
pub fn otpauth_url(issuer: &str, account: &str, secret: &[u8]) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        issuer,
        account,
        base32_encode(secret),
        issuer,
        DIGITS,
        PERIOD_SECS
    )
}

/// HOTP value for one counter (RFC 4226 section 5.3 dynamic
/// truncation), formatted zero-padded to `DIGITS`.
pub fn code_at(secret: &[u8], step: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &(step as u64).to_be_bytes());
    let bytes = tag.as_ref();
    let offset = (bytes[bytes.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(bytes[offset]) & 0x7f) << 24)
        | (u32::from(bytes[offset + 1]) << 16)
        | (u32::from(bytes[offset + 2]) << 8)
        | u32::from(bytes[offset + 3]);
    format!(
        "{:0width$}",
        binary % 10u32.pow(DIGITS),
        width = DIGITS as usize
    )
}

/// The time step containing `now_unix`.
pub fn step_at(now_unix: i64) -> i64 {
    now_unix.div_euclid(PERIOD_SECS)
}

/// Verify a presented code at `now_unix`. Accepts the previous,
/// current and next step (one period of clock skew either way,
/// the same window Stalwart accepts), but only a step strictly
/// greater than `last_used_step`: the returned step must be
/// claimed atomically by the caller, so a code that was already
/// accepted, at sign-in or at enroll confirm, never works twice.
/// Returns the matched step, or `None` for a wrong, malformed or
/// replayed code. Comparison is constant-time per candidate.
pub fn verify(secret: &[u8], code: &str, now_unix: i64, last_used_step: i64) -> Option<i64> {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = step_at(now_unix);
    let mut matched = None;
    for step in [current - 1, current, current + 1] {
        if step > last_used_step && crate::ct_eq(&code_at(secret, step), code) {
            matched = Some(step);
        }
    }
    matched
}

/// One recovery code: 12 characters from an unambiguous alphabet
/// (no 0/O, 1/I/L) in three groups of four, about 59 bits. Shown
/// once at confirm; only its hash is stored.
pub fn generate_recovery_codes() -> Vec<String> {
    const ALPHABET: &[u8; 31] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    while codes.len() < RECOVERY_CODE_COUNT {
        let mut raw = [0u8; 12];
        SystemRandom::new().fill(&mut raw).expect("rng");
        // Rejection sampling: 248 is the largest multiple of 31
        // that fits a byte, so bytes at or above it are redrawn
        // instead of biasing the first characters.
        if raw.iter().any(|b| *b >= 248) {
            continue;
        }
        let chars: String = raw
            .iter()
            .map(|b| ALPHABET[(*b % 31) as usize] as char)
            .collect();
        let code = format!("{}-{}-{}", &chars[0..4], &chars[4..8], &chars[8..12]);
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    codes
}

/// Canonical form for hashing and lookup: uppercase, grouping
/// dashes and spaces removed, so a code typed in lower case or
/// without dashes still matches the one that was shown.
pub fn normalize_recovery_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// True when the presented value is shaped like a recovery code
/// (12 normalized characters) rather than a 6-digit TOTP code.
/// Sign-in accepts either in the same field.
pub fn looks_like_recovery_code(code: &str) -> bool {
    normalize_recovery_code(code).len() == 12
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4226 Appendix D secret and HOTP values (6 digits).
    #[test]
    fn hotp_rfc4226_vectors() {
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (step, want) in expected.iter().enumerate() {
            assert_eq!(&code_at(secret, step as i64), want, "step {step}");
        }
    }

    /// RFC 6238 Appendix B SHA-1 vectors (8 digits there; the
    /// 6-digit code is the same value mod 10^6).
    #[test]
    fn totp_rfc6238_vectors() {
        let secret = b"12345678901234567890";
        for (now, want8) in [
            (59i64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            assert_eq!(code_at(secret, step_at(now)), want8[2..], "now {now}");
        }
    }

    #[test]
    fn base32_rfc4648_vectors() {
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"fo"), "MZXQ");
        assert_eq!(base32_encode(b"foo"), "MZXW6");
        assert_eq!(base32_encode(b"foob"), "MZXW6YQ");
        assert_eq!(base32_encode(b"fooba"), "MZXW6YTB");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_encode(&[0u8; SECRET_BYTES]).len(), 32);
    }

    #[test]
    fn verify_window_and_replay() {
        let secret = b"12345678901234567890";
        let now = 1_234_567_890;
        let step = step_at(now);
        // Current, previous and next step all verify.
        for s in [step - 1, step, step + 1] {
            assert_eq!(verify(secret, &code_at(secret, s), now, 0), Some(s));
        }
        // Two steps away does not.
        assert_eq!(verify(secret, &code_at(secret, step - 2), now, 0), None);
        assert_eq!(verify(secret, &code_at(secret, step + 2), now, 0), None);
        // Replay: a step at or below the last used step is refused,
        // even inside the window.
        assert_eq!(verify(secret, &code_at(secret, step), now, step), None);
        assert_eq!(verify(secret, &code_at(secret, step - 1), now, step), None);
        assert_eq!(
            verify(secret, &code_at(secret, step + 1), now, step),
            Some(step + 1)
        );
        // Malformed codes never verify.
        for bad in ["", "12345", "1234567", "abcdef", "12 456"] {
            assert_eq!(verify(secret, bad, now, 0), None, "{bad:?}");
        }
        // A wrong 6-digit code does not verify. Pick one that is
        // none of the three window codes.
        let window: Vec<String> = [step - 1, step, step + 1]
            .iter()
            .map(|s| code_at(secret, *s))
            .collect();
        let wrong = (0..1_000_000)
            .map(|n| format!("{n:06}"))
            .find(|c| !window.contains(c))
            .unwrap();
        assert_eq!(verify(secret, &wrong, now, 0), None);
    }

    #[test]
    fn recovery_codes_shape_and_normalize() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        let mut sorted = codes.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), RECOVERY_CODE_COUNT, "codes are distinct");
        for code in &codes {
            assert_eq!(code.len(), 14, "{code}");
            assert!(looks_like_recovery_code(code));
            assert_eq!(normalize_recovery_code(code).len(), 12);
            assert_eq!(
                normalize_recovery_code(&code.to_lowercase().replace('-', " ")),
                normalize_recovery_code(code)
            );
        }
        assert!(!looks_like_recovery_code("123456"));
        assert_ne!(generate_secret(), generate_secret());
        let url = otpauth_url("IRIS", "alice@x.id", &[0u8; SECRET_BYTES]);
        assert!(
            url.starts_with("otpauth://totp/IRIS:alice@x.id?secret="),
            "{url}"
        );
        assert!(
            url.contains("&issuer=IRIS&algorithm=SHA1&digits=6&period=30"),
            "{url}"
        );
    }
}
