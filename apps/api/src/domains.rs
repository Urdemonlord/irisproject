//! Company domains and DNS health (Slice 4): the domain wizard.
//!
//! An owner/admin adds a domain; IRIS creates it in Stalwart (or
//! adopts the existing Stalwart domain) with server defaults:
//! automatic DKIM, manual DNS. The records the company must
//! publish are read fresh from the domain's server-set
//! `dnsZoneFile`, never composed by IRIS, so DKIM selectors and
//! public keys always match what Stalwart signs with. The DKIM
//! private key never leaves Stalwart and never appears here.
//!
//! IRIS never writes the company DNS. It only reads public DNS
//! through one fixed DNS-over-HTTPS resolver and reports each
//! record as ok, wrong, missing, or error. A resolver failure is
//! `error`, never `wrong`: the record may be fine, IRIS just
//! could not see it. The resolver target is a constant, never
//! user input, and the domain name is validated strictly before
//! it reaches a query, so this endpoint cannot be aimed at
//! internal names or arbitrary hosts.
//!
//! Role rules follow Slice 2/3: members get 403, owner/admin
//! manage domains. Adding a domain and running a check are
//! audited. Live Stalwart domain creation and the exact
//! `dnsZoneFile` rendering are UNVERIFIED; tests use a fake
//! management server and a fake resolver.

use crate::admin::require_admin;
use crate::company::{actor_now, admin_client};
use crate::{audit, ApiError, ApiResult, AppState, CurrentUser, S};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use iris_auth as auth;
use iris_database::admin as admin_db;
use iris_database::domains as domains_db;
use iris_mail::MailError;
use serde::Deserialize;
use serde_json::json;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// The one public resolver DNS checks use. Fixed on purpose:
/// user input never chooses where queries go.
const DOH_RESOLVER_URL: &str = "https://cloudflare-dns.com/dns-query";
/// Per-query bound so a dead resolver cannot hang the request.
/// Queries run sequentially; the record set is small (under a
/// dozen), so the worst case stays bounded too.
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// Total budget for the informational PTR diagnostic, A query
/// included. PTR must not delay the required-record result by
/// one timeout per address.
const PTR_TOTAL_TIMEOUT: Duration = Duration::from_secs(6);
/// Suggested TTL shown when the zone file carries none.
const DEFAULT_TTL: u32 = 3600;
/// Suffixes that must never be added as a company domain:
/// reserved, internal, or test names.
const BLOCKED_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "lan",
    "home",
    "corp",
    "intranet",
    "private",
    "localdomain",
    "test",
    "example",
    "invalid",
    // Special-use names that are never a company domain:
    // .onion and .alt are not DNS, .arpa is infrastructure
    // (in-addr.arpa, ip6.arpa, home.arpa).
    "onion",
    "alt",
    "arpa",
];

/// Reserved second-level names (RFC 2606): example.com and
/// friends, including subdomains, are never a real company.
const RESERVED_DOMAINS: &[&str] = &["example.com", "example.net", "example.org"];

/// Strict domain validation for wizard input. Returns the
/// normalized name (lowercase, no trailing dot) or `None`.
/// Rejects IPs, single labels, underscores, empty or oversized
/// labels, hyphen edges, numeric TLDs, and internal suffixes.
pub(crate) fn valid_domain(input: &str) -> Option<String> {
    // Strip at most one root dot: company.id. is fine,
    // company.id.. is malformed and the empty-label check
    // below must reject it.
    let trimmed = input.trim();
    let name = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 || name.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return None;
        }
    }
    let tld = labels[labels.len() - 1];
    // Alphabetic TLD, or a punycode TLD (xn--...) so IDN
    // domains entered in punycode form are accepted.
    let tld_ok = tld.len() >= 2
        && (tld.chars().all(|c| c.is_ascii_alphabetic())
            || (tld.starts_with("xn--") && tld.len() > 4));
    if !tld_ok {
        return None;
    }
    if BLOCKED_SUFFIXES.contains(&tld) {
        return None;
    }
    if RESERVED_DOMAINS
        .iter()
        .any(|r| name == *r || name.ends_with(&format!(".{r}")))
    {
        return None;
    }
    Some(name)
}

/// One record the company must publish, as Stalwart computed it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ExpectedRecord {
    /// mx | spf | dkim | dmarc | mta_sts | tls_rpt | caa
    pub kind: String,
    pub host: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub value: String,
    pub ttl: u32,
    pub required: bool,
}

fn classify(host: &str, record_type: &str, value: &str) -> Option<(&'static str, bool)> {
    match record_type {
        "MX" => Some(("mx", true)),
        "CAA" => Some(("caa", false)),
        "TXT" => {
            let lower = value.to_ascii_lowercase();
            if lower.starts_with("v=spf1") {
                Some(("spf", true))
            } else if host.contains("._domainkey.") || host.contains("._domainkey") {
                Some(("dkim", true))
            } else if host.starts_with("_dmarc.") {
                Some(("dmarc", true))
            } else if host.starts_with("_mta-sts.") {
                Some(("mta_sts", false))
            } else if host.starts_with("_smtp._tls.") {
                Some(("tls_rpt", false))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Splits one zone-file logical line into tokens, honoring
/// double-quoted strings (kept as one token, quotes retained)
/// and `;` comments outside quotes.
fn zone_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            // BIND escape: \" inside a string and \; outside one
            // are literal characters, not syntax.
            '\\' => {
                cur.push(c);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            ';' if !in_quotes => break,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Joins the quoted chunks of a TXT value: `"a" "b"` becomes
/// `ab`, as DNS concatenates character-strings.
fn txt_value(tokens: &[String]) -> String {
    let mut out = String::new();
    for token in tokens {
        if token.len() >= 2 && token.starts_with('"') && token.ends_with('"') {
            out.push_str(&unescape_bind(&token[1..token.len() - 1]));
        } else {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(token);
        }
    }
    out
}

/// Resolves BIND backslash escapes in a quoted string value.
fn unescape_bind(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(next) => out.push(next),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// BIND TTL: bare seconds, or number+unit groups (`1h`,
/// `1h30m`, `2w`). `None` when the token is not a TTL.
fn parse_ttl(token: &str) -> Option<u32> {
    if token.is_empty() {
        return None;
    }
    let mut total: u64 = 0;
    let mut digits = String::new();
    let mut saw_unit = false;
    for c in token.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let mult: u64 = match c.to_ascii_lowercase() {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            'w' => 604_800,
            _ => return None,
        };
        if digits.is_empty() {
            return None;
        }
        total = total.checked_add(digits.parse::<u64>().ok()?.checked_mul(mult)?)?;
        digits.clear();
        saw_unit = true;
    }
    if !digits.is_empty() {
        if saw_unit {
            return None;
        }
        total = digits.parse().ok()?;
    }
    u32::try_from(total).ok()
}

/// Parses Stalwart's BIND-format `dnsZoneFile` into the records
/// the wizard shows: MX, SPF, DKIM, DMARC (required) plus
/// MTA-STS, TLS-RPT, CAA (info). Autoconfig SRV/CNAME and TLSA
/// records stay out of the wizard; they are not mail-auth
/// records and would bury the ones that matter.
pub(crate) fn parse_zone_file(zone: &str, domain: &str) -> Vec<ExpectedRecord> {
    // Join parenthesized multi-line values first. Parentheses
    // and comment markers inside quoted strings are data, not
    // syntax, and a comment inside a parenthesized value must
    // not swallow the lines after it. The bool records leading
    // whitespace on the first physical line: in BIND that means
    // the owner is omitted (same host as the previous line).
    let mut logical: Vec<(String, bool)> = Vec::new();
    let mut pending = String::new();
    let mut pending_indented = false;
    let mut depth = 0i32;
    for raw in zone.lines() {
        let line = raw.trim();
        if depth == 0 && (line.is_empty() || line.starts_with(';')) {
            continue;
        }
        if pending.is_empty() {
            pending_indented = raw.starts_with([' ', '\t']);
        }
        let mut cleaned = String::new();
        let mut in_quotes = false;
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    cleaned.push(c);
                    if let Some(next) = chars.next() {
                        cleaned.push(next);
                    }
                }
                '"' => {
                    in_quotes = !in_quotes;
                    cleaned.push(c);
                }
                ';' if !in_quotes => break,
                '(' if !in_quotes => {
                    depth += 1;
                    cleaned.push(' ');
                }
                ')' if !in_quotes => {
                    depth -= 1;
                    cleaned.push(' ');
                }
                c => cleaned.push(c),
            }
        }
        if !pending.is_empty() {
            pending.push(' ');
        }
        pending.push_str(cleaned.trim());
        if depth <= 0 {
            depth = 0;
            logical.push((std::mem::take(&mut pending), pending_indented));
        }
    }
    if !pending.is_empty() {
        logical.push((pending, pending_indented));
    }

    let mut origin = format!("{domain}.");
    let mut default_ttl = DEFAULT_TTL;
    let mut last_host = origin.clone();
    let mut records = Vec::new();
    for (line, indented) in &logical {
        let tokens = zone_tokens(line);
        if tokens.is_empty() {
            continue;
        }
        if tokens[0].eq_ignore_ascii_case("$ORIGIN") && tokens.len() >= 2 {
            // A relative $ORIGIN is relative to the previous one.
            origin = if tokens[1].ends_with('.') {
                tokens[1].clone()
            } else {
                format!("{}.{}", tokens[1], origin)
            };
            last_host = origin.clone();
            continue;
        }
        if tokens[0].eq_ignore_ascii_case("$TTL") && tokens.len() >= 2 {
            if let Some(ttl) = parse_ttl(&tokens[1]) {
                default_ttl = ttl;
            }
            continue;
        }
        // [host] [ttl] [IN] TYPE value...  The owner is omitted
        // when the line is indented. Unindented, a first token
        // of IN or a TTL before the type also means omitted,
        // but a host label that spells a type (`mx IN TXT ...`)
        // is a host, not an omitted owner.
        const TYPES: &[&str] = &[
            "MX", "TXT", "CAA", "A", "AAAA", "SRV", "TLSA", "CNAME", "NS", "SOA", "PTR",
        ];
        let mut i = 0;
        let mut host = last_host.clone();
        let first = tokens[0].to_ascii_uppercase();
        let second = tokens.get(1).map(|t| t.to_ascii_uppercase());
        let owner_omitted = *indented
            || (first == "IN" && second.as_deref().is_some_and(|s| TYPES.contains(&s)))
            || (parse_ttl(&tokens[0]).is_some()
                && second
                    .as_deref()
                    .is_some_and(|s| s == "IN" || TYPES.contains(&s)))
            || (TYPES.contains(&first.as_str())
                && second.as_deref().is_some_and(|s| {
                    s != "IN" && !TYPES.contains(&s) && parse_ttl(&tokens[1]).is_none()
                }));
        if !owner_omitted {
            host = if tokens[0] == "@" {
                origin.clone()
            } else if tokens[0].ends_with('.') {
                tokens[0].clone()
            } else {
                format!("{}.{}", tokens[0], origin)
            };
            last_host = host.clone();
            i = 1;
        }
        let mut ttl = default_ttl;
        let mut record_type: Option<String> = None;
        while i < tokens.len() {
            let upper = tokens[i].to_ascii_uppercase();
            if upper == "IN" {
                i += 1;
            } else if let Some(parsed) = parse_ttl(&tokens[i]) {
                ttl = parsed;
                i += 1;
            } else if TYPES.contains(&upper.as_str()) {
                record_type = Some(upper);
                i += 1;
                break;
            } else {
                break;
            }
        }
        let Some(record_type) = record_type else {
            continue;
        };
        if i >= tokens.len() {
            continue;
        }
        let value = if record_type == "TXT" {
            txt_value(&tokens[i..])
        } else if record_type == "MX" && tokens.len() - i >= 2 {
            // A relative MX exchange is relative to the origin;
            // public DNS always answers with the absolute name.
            let exchange = &tokens[i + 1];
            let exchange = if exchange == "@" {
                origin.clone()
            } else if exchange.ends_with('.') {
                exchange.clone()
            } else {
                format!("{exchange}.{origin}")
            };
            format!("{} {}", tokens[i], exchange)
        } else {
            tokens[i..].join(" ")
        };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let Some((kind, required)) = classify(&host, &record_type, &value) else {
            continue;
        };
        records.push(ExpectedRecord {
            kind: kind.to_string(),
            host,
            record_type,
            value,
            ttl,
            required,
        });
    }
    // Required first, then info, stable within each group.
    records.sort_by_key(|r| !r.required);
    records
}

/// Public DNS reads for the health check. Values come back
/// normalized for comparison: MX as `10 mail.example.com.`,
/// TXT as the joined string, others as the resolver printed
/// them. Empty means the name/type has no records (NXDOMAIN or
/// NODATA). `Err` means the resolver could not answer.
pub(crate) trait DnsResolver: Send + Sync {
    fn query<'a>(
        &'a self,
        name: &'a str,
        record_type: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>>;
}

/// DNS-over-HTTPS JSON against the one fixed public resolver.
/// No new dependency: reqwest is already in the workspace.
pub(crate) struct DohResolver {
    http: reqwest::Client,
}

impl DohResolver {
    pub(crate) fn new(http: reqwest::Client) -> Self {
        Self { http }
    }
}

pub(crate) fn default_resolver() -> Arc<dyn DnsResolver> {
    // No redirects and no proxy: the query must go to the one
    // fixed resolver, never wherever a response or the
    // environment points it.
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .expect("dns resolver client");
    Arc::new(DohResolver::new(http))
}

/// Largest DoH answer accepted. Real answers are a few KB;
/// anything bigger is not a DNS answer IRIS should buffer.
const MAX_DOH_BYTES: usize = 256 * 1024;

impl DnsResolver for DohResolver {
    fn query<'a>(
        &'a self,
        name: &'a str,
        record_type: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
        Box::pin(async move {
            let mut resp = self
                .http
                .get(DOH_RESOLVER_URL)
                .query(&[("name", name), ("type", record_type)])
                .header("accept", "application/dns-json")
                .timeout(DNS_QUERY_TIMEOUT)
                .send()
                .await
                .map_err(|e| format!("resolver request failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("resolver answered HTTP {}", resp.status()));
            }
            if resp
                .content_length()
                .is_some_and(|len| len > MAX_DOH_BYTES as u64)
            {
                return Err("resolver answer too large".into());
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| format!("resolver answer unreadable: {e}"))?
            {
                if bytes.len() + chunk.len() > MAX_DOH_BYTES {
                    return Err("resolver answer too large".into());
                }
                bytes.extend_from_slice(&chunk);
            }
            let body: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|e| format!("resolver answer unreadable: {e}"))?;
            parse_doh_answer(&body, record_type)
        })
    }
}

/// Parses one DoH JSON answer. Status 3 (NXDOMAIN) and a missing
/// Answer section both mean "no records". Any other non-zero
/// status is a resolver error, never a wrong record.
fn parse_doh_answer(body: &serde_json::Value, record_type: &str) -> Result<Vec<String>, String> {
    // A truncated answer is incomplete: error, never missing.
    if body["TC"].as_bool() == Some(true) {
        return Err("resolver answer truncated".into());
    }
    match body["Status"].as_i64() {
        Some(0) => {}
        Some(3) => return Ok(Vec::new()),
        Some(status) => return Err(format!("resolver status {status}")),
        None => return Err("resolver answer has no Status".into()),
    }
    // No Answer section on NOERROR means no records. An
    // Answer that is present but not an array is a malformed
    // resolver response: error, never missing.
    let answers = match body.get("Answer") {
        None => return Ok(Vec::new()),
        Some(value) => value.as_array().ok_or("resolver Answer is not an array")?,
    };
    // DoH answers carry the numeric type; only rows of the asked
    // type count (a CNAME hop must not pose as the record).
    let wanted = match record_type {
        "A" => 1,
        "AAAA" => 28,
        "MX" => 15,
        "TXT" => 16,
        "PTR" => 12,
        "CAA" => 257,
        _ => -1,
    };
    let mut out = Vec::new();
    for answer in answers {
        let Some(answer_type) = answer["type"].as_i64() else {
            return Err("resolver answer row has no numeric type".into());
        };
        if answer_type != wanted {
            continue;
        }
        // A row of the asked type without string data is
        // malformed, not absent.
        let Some(data) = answer["data"].as_str() else {
            return Err("resolver answer row has no string data".into());
        };
        if record_type == "TXT" {
            out.push(txt_value(&zone_tokens(data)));
        } else {
            out.push(data.trim().to_string());
        }
    }
    Ok(out)
}

/// Comparison form: lowercase, one space between tokens, no
/// trailing dot, no spaces around `;` and `=` in tag lists, so
/// `v=DMARC1; p=reject` equals `v=DMARC1;p=reject`.
fn normalize(value: &str) -> String {
    let collapsed = value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    collapsed
        .replace(" ;", ";")
        .replace("; ", ";")
        .replace(" =", "=")
        .replace("= ", "=")
        .trim_end_matches('.')
        .to_string()
}

/// Tag-list TXT values (DKIM, DMARC, MTA-STS, TLS-RPT) as a
/// map, so tag order does not matter. Tag names and values
/// compare case-insensitively, except the DKIM `p=` public
/// key: base64 is case-sensitive, and a key that differs only
/// in case is a different key that will not verify. Whitespace
/// inside `p=` is presentation chunking and is dropped.
fn tag_map(kind: &str, value: &str) -> Option<std::collections::BTreeMap<String, String>> {
    let mut map = std::collections::BTreeMap::new();
    for segment in value.split(';') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let (name, raw) = segment.split_once('=')?;
        let name = name.trim().to_ascii_lowercase();
        let raw = raw.trim();
        let value = if kind == "dkim" && name == "p" {
            raw.split_whitespace().collect::<String>()
        } else {
            normalize(raw)
        };
        if map.insert(name, value).is_some() {
            return None;
        }
    }
    (!map.is_empty()).then_some(map)
}

/// Whether one found value satisfies the expected record.
fn record_matches(kind: &str, expected: &str, found: &str) -> bool {
    // DMARC receivers must ignore a record whose case-sensitive
    // v=DMARC1 tag is not first (RFC 9989). Tag-map equality
    // alone would call p=reject; v=DMARC1 valid.
    if kind == "dmarc" && !dmarc_version_first(found) {
        return false;
    }
    // SPF through a relay: the published record may authorize
    // extra senders (include:) beyond this server. It satisfies
    // the expected record when every expected mechanism is
    // present and the policy still ends in -all. Exact equality
    // would force removing the relay and break outbound mail.
    if kind == "spf" {
        let tokens = |v: &str| {
            normalize(v)
                .split_whitespace()
                .map(|t| t.trim_start_matches('+').to_string())
                .collect::<Vec<_>>()
        };
        let want = tokens(expected);
        let got = tokens(found);
        // No all mechanism anywhere except the final -all:
        // v=spf1 mx +all -all authorizes every sender, because
        // evaluation stops at the first matching mechanism.
        // Open nets in any spelling: strip the qualifier, then
        // an ip4/ip6 mechanism with prefix length 0 matches
        // every sender, same as +all.
        let open_net = |t: &str| {
            let mech = t.trim_start_matches(['+', '-', '~', '?']);
            // Full prefix grammar, not one spelling: ip4 and
            // ip6 carry one prefix, a and mx carry a dual
            // cidr, a/<v4>/<v6>, either side may be empty.
            // A prefix that is missing where required, not a
            // number, past the address length, or so short it
            // covers a whole allocation instead of a sender
            // range (v4 under /8, v6 under /32) is not a
            // sender policy. That covers /0 in any spelling,
            // a/24/0, a//0, and split halves, ip4:0.0.0.0/1
            // plus ip4:128.0.0.0/1, which together are +all.
            let mut parts = mech.split('/');
            let head = parts.next().unwrap_or("");
            let name = ["ip4", "ip6", "a", "mx"]
                .iter()
                .find(|name| head == **name || head.starts_with(&format!("{name}:")));
            let Some(name) = name else {
                return false;
            };
            // (shortest sane prefix, address length) per slot.
            let slots: &[(u32, u32)] = match *name {
                "ip4" => &[(8, 32)],
                "ip6" => &[(32, 128)],
                _ => &[(8, 32), (32, 128)],
            };
            let prefixes: Vec<&str> = parts.collect();
            if prefixes.len() > slots.len() {
                return true;
            }
            prefixes.iter().enumerate().any(|(i, prefix)| {
                if prefix.is_empty() {
                    // Only a dual cidr may leave a side empty.
                    return *name == "ip4" || *name == "ip6";
                }
                let (shortest, longest) = slots[i];
                // SPF cidr is digits only, at most 2 for v4 and
                // 3 for v6. A sign or extra digit is permerror
                // at receivers, not a range this checker blesses.
                let max_digits = if longest == 32 { 2 } else { 3 };
                if prefix.len() > max_digits || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                    return true;
                }
                prefix
                    .parse::<u32>()
                    .map_or(true, |n| n < shortest || n > longest)
            })
        };
        // Union across tokens: 256 ip4 /8 nets are +all in many
        // tokens even though each token passes alone. Merge the
        // ip4 and ip6 ranges separately; full coverage of either
        // family is open. Only pass-qualified tokens count, a
        // -ip4 net authorizes nobody.
        let covers_all = |v6: bool| {
            let bits: u32 = if v6 { 128 } else { 32 };
            let mut ranges: Vec<(u128, u128)> = Vec::new();
            for t in &got {
                let mech = t.trim_start_matches('+');
                if mech.starts_with(['-', '~', '?']) {
                    continue;
                }
                let Some(rest) = mech.strip_prefix(if v6 { "ip6:" } else { "ip4:" }) else {
                    continue;
                };
                let (addr, prefix) = match rest.split_once('/') {
                    Some((a, p)) => (a, p.parse::<u32>().unwrap_or(bits)),
                    None => (rest, bits),
                };
                if prefix > bits {
                    continue;
                }
                let base: u128 = if v6 {
                    match addr.parse::<std::net::Ipv6Addr>() {
                        Ok(a) => u128::from(a),
                        Err(_) => continue,
                    }
                } else {
                    match addr.parse::<std::net::Ipv4Addr>() {
                        Ok(a) => u128::from(u32::from(a)),
                        Err(_) => continue,
                    }
                };
                let host_bits = bits - prefix;
                let start = if host_bits >= 128 {
                    0
                } else {
                    (base >> host_bits) << host_bits
                };
                let end = if host_bits >= 128 {
                    u128::MAX
                } else {
                    start + (1u128 << host_bits) - 1
                };
                ranges.push((start, end));
            }
            ranges.sort_unstable();
            let mut covered_to: Option<u128> = None;
            for (start, end) in ranges {
                match covered_to {
                    None if start == 0 => covered_to = Some(end),
                    Some(to) if start <= to.saturating_add(1) => {
                        covered_to = Some(to.max(end));
                    }
                    _ => return false,
                }
            }
            covered_to == Some(if v6 { u128::MAX } else { u128::from(u32::MAX) })
        };
        let clean_all = got[..got.len().saturating_sub(1)]
            .iter()
            .all(|t| !matches!(t.as_str(), "all" | "-all" | "~all" | "?all") && !open_net(t))
            && !covers_all(false)
            && !covers_all(true);
        return got.first().map(String::as_str) == Some("v=spf1")
            && got.last().map(String::as_str) == Some("-all")
            && clean_all
            && want
                .iter()
                .filter(|t| *t != "v=spf1" && *t != "-all")
                .all(|t| got.contains(t));
    }
    // DMARC policy strength is the company's choice: p=none is
    // a valid monitoring policy, not a wrong record. Ready
    // means a receiver can parse it, version first, policy set.
    if kind == "dmarc" {
        return tag_map(kind, found).is_some_and(|got| {
            matches!(
                got.get("p").map(String::as_str),
                Some("none" | "quarantine" | "reject")
            )
        });
    }
    if matches!(kind, "dkim" | "mta_sts" | "tls_rpt") {
        if let (Some(want), Some(got)) = (tag_map(kind, expected), tag_map(kind, found)) {
            return want == got;
        }
    }
    normalize(found) == normalize(expected)
}

fn dmarc_version_first(value: &str) -> bool {
    let Some(first) = value.split(';').next() else {
        return false;
    };
    let Some((name, raw)) = first.split_once('=') else {
        return false;
    };
    name.trim() == "v" && raw.trim() == "DMARC1"
}

/// The version signature that marks a TXT value as this kind
/// of record. Two of them at one name is a broken setup
/// (multiple SPF or DMARC records are a permerror), even when
/// one of them matches the expected value.
fn kind_signature(kind: &str) -> Option<&'static str> {
    match kind {
        "spf" => Some("v=spf1"),
        "dkim" => Some("v=dkim1"),
        "dmarc" => Some("v=dmarc1"),
        "mta_sts" => Some("v=stsv1"),
        "tls_rpt" => Some("v=tlsrptv1"),
        _ => None,
    }
}

/// Ready means every required family (MX, SPF, DKIM, DMARC)
/// is present in the zone and every required record checks
/// ok. A family absent from the zone file, for example DKIM
/// with manual signing and no key yet, never becomes a
/// check, so presence is asserted here, not assumed.
fn checks_ready(checks: &[RecordCheck]) -> bool {
    let required: Vec<&RecordCheck> = checks.iter().filter(|c| c.record.required).collect();
    ["mx", "spf", "dkim", "dmarc"]
        .iter()
        .all(|kind| required.iter().any(|c| &c.record.kind == kind))
        && required.iter().all(|c| c.status == "ok")
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct RecordCheck {
    #[serde(flatten)]
    pub record: ExpectedRecord,
    /// ok | wrong | missing | error
    pub status: String,
    pub found: Vec<String>,
}

/// Checks every expected record against public DNS, plus the
/// PTR of the MX host (info only: reverse DNS belongs to the
/// IP owner, the company often cannot set it from its DNS
/// panel, so it never blocks readiness).
pub(crate) async fn check_records(
    resolver: &dyn DnsResolver,
    expected: &[ExpectedRecord],
) -> Vec<RecordCheck> {
    let mut out = Vec::with_capacity(expected.len() + 1);
    for record in expected {
        let (status, found) = match resolver.query(&record.host, &record.record_type).await {
            Err(_) => ("error", Vec::new()),
            Ok(found) if found.is_empty() => ("missing", found),
            Ok(found) => {
                let mut matches = found
                    .iter()
                    .any(|f| record_matches(&record.kind, &record.value, f));
                // MX through an alias host: another name for the
                // same server delivers mail to the same place.
                // Every published MX host must resolve only to
                // the expected server addresses, A and AAAA, or
                // mail can land on a server IRIS does not run.
                // A resolver failure here is error, never wrong.
                let mut alias_error = false;
                let mut too_many_mx = false;
                if record.kind == "mx" {
                    if let Some(want_host) = record.value.split_whitespace().last() {
                        let want_host = want_host.trim_end_matches('.');
                        let mut want_ips: Vec<String> = Vec::new();
                        for ty in ["A", "AAAA"] {
                            match resolver.query(want_host, ty).await {
                                Ok(ips) => want_ips.extend(ips),
                                Err(_) => alias_error = true,
                            }
                        }
                        if found.len() > 8 {
                            // Bound resolver work per check. More
                            // MX hosts than IRIS validates is a
                            // wrong setup for this checker, not a
                            // resolver failure: retry cannot help.
                            matches = false;
                            too_many_mx = true;
                        }
                        if want_ips.is_empty() && !alias_error {
                            // Expected host publishes no address:
                            // mail cannot land there, never ok.
                            matches = false;
                        }
                        if !alias_error && !too_many_mx && !want_ips.is_empty() && !found.is_empty()
                        {
                            let mut all_alias = true;
                            for f in &found {
                                let Some(host) = f.split_whitespace().last() else {
                                    all_alias = false;
                                    continue;
                                };
                                let host = host.trim_end_matches('.');
                                let mut ips: Vec<String> = Vec::new();
                                for ty in ["A", "AAAA"] {
                                    match resolver.query(host, ty).await {
                                        Ok(found_ips) => ips.extend(found_ips),
                                        Err(_) => alias_error = true,
                                    }
                                }
                                let parse = |v: &Vec<String>| {
                                    v.iter()
                                        .filter_map(|ip| ip.parse::<std::net::IpAddr>().ok())
                                        .collect::<Vec<_>>()
                                };
                                let want_parsed = parse(&want_ips);
                                let ips_parsed = parse(&ips);
                                if ips_parsed.is_empty()
                                    || ips_parsed.len() != ips.len()
                                    || !ips_parsed.iter().all(|ip| want_parsed.contains(ip))
                                {
                                    all_alias = false;
                                }
                            }
                            matches = all_alias && !alias_error;
                        }
                    }
                }
                let duplicates = kind_signature(&record.kind).is_some_and(|sig| {
                    found
                        .iter()
                        .filter(|f| {
                            let value = normalize(f);
                            value.starts_with(sig)
                                && value[sig.len()..]
                                    .chars()
                                    .next()
                                    .is_none_or(|c| !c.is_ascii_alphanumeric())
                        })
                        .count()
                        > 1
                });
                if record.kind == "caa" {
                    // Info only: presence is the check. IRIS
                    // does not judge the issuer list.
                    ("ok", found)
                } else if alias_error {
                    ("error", found)
                } else if matches && !duplicates {
                    ("ok", found)
                } else {
                    ("wrong", found)
                }
            }
        };
        out.push(RecordCheck {
            record: record.clone(),
            status: status.to_string(),
            found,
        });
    }
    if let Some(ptr) = check_ptr(resolver, expected).await {
        out.push(ptr);
    }
    out
}

async fn check_ptr(resolver: &dyn DnsResolver, expected: &[ExpectedRecord]) -> Option<RecordCheck> {
    let mx = expected.iter().find(|r| r.kind == "mx")?;
    let mx_host = mx.value.split_whitespace().last()?.trim_end_matches('.');
    let record = ExpectedRecord {
        kind: "ptr".to_string(),
        host: mx_host.to_string(),
        record_type: "PTR".to_string(),
        value: mx_host.to_string(),
        ttl: DEFAULT_TTL,
        required: false,
    };
    let (status, found) =
        match tokio::time::timeout(PTR_TOTAL_TIMEOUT, ptr_status(resolver, mx_host)).await {
            Ok(result) => result,
            Err(_) => ("error", Vec::new()),
        };
    Some(RecordCheck {
        record,
        status: status.to_string(),
        found,
    })
}

async fn ptr_status(resolver: &dyn DnsResolver, mx_host: &str) -> (&'static str, Vec<String>) {
    match resolver.query(mx_host, "A").await {
        Err(_) => ("error", Vec::new()),
        Ok(ips) if ips.is_empty() => ("missing", Vec::new()),
        Ok(ips) => {
            // Precedence across addresses: ok beats wrong beats
            // error beats missing. A resolver failure on one
            // address must not hide a wrong PTR on another.
            let mut status = "missing";
            let mut found = Vec::new();
            // Bound the work: at most 4 addresses, inside the
            // total PTR budget above. Precedence applies to
            // the checked set.
            for ip in ips.iter().take(4) {
                let Some(reversed) = reverse_ipv4(ip) else {
                    continue;
                };
                match resolver.query(&reversed, "PTR").await {
                    Err(_) => {
                        if status == "missing" {
                            status = "error";
                        }
                    }
                    Ok(names) => {
                        if names.iter().any(|n| normalize(n) == normalize(mx_host)) {
                            status = "ok";
                            found = names;
                            break;
                        }
                        if !names.is_empty() && status != "wrong" {
                            status = "wrong";
                            found = names;
                        }
                    }
                }
            }
            (status, found)
        }
    }
}

fn reverse_ipv4(ip: &str) -> Option<String> {
    let addr: std::net::Ipv4Addr = ip.trim().parse().ok()?;
    let [a, b, c, d] = addr.octets();
    Some(format!("{d}.{c}.{b}.{a}.in-addr.arpa"))
}

fn domain_json(d: &domains_db::CompanyDomain) -> serde_json::Value {
    json!({
        "id": d.id,
        "name": d.name,
        "created_at": d.created_at,
        "last_checked_at": d.last_checked_at,
        "last_check": d.last_check_json.as_deref()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok()),
    })
}

async fn load_domain_or_404(
    s: &AppState,
    domain_id: &str,
) -> Result<domains_db::CompanyDomain, ApiError> {
    domains_db::load_domain(&s.pool, domain_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))
}

async fn expected_records(
    s: &AppState,
    d: &domains_db::CompanyDomain,
) -> Result<Vec<ExpectedRecord>, ApiError> {
    let client = admin_client(s)?;
    let zone = client.domain_zone_file(&d.stalwart_domain_id).await?;
    Ok(parse_zone_file(&zone, &d.name))
}

/// `GET /api/v1/company/domains`: mirrored domains with their
/// last DNS check. Owner/admin only.
pub(crate) async fn list_domains(State(s): S, Extension(u): Extension<CurrentUser>) -> ApiResult {
    require_admin(&u)?;
    actor_now(&s, &u).await?;
    let domains = domains_db::list_domains(&s.pool).await?;
    Ok(Json(json!({
        "domains": domains.iter().map(domain_json).collect::<Vec<_>>(),
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateDomainBody {
    name: String,
}

/// `POST /api/v1/company/domains`: create the domain in
/// Stalwart (or adopt the one already there) and mirror it.
/// Duplicate mirror 409, invalid name 400. IRIS does not touch
/// the company DNS; the response carries the records to publish.
pub(crate) async fn create_domain(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Json(body): Json<CreateDomainBody>,
) -> ApiResult {
    require_admin(&u)?;
    actor_now(&s, &u).await?;
    let name =
        valid_domain(&body.name).ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_domain"))?;
    if domains_db::load_domain_by_name(&s.pool, &name)
        .await?
        .is_some()
    {
        return Err(ApiError(StatusCode::CONFLICT, "domain_taken"));
    }
    let _guard = s.organize_lock.lock().await;
    // Recheck inside the lock: the pre-check above ran before
    // a concurrent create may have mirrored the same name.
    if domains_db::load_domain_by_name(&s.pool, &name)
        .await?
        .is_some()
    {
        return Err(ApiError(StatusCode::CONFLICT, "domain_taken"));
    }
    let client = admin_client(&s)?;
    // Adopt an existing Stalwart domain (the first domain from
    // install time, or one made in the Stalwart WebUI); create
    // only when the server does not know the name yet. A
    // create that loses a race against another writer answers
    // conflict; resolve once more and adopt what appeared.
    let (stalwart_id, created) = match client.resolve_domain(&name).await? {
        Some(existing) => (existing.id, false),
        None => match client.create_domain(&name).await {
            Ok(id) => (id, true),
            Err(MailError::Conflict(_)) => match client.resolve_domain(&name).await? {
                Some(existing) => (existing.id, false),
                None => return Err(ApiError(StatusCode::CONFLICT, "domain_taken")),
            },
            Err(e) => return Err(e.into()),
        },
    };

    let domain_id = uuid::Uuid::new_v4().to_string();
    let now = auth::now();
    let mirror = async {
        let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
        let actor = admin_db::load_user_status_tx(&mut tx, &u.user_id).await?;
        if !matches!(actor, Some((_, ref status, ref role))
            if status == "active" && (role == "owner" || role == "admin"))
        {
            return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
        }
        domains_db::insert_domain_tx(&mut tx, &domain_id, &name, &stalwart_id, &u.user_id, &now)
            .await?;
        audit::record_tx(
            &mut tx,
            Some(&u.user_id),
            &u.email,
            audit::COMPANY_DOMAIN_CREATE,
            Some("domain"),
            Some(&domain_id),
            json!({"name": name, "adopted_existing": !created}),
            Some(&u.ip),
        )
        .await?;
        tx.commit().await?;
        Ok::<(), ApiError>(())
    }
    .await;
    if let Err(err) = mirror {
        // A commit error can still mean the commit landed.
        // Never destroy a domain the mirror now points at.
        let landed = domains_db::load_domain(&s.pool, &domain_id)
            .await
            .ok()
            .flatten()
            .is_some_and(|row| row.stalwart_domain_id == stalwart_id);
        if !landed {
            // Compensate only a domain IRIS just created. An
            // adopted domain predates IRIS and must survive a
            // mirror failure.
            if created && client.destroy_domain(&stalwart_id).await.is_err() {
                audit::record(
                    &s.pool,
                    Some(&u.user_id),
                    &u.email,
                    audit::COMPANY_DOMAIN_ORPHAN,
                    Some("mail_domain"),
                    Some(&stalwart_id),
                    json!({"name": name, "reason": "domain_mirror_failed_destroy_failed"}),
                    Some(&u.ip),
                )
                .await;
            }
            if err.0 == StatusCode::INTERNAL_SERVER_ERROR
                && domains_db::load_domain_by_name(&s.pool, &name)
                    .await
                    .ok()
                    .flatten()
                    .is_some()
            {
                return Err(ApiError(StatusCode::CONFLICT, "domain_taken"));
            }
            return Err(err);
        }
    }
    // Mirror and audit already committed. A zone file read
    // failure here must not answer an error for a domain that
    // now exists, or the retry hits 409 with no way forward.
    // Answer 201 with a warning; Show records retries the read.
    let domain = load_domain_or_404(&s, &domain_id).await?;
    let (records, records_warning) = match expected_records(&s, &domain).await {
        Ok(records) => (records, None),
        Err(_) => (
            Vec::new(),
            Some("Domain added, but its DNS records could not be read yet. Use Show records to publish to retry."),
        ),
    };
    Ok((
        StatusCode::CREATED,
        Json(json!({"domain": domain_json(&domain), "records": records,
                    "records_warning": records_warning})),
    )
        .into_response())
}

/// `GET /api/v1/company/domains/:domain_id/dns-records`: the
/// records to publish, read fresh from Stalwart.
pub(crate) async fn dns_records(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(domain_id): Path<String>,
) -> ApiResult {
    require_admin(&u)?;
    actor_now(&s, &u).await?;
    let domain = load_domain_or_404(&s, &domain_id).await?;
    let records = expected_records(&s, &domain).await?;
    Ok(Json(json!({"domain": domain_json(&domain), "records": records})).into_response())
}

/// `POST /api/v1/company/domains/:domain_id/dns-check`: check
/// public DNS now, cache the result, audit the check.
pub(crate) async fn dns_check(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(domain_id): Path<String>,
) -> ApiResult {
    require_admin(&u)?;
    actor_now(&s, &u).await?;
    let domain = load_domain_or_404(&s, &domain_id).await?;
    // Timestamp at check start, not finish: a slow older
    // check completing after a newer one must lose the
    // monotonic cache guard in save_check_tx.
    let checked_at = auth::now();
    let expected = expected_records(&s, &domain).await?;
    let checks = check_records(s.dns.as_ref(), &expected).await;
    let required_ok = checks_ready(&checks);
    let result = json!({
        "checked_at": checked_at,
        "ready": required_ok,
        "records": checks,
    });
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    let actor = admin_db::load_user_status_tx(&mut tx, &u.user_id).await?;
    if !matches!(actor, Some((_, ref status, ref role))
        if status == "active" && (role == "owner" || role == "admin"))
    {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    domains_db::save_check_tx(
        &mut tx,
        &domain.id,
        result["checked_at"].as_str().unwrap_or_default(),
        &result.to_string(),
    )
    .await?;
    audit::record_tx(
        &mut tx,
        Some(&u.user_id),
        &u.email,
        audit::COMPANY_DOMAIN_DNS_CHECK,
        Some("domain"),
        Some(&domain.id),
        json!({"name": domain.name, "ready": required_ok}),
        Some(&u.ip),
    )
    .await?;
    tx.commit().await?;
    // Reload so the response domain carries the check just
    // cached, not the pre-check snapshot.
    let domain = load_domain_or_404(&s, &domain.id).await?;
    Ok(Json(json!({"domain": domain_json(&domain), "check": result})).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Creds;
    use axum::body::to_bytes;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{timeout, Duration as TokioDuration},
    };

    const ZONE: &str = "\
$ORIGIN company.id.
$TTL 3600
@ IN MX 10 mail.company.id.
@ IN TXT \"v=spf1 mx -all\"
mail IN TXT \"v=spf1 a -all\"
v1-rsa-20261216._domainkey IN TXT \"v=DKIM1; k=rsa; h=sha256; p=MIIB\" \"fakeKeyMaterial\"
v1-ed25519-20261216._domainkey IN TXT \"v=DKIM1; k=ed25519; h=sha256; p=abc123\"
_dmarc IN TXT \"v=DMARC1; p=reject; rua=mailto:postmaster@company.id\"
_mta-sts IN TXT \"v=STSv1; id=20261216\"
_smtp._tls IN TXT \"v=TLSRPTv1; rua=mailto:postmaster@company.id\"
@ IN CAA 0 issue \"letsencrypt.org\"
_imaps._tcp IN SRV 10 10 993 mail.company.id.
autodiscover IN CNAME mail.company.id.
";

    #[test]
    fn valid_domain_accepts_real_names_and_rejects_internal_ones() {
        assert_eq!(valid_domain("Company.ID.").as_deref(), Some("company.id"));
        assert_eq!(
            valid_domain("mail.corp-example.co.id").as_deref(),
            Some("mail.corp-example.co.id")
        );
        for bad in [
            "",
            "localhost",
            "company",
            "192.168.1.1",
            "10.0.0.5",
            "mail.local",
            "host.internal",
            "x.test",
            "-bad.id",
            "bad-.id",
            "bad_name.id",
            "a..id",
            "company.id..",
            "company.123",
            "company.i",
            "exa mple.id",
            "http://company.id",
            "company.id/path",
            "example.com",
            "mail.example.org",
            "example.net",
            "hidden.onion",
            "router.home.arpa",
            "1.0.0.127.in-addr.arpa",
            "x.alt",
        ] {
            assert_eq!(valid_domain(bad), None, "{bad} must be rejected");
        }
        // Punycode TLDs are real domains.
        assert_eq!(
            valid_domain("company.xn--p1ai").as_deref(),
            Some("company.xn--p1ai")
        );
    }

    #[test]
    fn zone_file_parses_required_and_info_records() {
        let records = parse_zone_file(ZONE, "company.id");
        let kinds: Vec<&str> = records.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds,
            ["mx", "spf", "spf", "dkim", "dkim", "dmarc", "mta_sts", "tls_rpt", "caa"]
        );
        let mx = &records[0];
        assert_eq!(mx.host, "company.id");
        assert_eq!(mx.value, "10 mail.company.id.");
        assert!(mx.required);
        let dkim = records.iter().find(|r| r.host.contains("rsa")).unwrap();
        assert_eq!(dkim.host, "v1-rsa-20261216._domainkey.company.id");
        // Quoted chunks join with no space, as DNS concatenates.
        assert_eq!(
            dkim.value,
            "v=DKIM1; k=rsa; h=sha256; p=MIIBfakeKeyMaterial"
        );
        assert!(!records.iter().find(|r| r.kind == "caa").unwrap().required);
        assert!(records.iter().all(|r| r.ttl == 3600));
    }

    #[test]
    fn zone_file_handles_absolute_hosts_ttls_and_multiline_txt() {
        let zone = "\
example.org. 300 IN MX 10 mail.example.org.
selector._domainkey.example.org. IN TXT ( \"v=DKIM1; k=rsa; \"
  \"p=longKey\" )
_dmarc.example.org. 600 TXT \"v=DMARC1; p=none\"
";
        let records = parse_zone_file(zone, "example.org");
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].ttl, 300);
        assert_eq!(records[1].value, "v=DKIM1; k=rsa; p=longKey");
        assert_eq!(records[2].ttl, 600);
        assert_eq!(records[2].host, "_dmarc.example.org");
    }

    #[test]
    fn zone_file_handles_type_named_hosts_indent_ttl_units_and_relative_mx() {
        // `mx` is a host label here, not an omitted owner. The
        // indented line reuses it. TTLs carry units. The MX
        // exchange is relative. A comment and a parenthesis
        // inside a quoted value are data, not syntax.
        let zone = "\
$ORIGIN company.id.
$TTL 1h
@ IN MX 10 mail
mx 30m IN TXT \"v=spf1 a -all\"
    IN TXT \"v=spf1 mx -all\"
sel._domainkey IN TXT ( \"v=DKIM1; k=rsa; n=key (2026); \" ; rotated
  \"p=AbC123\" )
_dmarc IN TXT \"v=DMARC1; p=reject\"
";
        let records = parse_zone_file(zone, "company.id");
        let mx = records.iter().find(|r| r.kind == "mx").unwrap();
        assert_eq!(mx.value, "10 mail.company.id.");
        assert_eq!(mx.ttl, 3600);
        let spf_hosts: Vec<&str> = records
            .iter()
            .filter(|r| r.kind == "spf")
            .map(|r| r.host.as_str())
            .collect();
        assert_eq!(spf_hosts, ["mx.company.id", "mx.company.id"]);
        assert_eq!(records.iter().find(|r| r.kind == "spf").unwrap().ttl, 1800);
        let dkim = records.iter().find(|r| r.kind == "dkim").unwrap();
        assert_eq!(dkim.value, "v=DKIM1; k=rsa; n=key (2026); p=AbC123");
    }

    #[test]
    fn record_matching_is_tag_order_free_but_dkim_key_case_sensitive() {
        // Same tags, different order and spacing: match.
        assert!(record_matches(
            "dmarc",
            "v=DMARC1; p=reject; rua=mailto:postmaster@company.id",
            "v=DMARC1;rua=mailto:postmaster@company.id;p=reject"
        ));
        assert!(record_matches(
            "dkim",
            "v=DKIM1; k=rsa; p=AbC123",
            "k=rsa; v=DKIM1; p=AbC 123"
        ));
        // DMARC with v=DMARC1 not first is ignored by
        // receivers, even when the tag map is equal.
        assert!(!record_matches(
            "dmarc",
            "v=DMARC1; p=reject",
            "p=reject; v=DMARC1"
        ));
        assert!(!record_matches(
            "dmarc",
            "v=DMARC1; p=reject",
            "v=dmarc1; p=reject"
        ));
        // Relay SPF: extra include keeps the expected mechanisms.
        assert!(record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx include:_spf.resend.com -all"
        ));
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 include:x -all"
        ));
        assert!(!record_matches("spf", "v=spf1 mx -all", "v=spf1 mx ~all"));
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx +all -all"
        ));
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx ip4:0.0.0.0/0 -all"
        ));
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx ip6::/0 -all"
        ));
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx ~ip4:0.0.0.0/0 -all"
        ));
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx ip6:0:0:0:0:0:0:0:0/0 -all"
        ));
        for open in [
            "a/0",
            "mx/0",
            "a:mail.company.id/0",
            "mx:mail.company.id/00",
            "a/24/0",
            "a//0",
            "mx/24/0",
            "a/0/64",
        ] {
            assert!(
                !record_matches("spf", "v=spf1 mx -all", &format!("v=spf1 mx {open} -all")),
                "{open} must be rejected"
            );
        }
        // Split open nets: two halves are +all in two tokens.
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx ip4:0.0.0.0/1 ip4:128.0.0.0/1 -all"
        ));
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx ip6::/1 ip6:8000::/1 -all"
        ));
        // One broad net is not a sender range either.
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx ip4:0.0.0.0/1 -all"
        ));
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx a/1 -all"
        ));
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx a//1 -all"
        ));
        // Union split at the threshold: every /8 together is +all.
        let all_v4 = (0..256)
            .map(|i| format!("ip4:{i}.0.0.0/8"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            &format!("v=spf1 mx {all_v4} -all")
        ));
        // One /8 short of full coverage is a (huge) sender policy.
        let almost_v4 = (0..255)
            .map(|i| format!("ip4:{i}.0.0.0/8"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(record_matches(
            "spf",
            "v=spf1 mx -all",
            &format!("v=spf1 mx {almost_v4} -all")
        ));
        // Cidr spelling outside SPF grammar is permerror, not ok.
        for bad in [
            "ip4:203.0.113.0/+24",
            "ip4:203.0.113.0/024",
            "a/24/64/9",
            "ip4:203.0.113.0/",
            "ip4:203.0.113.0/x",
            "ip4:203.0.113.0/33",
        ] {
            assert!(
                !record_matches("spf", "v=spf1 mx -all", &format!("v=spf1 mx {bad} -all")),
                "{bad} must be rejected"
            );
        }
        // Threshold boundaries: /8 and /32 pass, /7 and /31 do not.
        assert!(record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx ip4:203.0.0.0/8 -all"
        ));
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx ip4:202.0.0.0/7 -all"
        ));
        assert!(record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx ip6:2001:db8::/32 -all"
        ));
        assert!(!record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx ip6:2001:db8::/31 -all"
        ));
        // A normal sender range still passes.
        assert!(record_matches(
            "spf",
            "v=spf1 mx -all",
            "v=spf1 mx ip4:203.0.113.0/24 ip6:2001:db8::/48 -all"
        ));
        // DMARC monitoring policy is valid, missing policy is not.
        assert!(record_matches(
            "dmarc",
            "v=DMARC1; p=reject; rua=mailto:postmaster@x.id",
            "v=DMARC1; p=none; rua=mailto:admin@x.id"
        ));
        assert!(!record_matches(
            "dmarc",
            "v=DMARC1; p=reject",
            "v=DMARC1; rua=mailto:a@x.id"
        ));
        // Base64 key differing only in case is a different key.
        assert!(!record_matches(
            "dkim",
            "v=DKIM1; k=rsa; p=AbC123",
            "v=DKIM1; k=rsa; p=aBc123"
        ));
    }

    #[tokio::test]
    async fn duplicate_spf_is_wrong_caa_presence_is_ok_and_empty_is_not_ready() {
        let expected = parse_zone_file(ZONE, "company.id");
        let mut answers = fake_answers();
        answers.insert(
            ("company.id".into(), "TXT".into()),
            Ok(vec!["v=spf1 mx -all".into(), "v=spf1 a -all".into()]),
        );
        answers.insert(
            ("company.id".into(), "CAA".into()),
            Ok(vec!["0 issue \";\"".into()]),
        );
        let resolver = FakeResolver { answers };
        let checks = check_records(&resolver, &expected).await;
        let spf = checks
            .iter()
            .find(|c| c.record.kind == "spf" && c.record.host == "company.id")
            .unwrap();
        assert_eq!(spf.status, "wrong", "two SPF records are a permerror");
        let caa = checks.iter().find(|c| c.record.kind == "caa").unwrap();
        // CAA is presence-only info: even issue ";" is ok,
        // IRIS does not judge the issuer list.
        assert_eq!(caa.status, "ok");
        assert!(!checks_ready(&[]));
        assert!(!checks_ready(&checks));
    }

    #[tokio::test]
    async fn readiness_requires_dkim_family_present_in_zone() {
        // Zone without DKIM (manual signing, no key yet):
        // MX/SPF/DMARC all match, still not ready.
        let zone = "$ORIGIN company.id.\n@ IN MX 10 mail.company.id.\n@ IN TXT \"v=spf1 mx -all\"\n_dmarc IN TXT \"v=DMARC1; p=reject\"\n";
        let expected = parse_zone_file(zone, "company.id");
        let mut answers = fake_answers();
        answers.insert(
            ("_dmarc.company.id".into(), "TXT".into()),
            Ok(vec!["v=DMARC1; p=reject".into()]),
        );
        let resolver = FakeResolver { answers };
        let checks = check_records(&resolver, &expected).await;
        assert!(checks
            .iter()
            .filter(|c| c.record.required)
            .all(|c| c.status == "ok"));
        assert!(!checks_ready(&checks), "no DKIM in zone, not ready");
    }

    struct FakeResolver {
        answers: HashMap<(String, String), Result<Vec<String>, String>>,
    }

    impl DnsResolver for FakeResolver {
        fn query<'a>(
            &'a self,
            name: &'a str,
            record_type: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
            let answer = self
                .answers
                .get(&(name.to_string(), record_type.to_string()))
                .cloned()
                .unwrap_or(Ok(Vec::new()));
            Box::pin(async move { answer })
        }
    }

    fn fake_answers() -> HashMap<(String, String), Result<Vec<String>, String>> {
        let mut map: HashMap<(String, String), Result<Vec<String>, String>> = HashMap::new();
        fn put(
            map: &mut HashMap<(String, String), Result<Vec<String>, String>>,
            name: &str,
            ty: &str,
            values: &[&str],
        ) {
            map.insert(
                (name.to_string(), ty.to_string()),
                Ok(values.iter().map(|v| v.to_string()).collect()),
            );
        }
        put(&mut map, "company.id", "MX", &["10 mail.company.id."]);
        put(
            &mut map,
            "company.id",
            "TXT",
            &["v=spf1 mx -all", "google-site-verification=x"],
        );
        put(&mut map, "mail.company.id", "TXT", &["v=spf1 a -all"]);
        put(
            &mut map,
            "v1-rsa-20261216._domainkey.company.id",
            "TXT",
            &["v=DKIM1; k=rsa; h=sha256; p=MIIBfakeKeyMaterial"],
        );
        // ed25519 DKIM missing, DMARC monitoring policy, MTA-STS resolver error.
        put(
            &mut map,
            "_dmarc.company.id",
            "TXT",
            &["v=DMARC1;p=none;rua=mailto:postmaster@company.id"],
        );
        map.insert(
            ("_mta-sts.company.id".into(), "TXT".into()),
            Err("resolver timeout".into()),
        );
        put(
            &mut map,
            "_smtp._tls.company.id",
            "TXT",
            &["v=TLSRPTv1; rua=mailto:postmaster@company.id"],
        );
        put(&mut map, "company.id", "CAA", &["0 issue \"sectigo.com\""]);
        put(&mut map, "mail.company.id", "A", &["203.0.113.10"]);
        put(
            &mut map,
            "10.113.0.203.in-addr.arpa",
            "PTR",
            &["mail.company.id."],
        );
        map
    }

    #[tokio::test]
    async fn check_reports_ok_wrong_missing_error_and_ptr() {
        let expected = parse_zone_file(ZONE, "company.id");
        let resolver = FakeResolver {
            answers: fake_answers(),
        };
        let checks = check_records(&resolver, &expected).await;
        let status = |kind: &str, host_part: &str| {
            checks
                .iter()
                .find(|c| c.record.kind == kind && c.record.host.contains(host_part))
                .map(|c| c.status.as_str())
                .unwrap_or("absent")
        };
        assert_eq!(status("mx", "company.id"), "ok");
        assert_eq!(status("spf", "company.id"), "ok");
        assert_eq!(status("dkim", "rsa"), "ok");
        assert_eq!(status("dkim", "ed25519"), "missing");
        assert_eq!(status("dmarc", "_dmarc"), "ok", "p=none is a valid policy");
        // Resolver failure is error, never wrong.
        assert_eq!(status("mta_sts", "_mta-sts"), "error");
        assert_eq!(status("tls_rpt", "_smtp"), "ok");
        // CAA present with another issuer is still ok (info only).
        assert_eq!(status("caa", "company.id"), "ok");
        assert_eq!(status("ptr", "mail.company.id"), "ok");
        let dmarc = checks.iter().find(|c| c.record.kind == "dmarc").unwrap();
        assert_eq!(dmarc.found.len(), 1);
    }

    #[tokio::test]
    async fn mx_alias_same_ips_ok_extra_mx_and_resolver_error_not() {
        let mx_status = |answers: HashMap<(String, String), Result<Vec<String>, String>>| async move {
            let expected = parse_zone_file(ZONE, "company.id");
            let resolver = FakeResolver { answers };
            check_records(&resolver, &expected)
                .await
                .iter()
                .find(|c| c.record.kind == "mx")
                .unwrap()
                .status
                .clone()
        };
        // Alias host, same A and AAAA as mail.company.id: ok.
        let mut answers = fake_answers();
        answers.insert(
            ("company.id".into(), "MX".into()),
            Ok(vec!["10 mx.company.id.".into()]),
        );
        answers.insert(
            ("mx.company.id".into(), "A".into()),
            Ok(vec!["203.0.113.10".into()]),
        );
        answers.insert(
            ("mail.company.id".into(), "AAAA".into()),
            Ok(vec!["2001:db8::10".into()]),
        );
        answers.insert(
            ("mx.company.id".into(), "AAAA".into()),
            Ok(vec!["2001:db8::10".into()]),
        );
        assert_eq!(mx_status(answers).await, "ok");
        // Extra MX pointing elsewhere: wrong, mail can land there.
        let mut answers = fake_answers();
        answers.insert(
            ("company.id".into(), "MX".into()),
            Ok(vec!["10 mx.company.id.".into(), "20 other.example.".into()]),
        );
        answers.insert(
            ("mx.company.id".into(), "A".into()),
            Ok(vec!["203.0.113.10".into()]),
        );
        answers.insert(
            ("other.example".into(), "A".into()),
            Ok(vec!["198.51.100.9".into()]),
        );
        assert_eq!(mx_status(answers).await, "wrong");
        // Exact MX plus an extra host elsewhere: wrong.
        let mut answers = fake_answers();
        answers.insert(
            ("company.id".into(), "MX".into()),
            Ok(vec![
                "10 mail.company.id.".into(),
                "20 other.example.".into(),
            ]),
        );
        answers.insert(
            ("other.example".into(), "A".into()),
            Ok(vec!["198.51.100.9".into()]),
        );
        assert_eq!(mx_status(answers).await, "wrong");
        // Exact MX plus extra host, resolver fails: error wins.
        let mut answers = fake_answers();
        answers.insert(
            ("company.id".into(), "MX".into()),
            Ok(vec![
                "10 mail.company.id.".into(),
                "20 other.example.".into(),
            ]),
        );
        answers.insert(("other.example".into(), "A".into()), Err("timeout".into()));
        assert_eq!(mx_status(answers).await, "error");
        // Expected host with no address at all: wrong, never ok.
        let mut answers = fake_answers();
        answers.remove(&("mail.company.id".into(), "A".into()));
        assert_eq!(mx_status(answers).await, "wrong");
        // More MX hosts than the validation cap: wrong.
        let mut answers = fake_answers();
        answers.insert(
            ("company.id".into(), "MX".into()),
            Ok((0..9).map(|i| format!("10 mx{i}.company.id.")).collect()),
        );
        assert_eq!(mx_status(answers).await, "wrong");
        // Resolver failure while checking the alias: error.
        let mut answers = fake_answers();
        answers.insert(
            ("company.id".into(), "MX".into()),
            Ok(vec!["10 mx.company.id.".into()]),
        );
        answers.insert(("mx.company.id".into(), "A".into()), Err("timeout".into()));
        assert_eq!(mx_status(answers).await, "error");
    }

    #[test]
    fn doh_answer_parsing_distinguishes_nxdomain_from_failure() {
        let nx = json!({"Status": 3});
        assert_eq!(parse_doh_answer(&nx, "MX").unwrap(), Vec::<String>::new());
        let servfail = json!({"Status": 2});
        assert!(parse_doh_answer(&servfail, "MX").is_err());
        let truncated = json!({"Status": 0, "TC": true, "Answer": []});
        assert!(parse_doh_answer(&truncated, "MX").is_err());
        let answer = json!({"Status": 0, "Answer": [
            {"name": "company.id", "type": 5, "data": "elsewhere.id."},
            {"name": "company.id", "type": 15, "data": "10 mail.company.id."}
        ]});
        assert_eq!(
            parse_doh_answer(&answer, "MX").unwrap(),
            vec!["10 mail.company.id.".to_string()]
        );
        // Malformed Answer shapes are errors, never missing.
        assert!(parse_doh_answer(&json!({"Status": 0, "Answer": {}}), "MX").is_err());
        assert!(parse_doh_answer(
            &json!({"Status": 0, "Answer": [{"type": 15, "data": 10}]}),
            "MX"
        )
        .is_err());
        assert!(parse_doh_answer(
            &json!({"Status": 0, "Answer": [{"data": "10 mail.company.id."}]}),
            "MX"
        )
        .is_err());
        // Valid NOERROR with no Answer is missing, not error.
        assert_eq!(
            parse_doh_answer(&json!({"Status": 0}), "MX").unwrap(),
            Vec::<String>::new()
        );
        let txt = json!({"Status": 0, "Answer": [
            {"name": "x.id", "type": 16, "data": "\"v=DKIM1; p=abc\" \"def\""}
        ]});
        assert_eq!(
            parse_doh_answer(&txt, "TXT").unwrap(),
            vec!["v=DKIM1; p=abcdef".to_string()]
        );
    }

    // Fake Stalwart management server: domain get/set only.
    struct FakeMgmt {
        base_url: String,
        created: Arc<Mutex<Vec<String>>>,
        destroyed: Arc<Mutex<Vec<String>>>,
        _task: tokio::task::JoinHandle<()>,
    }

    async fn fake_mgmt(existing: Option<(&str, &str)>, conflict_first_create: bool) -> FakeMgmt {
        fake_mgmt_zone(existing, conflict_first_create, false).await
    }

    async fn fake_mgmt_zone(
        existing: Option<(&str, &str)>,
        conflict_first_create: bool,
        zone_fails: bool,
    ) -> FakeMgmt {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let created = Arc::new(Mutex::new(Vec::new()));
        let destroyed = Arc::new(Mutex::new(Vec::new()));
        let (task_created, task_destroyed) = (created.clone(), destroyed.clone());
        let create_attempted = Arc::new(Mutex::new(false));
        let task_attempted = create_attempted.clone();
        let existing = existing.map(|(id, name)| (id.to_string(), name.to_string()));
        let task = tokio::spawn(async move {
            loop {
                let Ok(Ok((mut stream, _))) =
                    timeout(TokioDuration::from_secs(5), listener.accept()).await
                else {
                    return;
                };
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut expected: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    bytes.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(end);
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
                    if let Some(end) = expected {
                        if bytes.len() >= end {
                            break;
                        }
                    }
                }
                let end = header_end.unwrap();
                let body: serde_json::Value =
                    serde_json::from_slice(&bytes[end + 4..]).unwrap_or(json!(null));
                let method = body["methodCalls"][0][0].as_str().unwrap_or_default();
                let args = &body["methodCalls"][0][1];
                let result = match method {
                    "x:Domain/get" => {
                        if args["properties"]
                            .as_array()
                            .is_some_and(|p| p.iter().any(|v| v == "dnsZoneFile"))
                        {
                            if zone_fails {
                                json!({"list": [], "notFound": ["d1"]})
                            } else {
                                json!({"list": [{"id": "d1", "name": "company.id",
                                    "dnsZoneFile": ZONE}], "notFound": []})
                            }
                        } else if conflict_first_create && *task_attempted.lock().unwrap() {
                            json!({"list": [{"id": "d1", "name": "company.id",
                                "catchAllAddress": null}], "notFound": []})
                        } else if let Some((id, name)) = &existing {
                            json!({"list": [{"id": id, "name": name,
                                "catchAllAddress": null}], "notFound": []})
                        } else {
                            json!({"list": [], "notFound": []})
                        }
                    }
                    "x:Domain/set" => {
                        if let Some(create) = args["create"]["new"].as_object() {
                            let name = create["name"].as_str().unwrap_or_default();
                            task_created.lock().unwrap().push(name.to_string());
                            if conflict_first_create && !*task_attempted.lock().unwrap() {
                                *task_attempted.lock().unwrap() = true;
                                json!({"created": {}, "notCreated": {"new":
                                    {"type": "invalidProperties",
                                     "description": "domain already taken"}}})
                            } else {
                                json!({"created": {"new": {"id": "d1"}}, "notCreated": {}})
                            }
                        } else if let Some(destroy) = args["destroy"].as_array() {
                            for id in destroy {
                                task_destroyed
                                    .lock()
                                    .unwrap()
                                    .push(id.as_str().unwrap_or_default().to_string());
                            }
                            json!({"destroyed": destroy, "notDestroyed": {}})
                        } else {
                            json!({})
                        }
                    }
                    _ => json!({}),
                };
                let payload = serde_json::to_vec(&json!({
                    "methodResponses": [[method, result, "c"]]
                }))
                .unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
                let _ = stream.flush().await;
            }
        });
        FakeMgmt {
            base_url,
            created,
            destroyed,
            _task: task,
        }
    }

    async fn test_state(fake: &FakeMgmt) -> Arc<AppState> {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        for (id, email, role) in [
            ("u-owner", "owner@x.id", "owner"),
            ("u-admin", "admin@x.id", "admin"),
            ("u-member", "member@x.id", "member"),
        ] {
            sqlx::query(
                "INSERT INTO app_users (id,email,display_name,role,status,created_at,updated_at) \
                 VALUES (?,?,?,?, 'active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            )
            .bind(id)
            .bind(email)
            .bind(id)
            .bind(role)
            .execute(&pool)
            .await
            .unwrap();
        }
        Arc::new(AppState {
            pool,
            organize_lock: tokio::sync::Mutex::new(()),
            jmap: iris_mail::JmapClient::new("http://127.0.0.1:9".into()),
            http: reqwest::Client::new(),
            dns: Arc::new(FakeResolver {
                answers: fake_answers(),
            }),
            relay: None,
            registry: tokio::sync::RwLock::new(crate::integration_apps::default_registry()),
            html_bodies: crate::html_body::HtmlBodyStore::new(),
            heartbeat: crate::heartbeat::HeartbeatState::new(),
            mail_watch: crate::notify::MailWatch::from_limits(),
            config: iris_config::Config {
                env: "test".into(),
                host: "127.0.0.1".into(),
                port: 8000,
                database_url: "sqlite::memory:".into(),
                session_secret: "test-secret".into(),
                turnstile_secret_key: String::new(),
                turnstile_hostnames: Vec::new(),
                turnstile_siteverify_url: String::new(),
                stalwart_api_url: "http://127.0.0.1:9".into(),
                stalwart_management_url: fake.base_url.clone(),
                stalwart_admin_user: "admin".into(),
                stalwart_admin_password: "secret".into(),
                heartbeat_mailbox_user: String::new(),
                heartbeat_mailbox_password: String::new(),
                heartbeat_token: String::new(),
                temp_inbox_domain: "example.test".into(),
                temp_inbox_default_expiry_hours: 1,
                temp_inbox_mail_user: String::new(),
                temp_inbox_mail_password: String::new(),
                send_local_domains: vec![],
                send_external: false,
                resend_api_key: String::new(),
                brevo_api_key: String::new(),
                integration_email_from: "no-reply@example.com".into(),
                integration_email_enabled: false,
                password_reset_service_token: String::new(),
                password_reset_email_from: String::new(),
                password_reset_email_to: String::new(),
                password_reset_public_origin: String::new(),
                resend_api_url: String::new(),
                brevo_api_url: String::new(),
                mail_content_origin: String::new(),
                admin_emails: vec![],
            },
        })
    }

    fn actor(id: &str, email: &str, role: &str) -> CurrentUser {
        CurrentUser {
            user_id: id.into(),
            email: email.into(),
            role: role.into(),
            creds: Creds {
                user: email.into(),
                pass: "app".into(),
            },
            session_id: "sess".into(),
            session_token: "tok".into(),
            ip: "127.0.0.1".into(),
            mailbox_creds: vec![],
        }
    }

    async fn body_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn create_domain_mirrors_audits_and_returns_records() {
        let fake = fake_mgmt(None, false).await;
        let s = test_state(&fake).await;
        let resp = create_domain(
            State(s.clone()),
            Extension(actor("u-admin", "admin@x.id", "admin")),
            Json(CreateDomainBody {
                name: "Company.ID".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = body_json(resp).await;
        assert_eq!(body["domain"]["name"], "company.id");
        assert_eq!(body["records"][0]["kind"], "mx");
        assert_eq!(fake.created.lock().unwrap().as_slice(), ["company.id"]);
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'company.domain_create'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(audit_count, 1);

        // Duplicate is a conflict, member is forbidden, junk is 400.
        let dup = create_domain(
            State(s.clone()),
            Extension(actor("u-admin", "admin@x.id", "admin")),
            Json(CreateDomainBody {
                name: "company.id".into(),
            }),
        )
        .await;
        assert_eq!(dup.unwrap_err().0, StatusCode::CONFLICT);
        let member = list_domains(
            State(s.clone()),
            Extension(actor("u-member", "member@x.id", "member")),
        )
        .await;
        assert_eq!(member.unwrap_err().0, StatusCode::FORBIDDEN);
        let junk = create_domain(
            State(s.clone()),
            Extension(actor("u-admin", "admin@x.id", "admin")),
            Json(CreateDomainBody {
                name: "mail.internal".into(),
            }),
        )
        .await;
        assert_eq!(junk.unwrap_err().0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn existing_stalwart_domain_is_adopted_not_recreated() {
        let fake = fake_mgmt(Some(("d1", "company.id")), false).await;
        let s = test_state(&fake).await;
        let resp = create_domain(
            State(s.clone()),
            Extension(actor("u-owner", "owner@x.id", "owner")),
            Json(CreateDomainBody {
                name: "company.id".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert!(fake.created.lock().unwrap().is_empty());
        assert!(fake.destroyed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn create_conflict_adopts_the_domain_that_appeared() {
        // Resolve misses, create loses a race and answers
        // taken, resolve again finds the domain: adopt it
        // instead of answering 409 for a domain that exists.
        let fake = fake_mgmt(None, true).await;
        let s = test_state(&fake).await;
        let resp = create_domain(
            State(s.clone()),
            Extension(actor("u-admin", "admin@x.id", "admin")),
            Json(CreateDomainBody {
                name: "company.id".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert!(fake.destroyed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn create_domain_zone_read_failure_still_answers_201_with_warning() {
        let fake = fake_mgmt_zone(None, false, true).await;
        let s = test_state(&fake).await;
        let resp = create_domain(
            State(s.clone()),
            Extension(actor("u-admin", "admin@x.id", "admin")),
            Json(CreateDomainBody {
                name: "company.id".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = body_json(resp).await;
        assert_eq!(body["domain"]["name"], "company.id");
        assert_eq!(body["records"].as_array().unwrap().len(), 0);
        assert!(body["records_warning"]
            .as_str()
            .unwrap()
            .contains("Show records to publish"));
        // The domain exists, so a retry is a plain duplicate,
        // not a half-created state.
        let listed = list_domains(
            State(s.clone()),
            Extension(actor("u-admin", "admin@x.id", "admin")),
        )
        .await
        .unwrap();
        assert_eq!(
            body_json(listed).await["domains"].as_array().unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn ptr_check_is_capped_at_four_addresses() {
        let expected = parse_zone_file(ZONE, "company.id");
        let mut answers = fake_answers();
        // Six A records; only the first four may be queried.
        // The matching PTR sits on the sixth address, so a
        // capped check must not report ok from it.
        let ips: Vec<String> = (10..16).map(|n| format!("203.0.113.{n}")).collect();
        answers.insert(("mail.company.id".into(), "A".into()), Ok(ips));
        for n in 10..15 {
            answers.insert(
                (format!("{n}.113.0.203.in-addr.arpa"), "PTR".into()),
                Ok(vec!["other.id.".into()]),
            );
        }
        answers.insert(
            ("15.113.0.203.in-addr.arpa".into(), "PTR".into()),
            Ok(vec!["mail.company.id.".into()]),
        );
        let resolver = FakeResolver { answers };
        let checks = check_records(&resolver, &expected).await;
        let ptr = checks.iter().find(|c| c.record.kind == "ptr").unwrap();
        assert_eq!(ptr.status, "wrong", "sixth address must not be queried");
    }

    #[tokio::test]
    async fn older_check_start_timestamp_loses_cache_guard() {
        // dns_check stamps checked_at before querying. A check
        // that started earlier but finishes later therefore
        // carries the older timestamp and save_check_tx drops
        // it instead of overwriting the newer cached result.
        let fake = fake_mgmt(None, false).await;
        let s = test_state(&fake).await;
        let resp = create_domain(
            State(s.clone()),
            Extension(actor("u-admin", "admin@x.id", "admin")),
            Json(CreateDomainBody {
                name: "company.id".into(),
            }),
        )
        .await
        .unwrap();
        let domain_id = body_json(resp).await["domain"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        for (at, ready) in [
            ("2026-12-16T10:00:00+00:00", true),
            ("2026-12-16T09:00:00+00:00", false),
        ] {
            let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
            domains_db::save_check_tx(
                &mut tx,
                &domain_id,
                at,
                &format!("{{\"ready\":{ready},\"records\":[]}}"),
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        let listed = list_domains(
            State(s.clone()),
            Extension(actor("u-admin", "admin@x.id", "admin")),
        )
        .await
        .unwrap();
        let listed = body_json(listed).await;
        assert_eq!(listed["domains"][0]["last_check"]["ready"], true);
        assert_eq!(
            listed["domains"][0]["last_checked_at"],
            "2026-12-16T10:00:00+00:00"
        );
    }

    #[tokio::test]
    async fn dns_check_caches_result_and_audits() {
        let fake = fake_mgmt(None, false).await;
        let s = test_state(&fake).await;
        let resp = create_domain(
            State(s.clone()),
            Extension(actor("u-admin", "admin@x.id", "admin")),
            Json(CreateDomainBody {
                name: "company.id".into(),
            }),
        )
        .await
        .unwrap();
        let domain_id = body_json(resp).await["domain"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let resp = dns_check(
            State(s.clone()),
            Extension(actor("u-admin", "admin@x.id", "admin")),
            Path(domain_id.clone()),
        )
        .await
        .unwrap();
        let body = body_json(resp).await;
        // ed25519 DKIM missing: not ready.
        assert_eq!(body["check"]["ready"], false);
        let listed = list_domains(
            State(s.clone()),
            Extension(actor("u-admin", "admin@x.id", "admin")),
        )
        .await
        .unwrap();
        let listed = body_json(listed).await;
        assert_eq!(listed["domains"][0]["last_check"]["ready"], false);
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'company.domain_dns_check'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(audit_count, 1);

        // A slow older check finishing late must not overwrite
        // the newer cached result.
        let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        domains_db::save_check_tx(
            &mut tx,
            &domain_id,
            "2020-01-01T00:00:00+00:00",
            "{\"ready\":true,\"records\":[]}",
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let listed = list_domains(
            State(s.clone()),
            Extension(actor("u-admin", "admin@x.id", "admin")),
        )
        .await
        .unwrap();
        let listed = body_json(listed).await;
        assert_eq!(listed["domains"][0]["last_check"]["ready"], false);
    }
}
