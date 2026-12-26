//! One-time render URLs for the separate mail-content origin.
//!
//! The web already fetches `html_body` through the authenticated message
//! endpoint, so it cannot hand the session cookie to another origin to
//! fetch the body again: the session cookie is host-only (no `Domain=`,
//! see `iris_auth::set_cookie`) and must stay that way. Instead the
//! authenticated mint endpoint stores the body here under a random token
//! and returns an absolute URL on the content origin; the public serve
//! endpoint claims it once and deletes it. No credential ever enters the
//! token: the token is only an index into this process-local store, and
//! the stored body is bound to one user + one mailbox + one message +
//! one allow-remote-images flag, with a short expiry.
//!
//! Remote images never load directly from the content origin. When the
//! reader allows them, minting rewrites every remote image source in
//! the body to the grant-bound proxy path under this same message
//! (`.../html-body/img-proxy`) and records the exact image URLs of
//! this body in an image grant. The grant token is random, travels
//! only inside the claimed HTML, activates on claim, and expires
//! shortly after. The proxy route therefore needs no session (the
//! frame has none) and is not a public proxy: without a live grant
//! token it answers 404, and with one it fetches only the URLs that
//! were in that one body, a bounded number of times each, charged to
//! the minting user's image-proxy rate limit. The body CSP allows
//! images only from `data:`, `cid:`, and that one proxy path on the
//! content origin, never a bare `https:` source, so a source form
//! the rewriter misses stays blocked instead of leaking the reader
//! IP to the sender's image host.
//!
//! The store is deliberately in-memory: entries live at most
//! [`HTML_BODY_TOKEN_TTL_SECS`] seconds, are capped by entry count,
//! total bytes, and per-mailbox bytes, and a restart only invalidates
//! pending URLs (the web falls back to the srcdoc frame). Temp inboxes
//! have no mint endpoint yet, so they keep the srcdoc path.

use iris_config::limits::{
    HTML_BODY_IMAGE_GRANT_TTL_SECS, HTML_BODY_TOKEN_TTL_SECS, MAX_HTML_BODY_IMAGE_FETCHES_PER_URL,
    MAX_HTML_BODY_IMAGE_GRANTS, MAX_HTML_BODY_IMAGE_GRANT_URL_BYTES, MAX_HTML_BODY_IMAGE_URLS,
    MAX_PENDING_HTML_BODIES, MAX_PENDING_HTML_BODY_BYTES_PER_MAILBOX,
    MAX_PENDING_HTML_BODY_BYTES_TOTAL,
};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Proxy path suffix under one message's html-body route. The content
/// origin vhost proxies exactly the html-body path and this suffix,
/// everything else 404s there.
pub const HTML_BODY_IMG_PROXY_SUFFIX: &str = "/html-body/img-proxy";

/// The CSP served with a stored HTML body. Everything is denied
/// except inline styles (real HTML mail relies on them) and images.
/// Remote images are rewritten to the grant-bound proxy at mint
/// time, so `allow_remote` adds only that one proxy path on the
/// content origin, never `https:`: a direct load would hand the
/// reader IP to the sender's image host. `frame-ancestors` is
/// intentionally NOT set here: the content vhost adds it at deploy
/// time (nginx or Caddy), because the app origin is deployment
/// config, and a second CSP header is enforced alongside this one.
/// See `docs/separate-mail-origin.md`.
///
/// Callers must pass validated ids and the normalized content
/// origin; this only interpolates them.
pub fn mail_body_csp(
    allow_remote: bool,
    content_origin: &str,
    mailbox_id: &str,
    message_id: &str,
) -> String {
    let proxy = if allow_remote && !content_origin.is_empty() {
        format!(
            " {content_origin}/api/v1/mailboxes/{mailbox_id}/messages/{message_id}{HTML_BODY_IMG_PROXY_SUFFIX}"
        )
    } else {
        String::new()
    };
    format!(
        "default-src 'none'; script-src 'none'; object-src 'none'; media-src 'none'; font-src 'none'; connect-src 'none'; worker-src 'none'; manifest-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'; style-src 'unsafe-inline'; img-src data: cid:{proxy}"
    )
}

/// Dark stylesheet prepended to a stored body minted with the dark
/// flag, Gmail-style: dark surface and light text forced over sender
/// light backgrounds, container backgrounds transparent, link
/// backgrounds kept so brand buttons survive, images untouched.
/// Keep in step with mailDarkStyle in apps/web/src/reader-helpers.ts.
pub const DARK_MAIL_STYLE: &str = "<style>html,body{background:#171310!important;color:#f2ede4!important}body,table,tbody,thead,tfoot,tr,td,th,div,p,section,article,header,footer,main,center,ul,ol,li,span{border-color:#3a332b!important}table,tbody,thead,tfoot,tr,td,th,div,p,section,article,header,footer,main,center{background-color:transparent!important}*{color:#f2ede4!important}a,a *{color:#e8786d!important}blockquote{border-left:3px solid #3a332b!important;color:#bdb4a5!important}pre,code{background:#100d0a!important}hr{border-color:#3a332b!important}</style>";

/// Absolute render URL on the content origin for one stored body.
/// Callers must pass already-validated ids (mailbox from the DB lookup,
/// message through `valid_message_id`); this only interpolates them.
pub fn html_body_url(
    content_origin: &str,
    mailbox_id: &str,
    message_id: &str,
    token: &str,
) -> String {
    format!(
        "{content_origin}/api/v1/mailboxes/{mailbox_id}/messages/{message_id}/html-body?t={token}"
    )
}

/// Relative grant-bound proxy URL for one remote image of one body.
/// Relative on purpose: the frame resolves it against the content
/// origin it was served from.
fn image_proxy_url(mailbox_id: &str, message_id: &str, grant: &str, url: &str) -> String {
    format!(
        "/api/v1/mailboxes/{mailbox_id}/messages/{message_id}{HTML_BODY_IMG_PROXY_SUFFIX}?g={grant}&u={}",
        percent_encode(url)
    )
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Collects the remote image URLs of one body while rewriting them
/// to the grant-bound proxy. One collector per mint: the URL set it
/// ends with becomes the grant allowlist, so a URL is fetchable
/// through the grant only if the rewriter put it there.
struct ImageRewriter<'a> {
    mailbox_id: &'a str,
    message_id: &'a str,
    grant: &'a str,
    urls: Vec<String>,
    seen: HashSet<String>,
}

impl ImageRewriter<'_> {
    /// Rewrite one source value, or return it unchanged. Only
    /// `https:` and protocol-relative (upgraded to `https:`)
    /// sources are remote; `http:`, `data:`, `cid:` and relative
    /// sources stay as written and the CSP decides their fate.
    /// URLs past the distinct-count cap also stay as written: the
    /// CSP blocks the direct load, so the cap costs an image,
    /// never the reader IP.
    /// Rewrite one attribute source value. Browsers decode HTML
    /// character references in attribute values before fetching,
    /// so decode once here: `?x=1&#38;y=2` and `?x=1&amp;y=2`
    /// both fetch `?x=1&y=2`. A value that does not rewrite
    /// stays byte for byte as written.
    fn rewrite_src_attr(&mut self, value: &str) -> String {
        let decoded = decode_char_refs(value);
        let rewritten = self.rewrite_src(&decoded);
        if rewritten == decoded {
            value.to_string()
        } else {
            rewritten
        }
    }

    fn rewrite_src(&mut self, value: &str) -> String {
        // Browsers strip ASCII tab and newline from URLs before
        // fetching, so `ht&#9;tps://...` (decoded above) and a
        // literal tab in a style element both fetch as https.
        // Strip them before classifying, or such a source would
        // slip past the rewriter unproxied. A non-remote value
        // still returns byte for byte as written. Mirrors
        // rewriteSrcValue in apps/web/src/remote-images.ts.
        let stripped: String = value
            .chars()
            .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
            .collect();
        let trimmed = stripped.trim();
        let lower = trimmed.to_ascii_lowercase();
        let normalized = if lower.starts_with("https://") {
            trimmed.to_string()
        } else if trimmed.starts_with("//") {
            format!("https:{trimmed}")
        } else {
            return value.to_string();
        };
        if normalized.len() > 4096 {
            return value.to_string();
        }
        if !self.seen.contains(&normalized) {
            if self.urls.len() >= MAX_HTML_BODY_IMAGE_URLS {
                return value.to_string();
            }
            self.seen.insert(normalized.clone());
            self.urls.push(normalized.clone());
        }
        image_proxy_url(self.mailbox_id, self.message_id, self.grant, &normalized)
    }

    /// Rewrite the remote candidates in a srcset value. Candidates
    /// are parsed the way browsers parse srcset: a URL runs to the
    /// next whitespace, so commas inside a URL belong to the URL.
    /// A comma after the URL or its descriptor separates
    /// candidates. Descriptors and non-remote candidates are kept
    /// byte for byte. Mirrors `rewriteSrcsetValue` in
    /// apps/web/src/remote-images.ts.
    fn rewrite_srcset(&mut self, value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = String::with_capacity(value.len());
        let mut i = 0;
        while i < bytes.len() {
            let sep_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
                i += 1;
            }
            out.push_str(&value[sep_start..i]);
            if i >= bytes.len() {
                break;
            }
            let url_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let mut url = &value[url_start..i];
            let trailing_len = url.len() - url.trim_end_matches(',').len();
            let trailing = &url[url.len() - trailing_len..];
            if trailing_len > 0 {
                url = &url[..url.len() - trailing_len];
            }
            let rewritten = self.rewrite_src_attr(url);
            out.push_str(&rewritten);
            out.push_str(trailing);
            if trailing_len > 0 {
                continue;
            }
            let desc_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            out.push_str(&value[desc_start..i]);
        }
        out
    }

    /// Rewrite `url(...)` references in CSS text (a style attribute
    /// or a style element). Quoted and unquoted forms both count;
    /// anything that does not parse stays byte for byte and the
    /// CSP blocks a direct remote load. `from_attr` marks a style
    /// attribute, whose URL values the browser entity-decodes;
    /// style element text is raw and never decoded.
    fn rewrite_css(&mut self, css: &str, from_attr: bool) -> String {
        let lower = css.to_ascii_lowercase();
        let bytes = css.as_bytes();
        let mut out = String::with_capacity(css.len());
        let mut pos = 0;
        while let Some(found) = lower[pos..].find("url(") {
            let start = pos + found;
            // `url(` must not be the tail of a longer function name.
            if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'-') {
                out.push_str(&css[pos..start + 4]);
                pos = start + 4;
                continue;
            }
            let mut i = start + 4;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let quote = match bytes.get(i) {
                Some(b'"') => Some(b'"'),
                Some(b'\'') => Some(b'\''),
                _ => None,
            };
            let url_start = if quote.is_some() { i + 1 } else { i };
            let url_end = match quote {
                Some(q) => bytes[url_start..]
                    .iter()
                    .position(|b| *b == q)
                    .map(|offset| url_start + offset),
                None => bytes[url_start..]
                    .iter()
                    .position(|b| *b == b')' || b.is_ascii_whitespace())
                    .map(|offset| url_start + offset),
            };
            let Some(url_end) = url_end else {
                break;
            };
            let mut end = url_end + usize::from(quote.is_some());
            while end < bytes.len() && bytes[end].is_ascii_whitespace() {
                end += 1;
            }
            if bytes.get(end) != Some(&b')') {
                // Malformed token: copy through everything this
                // candidate already scanned. Advancing only past
                // `url(` would rescan the same suffix for every
                // nested candidate, which is quadratic on a body
                // of repeated `url(`.
                out.push_str(&css[pos..end]);
                pos = end;
                continue;
            }
            let url = &css[url_start..url_end];
            let rewritten = if from_attr {
                self.rewrite_src_attr(url)
            } else {
                self.rewrite_src(url)
            };
            out.push_str(&css[pos..start]);
            if rewritten == url {
                out.push_str(&css[start..=end]);
            } else {
                // Keep the original quoting: this CSS may sit in a
                // style attribute delimited by the other quote, and
                // the proxy URL itself needs no quoting.
                out.push_str("url(");
                if let Some(q) = quote {
                    out.push(q as char);
                }
                out.push_str(&rewritten);
                if let Some(q) = quote {
                    out.push(q as char);
                }
                out.push(')');
            }
            pos = end + 1;
        }
        out.push_str(&css[pos..]);
        out
    }
}

/// Decode HTML character references in an attribute value once,
/// the way the browser does before fetching: `&amp;` (any case),
/// the other named references that can appear in a URL, and
/// numeric references in decimal (`&#38;`) or hex (`&#x26;`).
/// A reference needs its semicolon; anything else stays literal.
/// Invalid scalar values become U+FFFD, as in HTML parsing.
/// Style element text must never pass through here: HTML does
/// not decode references there.
fn decode_char_refs(value: &str) -> String {
    if !value.contains('&') {
        return value.to_string();
    }
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut pos = 0;
    while pos < bytes.len() {
        if bytes[pos] != b'&' {
            let ch_len = value[pos..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&value[pos..pos + ch_len]);
            pos += ch_len;
            continue;
        }
        let rest = &value[pos + 1..];
        let named = [
            ("amp;", '&'),
            ("lt;", '<'),
            ("gt;", '>'),
            ("quot;", '"'),
            ("apos;", '\''),
        ]
        .into_iter()
        .find(|(name, _)| {
            rest.len() >= name.len() && rest[..name.len()].eq_ignore_ascii_case(name)
        });
        if let Some((name, ch)) = named {
            out.push(ch);
            pos += 1 + name.len();
            continue;
        }
        if let Some(numeric) = rest.strip_prefix('#') {
            let (digits, radix) = match numeric
                .strip_prefix('x')
                .or_else(|| numeric.strip_prefix('X'))
            {
                Some(hex) => (hex, 16),
                None => (numeric, 10),
            };
            let digit_len = digits
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric())
                .count();
            if digit_len > 0 && digits.as_bytes().get(digit_len) == Some(&b';') {
                if let Ok(code) = u32::from_str_radix(&digits[..digit_len], radix) {
                    out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                    pos = value.len() - digits.len() + digit_len + 1;
                    continue;
                }
            }
        }
        out.push('&');
        pos += 1;
    }
    out
}

struct Attr {
    name: String,
    value: Option<String>,
    value_start: usize,
    value_end: usize,
}

/// Attributes of one tag string, with value spans for splicing.
/// Parsing stops at the first shape it cannot read; the rest of
/// the tag is then left untouched. Mirrors `parseAttrs` in
/// apps/web/src/remote-images.ts.
fn parse_attrs(tag: &str, from: usize) -> Vec<Attr> {
    let bytes = tag.as_bytes();
    let mut attrs = Vec::new();
    let mut i = from;
    loop {
        // Separators between attributes: whitespace and stray `/`.
        let sep_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            break;
        }
        if i == sep_start {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'/' | b'>')
        {
            i += 1;
        }
        if i == name_start {
            break;
        }
        let name = tag[name_start..i].to_ascii_lowercase();
        // Optional `= value`, quoted or unquoted.
        let mut j = i;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if bytes.get(j) != Some(&b'=') {
            attrs.push(Attr {
                name,
                value: None,
                value_start: 0,
                value_end: 0,
            });
            continue;
        }
        j += 1;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let (value_start, value_end, next) = match bytes.get(j) {
            Some(b'"') | Some(b'\'') => {
                let quote = bytes[j];
                match bytes[j + 1..].iter().position(|b| *b == quote) {
                    Some(offset) => (j + 1, j + 1 + offset, j + 1 + offset + 1),
                    None => break,
                }
            }
            _ => {
                let start = j;
                while j < bytes.len() && !bytes[j].is_ascii_whitespace() && bytes[j] != b'>' {
                    j += 1;
                }
                (start, j, j)
            }
        };
        attrs.push(Attr {
            name,
            value: Some(tag[value_start..value_end].to_string()),
            value_start,
            value_end,
        });
        i = next;
    }
    attrs
}

/// Byte offset of `needle` (ASCII) in `haystack`, case
/// insensitive, scanning forward without allocating.
fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let hay = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
}

/// Rewrite every remote image source in `html` to the grant-bound
/// proxy and return the rewritten HTML plus the exact URL allowlist
/// for the grant. Covered loads: `img`/`source`/`input` src and
/// srcset, SVG `image` href, `poster` and `background` attributes,
/// and CSS `url(...)` in style attributes and style elements. A
/// form this misses is not a privacy hole: the body CSP has no
/// direct `https:` image source, so it stays blocked.
fn rewrite_remote_images(
    html: &str,
    mailbox_id: &str,
    message_id: &str,
    grant: &str,
) -> (String, Vec<String>) {
    let mut rewriter = ImageRewriter {
        mailbox_id,
        message_id,
        grant,
        urls: Vec::new(),
        seen: HashSet::new(),
    };
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len());
    let mut pos = 0;
    while pos < bytes.len() {
        let Some(found) = html[pos..].find('<') else {
            break;
        };
        let tag_start = pos + found;
        out.push_str(&html[pos..tag_start]);
        // Comments carry no loads; copy them untouched.
        if html[tag_start..].starts_with("<!--") {
            match html[tag_start + 4..].find("-->") {
                Some(offset) => {
                    let end = tag_start + 4 + offset + 3;
                    out.push_str(&html[tag_start..end]);
                    pos = end;
                    continue;
                }
                None => {
                    out.push_str(&html[tag_start..]);
                    pos = bytes.len();
                    continue;
                }
            }
        }
        // Tag name, with an optional closing slash.
        let mut name_start = tag_start + 1;
        let closing = bytes.get(name_start) == Some(&b'/');
        if closing {
            name_start += 1;
        }
        if !bytes
            .get(name_start)
            .is_some_and(|b| b.is_ascii_alphabetic())
        {
            out.push('<');
            pos = tag_start + 1;
            continue;
        }
        let mut name_end = name_start;
        while name_end < bytes.len()
            && (bytes[name_end].is_ascii_alphanumeric() || matches!(bytes[name_end], b'-' | b':'))
        {
            name_end += 1;
        }
        let name = html[name_start..name_end].to_ascii_lowercase();
        // Tag end, respecting quoted attribute values.
        let mut i = name_end;
        let mut quote: Option<u8> = None;
        let mut tag_end = None;
        while i < bytes.len() {
            match quote {
                Some(q) => {
                    if bytes[i] == q {
                        quote = None;
                    }
                }
                None => match bytes[i] {
                    b'"' | b'\'' => quote = Some(bytes[i]),
                    b'>' => {
                        tag_end = Some(i);
                        break;
                    }
                    _ => {}
                },
            }
            i += 1;
        }
        let Some(tag_end) = tag_end else {
            out.push_str(&html[tag_start..]);
            pos = bytes.len();
            continue;
        };
        let tag = &html[tag_start..=tag_end];
        if closing {
            out.push_str(tag);
            pos = tag_end + 1;
            continue;
        }
        let attrs = parse_attrs(tag, name_end - tag_start);
        let input_is_image = name != "input"
            || attrs
                .iter()
                .find(|a| a.name == "type")
                .and_then(|a| a.value.as_deref())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("image"));
        let mut replacements: Vec<(usize, usize, String)> = Vec::new();
        for attr in &attrs {
            let Some(value) = &attr.value else {
                continue;
            };
            let next = match attr.name.as_str() {
                "srcset"
                    if matches!(name.as_str(), "img" | "source" | "input") && input_is_image =>
                {
                    Some(rewriter.rewrite_srcset(value))
                }
                "src" if matches!(name.as_str(), "img" | "input") && input_is_image => {
                    Some(rewriter.rewrite_src_attr(value))
                }
                "href" | "xlink:href" if name == "image" => Some(rewriter.rewrite_src_attr(value)),
                "poster" | "background" => Some(rewriter.rewrite_src_attr(value)),
                "style" => Some(rewriter.rewrite_css(value, true)),
                _ => None,
            };
            if let Some(next) = next {
                if next != *value {
                    replacements.push((attr.value_start, attr.value_end, next));
                }
            }
        }
        // One forward pass: replacements are in source order, so
        // append unchanged spans and replacements once instead of
        // shifting the expanded tail per replacement.
        let mut rewritten_tag = String::with_capacity(tag.len());
        let mut cursor = 0;
        for (start, end, next) in replacements {
            rewritten_tag.push_str(&tag[cursor..start]);
            rewritten_tag.push_str(&next);
            cursor = end;
        }
        rewritten_tag.push_str(&tag[cursor..]);
        out.push_str(&rewritten_tag);
        pos = tag_end + 1;
        // Style element content is CSS text, not markup.
        if name == "style" && !tag.ends_with("/>") {
            // Forward case-insensitive search: lowercasing the
            // remaining document per style element is quadratic
            // on a body of repeated style elements.
            match find_ascii_case_insensitive(&html[pos..], "</style") {
                Some(offset) => {
                    let content = &html[pos..pos + offset];
                    let rewritten = rewriter.rewrite_css(content, false);
                    out.push_str(&rewritten);
                    pos += offset;
                }
                None => {
                    let rewritten = rewriter.rewrite_css(&html[pos..], false);
                    out.push_str(&rewritten);
                    pos = bytes.len();
                }
            }
        }
    }
    out.push_str(&html[pos..]);
    (out, rewriter.urls)
}

struct PendingGrant {
    token: String,
    urls: Vec<String>,
}

struct PendingBody {
    user_id: String,
    mailbox_id: String,
    message_id: String,
    allow_remote: bool,
    dark: bool,
    html: String,
    expires: Instant,
    grant: Option<PendingGrant>,
}

struct ImageGrant {
    user_id: String,
    mailbox_id: String,
    message_id: String,
    /// Exact image URLs of the claimed body, with fetches used.
    urls: HashMap<String, usize>,
    total_fetches: usize,
    expires: Instant,
}

#[derive(Default)]
struct Inner {
    bodies: HashMap<String, PendingBody>,
    grants: HashMap<String, ImageGrant>,
}

/// Process-local store of HTML bodies awaiting a one-time render,
/// plus the image grants activated by claimed bodies.
pub struct HtmlBodyStore {
    inner: Mutex<Inner>,
}

impl HtmlBodyStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
        }
    }

    fn prune_locked(inner: &mut Inner) {
        let now = Instant::now();
        inner.bodies.retain(|_, b| b.expires > now);
        inner.grants.retain(|_, g| g.expires > now);
    }

    /// Store `html` for one render and return its token. Returns
    /// `None` when any cap refuses the body (after pruning expired
    /// entries): entry count, total pending bytes, or the
    /// per-mailbox pending bytes. The byte caps count the stored
    /// (rewritten) HTML, so the caps bound real memory.
    ///
    /// With `allow_remote`, remote image sources are rewritten to
    /// the grant-bound proxy before storing; the grant itself only
    /// activates when the body is claimed.
    pub fn mint(
        &self,
        user_id: &str,
        mailbox_id: &str,
        message_id: &str,
        allow_remote: bool,
        dark: bool,
        html: String,
    ) -> Option<String> {
        let (html, grant) = if allow_remote {
            let grant_token = iris_auth::new_token();
            let (rewritten, urls) =
                rewrite_remote_images(&html, mailbox_id, message_id, &grant_token);
            let grant = if urls.is_empty() {
                None
            } else {
                Some(PendingGrant {
                    token: grant_token,
                    urls,
                })
            };
            (rewritten, grant)
        } else {
            (html, None)
        };
        let mut inner = self.inner.lock().expect("html-body store lock");
        Self::prune_locked(&mut inner);
        if inner.bodies.len() >= MAX_PENDING_HTML_BODIES {
            return None;
        }
        let total_bytes: usize = inner.bodies.values().map(|b| b.html.len()).sum();
        if total_bytes + html.len() > MAX_PENDING_HTML_BODY_BYTES_TOTAL {
            return None;
        }
        let mailbox_bytes: usize = inner
            .bodies
            .values()
            .filter(|b| b.mailbox_id == mailbox_id)
            .map(|b| b.html.len())
            .sum();
        if mailbox_bytes + html.len() > MAX_PENDING_HTML_BODY_BYTES_PER_MAILBOX {
            return None;
        }
        let token = iris_auth::new_token();
        inner.bodies.insert(
            token.clone(),
            PendingBody {
                user_id: user_id.to_string(),
                mailbox_id: mailbox_id.to_string(),
                message_id: message_id.to_string(),
                allow_remote,
                dark,
                html,
                expires: Instant::now() + Duration::from_secs(HTML_BODY_TOKEN_TTL_SECS),
                grant,
            },
        );
        Some(token)
    }

    /// Claim a stored body once. The token is deleted whether or not
    /// the ids match, so a wrong guess cannot be retried against
    /// another message. Returns the HTML, its allow-remote flag, and
    /// its dark-theme flag. A successful claim activates the body's
    /// image grant for a short window; a failed claim activates
    /// nothing.
    pub fn claim(
        &self,
        token: &str,
        mailbox_id: &str,
        message_id: &str,
    ) -> Option<(String, bool, bool)> {
        let mut inner = self.inner.lock().expect("html-body store lock");
        let body = inner.bodies.remove(token)?;
        if body.expires <= Instant::now() {
            return None;
        }
        if body.mailbox_id != mailbox_id || body.message_id != message_id {
            return None;
        }
        if let Some(grant) = body.grant {
            Self::activate_grant_locked(&mut inner, grant, &body.user_id, mailbox_id, message_id);
        }
        Some((body.html, body.allow_remote, body.dark))
    }

    /// Insert one activated grant, evicting the oldest grants until
    /// the grant count and URL-byte caps hold. Eviction costs the
    /// oldest frame its remaining images; it never opens the proxy.
    fn activate_grant_locked(
        inner: &mut Inner,
        grant: PendingGrant,
        user_id: &str,
        mailbox_id: &str,
        message_id: &str,
    ) {
        Self::prune_locked(inner);
        let url_bytes: usize = grant.urls.iter().map(|u| u.len()).sum();
        loop {
            let held_bytes: usize = inner
                .grants
                .values()
                .flat_map(|g| g.urls.keys())
                .map(|u| u.len())
                .sum();
            if inner.grants.len() < MAX_HTML_BODY_IMAGE_GRANTS
                && held_bytes + url_bytes <= MAX_HTML_BODY_IMAGE_GRANT_URL_BYTES
            {
                break;
            }
            let Some(oldest) = inner
                .grants
                .iter()
                .min_by_key(|(_, g)| g.expires)
                .map(|(token, _)| token.clone())
            else {
                break;
            };
            inner.grants.remove(&oldest);
        }
        inner.grants.insert(
            grant.token,
            ImageGrant {
                user_id: user_id.to_string(),
                mailbox_id: mailbox_id.to_string(),
                message_id: message_id.to_string(),
                urls: grant.urls.into_iter().map(|u| (u, 0)).collect(),
                total_fetches: 0,
                expires: Instant::now() + Duration::from_secs(HTML_BODY_IMAGE_GRANT_TTL_SECS),
            },
        );
    }

    /// The minting user of a live grant that carries `url` for this
    /// mailbox and message, without consuming a fetch. The proxy
    /// handler shape-checks the URL, charges that user's rate
    /// limit, then consumes through `consume_image_grant`, which
    /// rechecks every bound under the lock; a spent cap refunds
    /// the charge.
    pub fn image_grant_user(
        &self,
        grant_token: &str,
        mailbox_id: &str,
        message_id: &str,
        url: &str,
    ) -> Option<String> {
        let inner = self.inner.lock().expect("html-body store lock");
        let grant = inner.grants.get(grant_token)?;
        if grant.expires <= Instant::now()
            || grant.mailbox_id != mailbox_id
            || grant.message_id != message_id
            || !grant.urls.contains_key(url)
        {
            return None;
        }
        Some(grant.user_id.clone())
    }

    /// Consume one fetch of `url` under a grant. False when the
    /// grant is unknown, expired, bound to another message, does
    /// not carry the URL, or a fetch cap is spent.
    pub fn consume_image_grant(
        &self,
        grant_token: &str,
        mailbox_id: &str,
        message_id: &str,
        url: &str,
    ) -> bool {
        let mut inner = self.inner.lock().expect("html-body store lock");
        let Some(grant) = inner.grants.get_mut(grant_token) else {
            return false;
        };
        if grant.expires <= Instant::now()
            || grant.mailbox_id != mailbox_id
            || grant.message_id != message_id
        {
            return false;
        }
        let total_cap = MAX_HTML_BODY_IMAGE_URLS * MAX_HTML_BODY_IMAGE_FETCHES_PER_URL;
        if grant.total_fetches >= total_cap {
            return false;
        }
        let Some(used) = grant.urls.get_mut(url) else {
            return false;
        };
        if *used >= MAX_HTML_BODY_IMAGE_FETCHES_PER_URL {
            return false;
        }
        *used += 1;
        grant.total_fetches += 1;
        true
    }

    /// Give one consumed fetch back after the upstream fetch
    /// failed, so a transient failure does not eat one of the
    /// URL's bounded fetches. The caller still charged the user's
    /// rate budget for the attempt and the grant still expires,
    /// so retries stay bounded. Unknown, expired, mismatched, or
    /// never-consumed grants are a no-op: counts never go below
    /// zero and a double refund frees nothing twice beyond the
    /// fetches actually consumed.
    pub fn refund_image_grant(
        &self,
        grant_token: &str,
        mailbox_id: &str,
        message_id: &str,
        url: &str,
    ) {
        let mut inner = self.inner.lock().expect("html-body store lock");
        let Some(grant) = inner.grants.get_mut(grant_token) else {
            return;
        };
        if grant.expires <= Instant::now()
            || grant.mailbox_id != mailbox_id
            || grant.message_id != message_id
        {
            return;
        }
        let Some(used) = grant.urls.get_mut(url) else {
            return;
        };
        if *used == 0 {
            return;
        }
        *used -= 1;
        grant.total_fetches = grant.total_fetches.saturating_sub(1);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("html-body store lock")
            .bodies
            .len()
    }
}

impl Default for HtmlBodyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mint(store: &HtmlBodyStore, mailbox: &str, html: String) -> Option<String> {
        store.mint("user1", mailbox, "msg1", false, false, html)
    }

    #[test]
    fn mint_then_claim_once() {
        let store = HtmlBodyStore::new();
        let token = store
            .mint("user1", "mb1", "msg1", false, true, "<p>hi</p>".into())
            .unwrap();
        assert_eq!(
            store.claim(&token, "mb1", "msg1"),
            Some(("<p>hi</p>".to_string(), false, true))
        );
        assert_eq!(store.claim(&token, "mb1", "msg1"), None);
    }

    #[test]
    fn claim_rejects_wrong_message_and_wrong_mailbox() {
        let store = HtmlBodyStore::new();
        let token = store
            .mint("user1", "mb1", "msg1", true, false, "x".into())
            .unwrap();
        assert_eq!(store.claim(&token, "mb1", "msg2"), None);
        assert_eq!(store.len(), 0, "a wrong claim still burns the token");
        let token = store
            .mint("user1", "mb1", "msg1", true, false, "x".into())
            .unwrap();
        assert_eq!(store.claim(&token, "mb2", "msg1"), None);
    }

    #[test]
    fn unknown_token_claims_nothing() {
        let store = HtmlBodyStore::new();
        assert_eq!(store.claim("nope", "mb1", "msg1"), None);
    }

    #[test]
    fn pending_bodies_are_capped_per_mailbox_by_bytes() {
        let store = HtmlBodyStore::new();
        // One body just under the per-mailbox cap fits; a second
        // body for the same mailbox does not, however small the
        // entry count is. Another mailbox is unaffected.
        let big = "x".repeat(MAX_PENDING_HTML_BODY_BYTES_PER_MAILBOX - 10);
        assert!(mint(&store, "mb1", big).is_some());
        assert!(mint(&store, "mb1", "y".repeat(11)).is_none());
        assert!(mint(&store, "mb1", "y".repeat(10)).is_some());
        assert!(mint(&store, "mb2", "y".repeat(11)).is_some());
        assert_eq!(MAX_PENDING_HTML_BODY_BYTES_PER_MAILBOX, 8 * 1024 * 1024);
    }

    #[test]
    fn pending_bodies_are_capped_in_total_by_bytes() {
        let store = HtmlBodyStore::new();
        // Fill the total cap across distinct mailboxes, each under
        // its own per-mailbox cap, then one more byte is refused.
        let chunk = MAX_PENDING_HTML_BODY_BYTES_PER_MAILBOX;
        let mailboxes = MAX_PENDING_HTML_BODY_BYTES_TOTAL / chunk;
        for i in 0..mailboxes {
            assert!(
                mint(&store, &format!("mb{i}"), "x".repeat(chunk)).is_some(),
                "mailbox {i}"
            );
        }
        assert!(mint(&store, "mb-other", "x".into()).is_none());
        assert_eq!(MAX_PENDING_HTML_BODY_BYTES_TOTAL, 64 * 1024 * 1024);
        // Claiming frees the bytes again.
        let token = {
            let inner = store.inner.lock().unwrap();
            inner.bodies.keys().next().unwrap().clone()
        };
        let mailbox = {
            let inner = store.inner.lock().unwrap();
            inner.bodies[&token].mailbox_id.clone()
        };
        assert!(store.claim(&token, &mailbox, "msg1").is_some());
        assert!(mint(&store, "mb-other", "x".into()).is_some());
    }

    #[test]
    fn csp_never_allows_direct_https_images() {
        let blocked = mail_body_csp(false, "https://mail-content.example.com", "mb1", "msg1");
        assert_eq!(
            blocked,
            "default-src 'none'; script-src 'none'; object-src 'none'; media-src 'none'; font-src 'none'; connect-src 'none'; worker-src 'none'; manifest-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'; style-src 'unsafe-inline'; img-src data: cid:"
        );
        let allowed = mail_body_csp(true, "https://mail-content.example.com", "mb1", "msg1");
        assert!(
            allowed.ends_with(
                "img-src data: cid: https://mail-content.example.com/api/v1/mailboxes/mb1/messages/msg1/html-body/img-proxy"
            ),
            "{allowed}"
        );
        assert!(
            !allowed.contains("https: "),
            "no bare https source: {allowed}"
        );
        assert!(
            !allowed.contains("cid: https: "),
            "no bare https source: {allowed}"
        );
    }

    #[test]
    fn render_url_is_absolute_on_the_content_origin() {
        assert_eq!(
            html_body_url("https://mail-content.example.com", "mb-1", "msg_2", "tok"),
            "https://mail-content.example.com/api/v1/mailboxes/mb-1/messages/msg_2/html-body?t=tok"
        );
    }

    #[test]
    fn remote_images_are_rewritten_to_the_grant_proxy() {
        let html = concat!(
            "<p>hi</p>",
            "<img src=\"https://cdn.example.com/a.png?x=1&amp;y=2\" alt=\"a\">",
            "<img src='//cdn.example.com/b.png'>",
            "<img srcset=\"https://cdn.example.com/c.png 1x, https://cdn.example.com/d.png 2x\">",
            "<picture><source srcset=\"https://cdn.example.com/e.png\"></picture>",
            "<div style=\"background-image:url('https://cdn.example.com/f.png')\"></div>",
            "<style>.hero{background:url(https://cdn.example.com/g.png)}</style>",
            "<table background=\"https://cdn.example.com/h.png\"></table>",
            "<img src=\"cid:logo@x\"><img src=\"data:image/png;base64,AAAA\">",
            "<img src=\"http://cdn.example.com/i.png\">",
            "<a href=\"https://example.com/\">link</a>",
        );
        let (out, urls) = rewrite_remote_images(html, "mb1", "msg1", "grant1");
        assert!(!out.contains("https://cdn.example.com"), "{out}");
        assert!(!out.contains("src='//cdn.example.com"), "{out}");
        assert!(
            out.contains("style=\"background-image:url('/api/v1/mailboxes/"),
            "style attribute quoting survives the rewrite: {out}"
        );
        assert!(out.contains(
            "/api/v1/mailboxes/mb1/messages/msg1/html-body/img-proxy?g=grant1&u=https%3A%2F%2Fcdn.example.com%2Fa.png%3Fx%3D1%26y%3D2"
        ), "{out}");
        // Non-remote sources and links stay byte for byte.
        assert!(out.contains("src=\"cid:logo@x\""), "{out}");
        assert!(
            out.contains("src=\"http://cdn.example.com/i.png\""),
            "{out}"
        );
        assert!(out.contains("href=\"https://example.com/\""), "{out}");
        assert_eq!(
            urls,
            vec![
                "https://cdn.example.com/a.png?x=1&y=2",
                "https://cdn.example.com/b.png",
                "https://cdn.example.com/c.png",
                "https://cdn.example.com/d.png",
                "https://cdn.example.com/e.png",
                "https://cdn.example.com/f.png",
                "https://cdn.example.com/g.png",
                "https://cdn.example.com/h.png",
            ]
        );
    }

    #[test]
    fn numeric_character_references_decode_in_attributes_not_style_text() {
        let html = concat!(
            "<img src=\"https://cdn.example.com/p?x=1&#38;y=2\">",
            "<img src=\"https://cdn.example.com/q?x=1&#x26;y=2\">",
            "<img srcset=\"https://cdn.example.com/r?x=1&#38;y=2 1x\">",
            "<div style=\"background:url(https://cdn.example.com/s?x=1&#38;y=2)\"></div>",
            "<style>.a{background:url(https://cdn.example.com/t?x=1&#38;y=2)}</style>",
            "<img src=\"cid:logo&#38;x\">",
        );
        let (out, urls) = rewrite_remote_images(html, "mb1", "msg1", "grant1");
        assert_eq!(
            urls,
            vec![
                "https://cdn.example.com/p?x=1&y=2",
                "https://cdn.example.com/q?x=1&y=2",
                "https://cdn.example.com/r?x=1&y=2",
                "https://cdn.example.com/s?x=1&y=2",
                // Style element text is raw: the reference stays
                // literal, exactly as the browser would fetch it.
                "https://cdn.example.com/t?x=1&#38;y=2",
            ]
        );
        // Non-remote values stay byte for byte.
        assert!(out.contains("src=\"cid:logo&#38;x\""), "{out}");
        assert_eq!(
            decode_char_refs("a&amp;b&#38;c&#x26;d&bogus;e"),
            "a&b&c&d&bogus;e"
        );
        assert_eq!(decode_char_refs("plain"), "plain");
    }

    #[test]
    fn malformed_css_and_many_style_elements_stay_intact() {
        // Repeated malformed candidates: preserved byte for byte,
        // valid references after them still rewrite.
        let malformed = "url(".repeat(10_000);
        let html = format!(
            "<style>{malformed} x</style><style>.a{{background:url(https://cdn.example.com/a.png)}}</style>"
        );
        let (out, urls) = rewrite_remote_images(&html, "mb1", "msg1", "grant1");
        assert!(out.contains(&malformed), "malformed CSS preserved");
        assert_eq!(urls, vec!["https://cdn.example.com/a.png"]);
        // Many style elements: each closes and rewrites.
        let html = "<style>.a{background:url(https://cdn.example.com/a.png)}</style>".repeat(2_000);
        let (out, urls) = rewrite_remote_images(&html, "mb1", "msg1", "grant1");
        assert_eq!(urls, vec!["https://cdn.example.com/a.png"]);
        assert_eq!(out.matches("img-proxy").count(), 2_000);
        assert_eq!(
            find_ascii_case_insensitive("x</STYLE>y", "</style"),
            Some(1)
        );
        assert_eq!(find_ascii_case_insensitive("none", "</style"), None);
    }

    #[test]
    fn grant_activates_on_claim_and_binds_exact_urls() {
        let store = HtmlBodyStore::new();
        let html = "<img src=\"https://cdn.example.com/a.png\">".to_string();
        let token = store
            .mint("user1", "mb1", "msg1", true, false, html)
            .unwrap();
        // Before the claim the grant token is still inside the
        // stored HTML; extract it the way the frame would see it.
        let stored = {
            let inner = store.inner.lock().unwrap();
            inner.bodies[&token].html.clone()
        };
        let grant = stored
            .split("?g=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string();
        let url = "https://cdn.example.com/a.png";
        // Not active yet, and a wrong claim activates nothing.
        assert_eq!(store.image_grant_user(&grant, "mb1", "msg1", url), None);
        let (claimed, allow_remote, _) = store.claim(&token, "mb1", "msg1").unwrap();
        assert!(allow_remote);
        assert!(claimed.contains(&grant));
        assert_eq!(
            store.image_grant_user(&grant, "mb1", "msg1", url),
            Some("user1".to_string())
        );
        // Bound to this mailbox, this message, and this exact URL:
        // the grant is not a general proxy credential.
        assert_eq!(store.image_grant_user(&grant, "mb2", "msg1", url), None);
        assert_eq!(store.image_grant_user(&grant, "mb1", "msg2", url), None);
        assert_eq!(
            store.image_grant_user(&grant, "mb1", "msg1", "https://cdn.example.com/other.png"),
            None
        );
        assert!(!store.consume_image_grant(
            &grant,
            "mb1",
            "msg1",
            "https://cdn.example.com/other.png"
        ));
        assert!(!store.consume_image_grant("nope", "mb1", "msg1", url));
        // A refund before any consume frees nothing.
        store.refund_image_grant(&grant, "mb1", "msg1", url);
        // Per-URL fetch cap.
        for _ in 0..MAX_HTML_BODY_IMAGE_FETCHES_PER_URL {
            assert!(store.consume_image_grant(&grant, "mb1", "msg1", url));
        }
        assert!(!store.consume_image_grant(&grant, "mb1", "msg1", url));
        // Refunding one failed fetch frees exactly one slot;
        // mismatched and unknown refunds are no-ops.
        store.refund_image_grant(&grant, "mb2", "msg1", url);
        store.refund_image_grant("nope", "mb1", "msg1", url);
        assert!(!store.consume_image_grant(&grant, "mb1", "msg1", url));
        store.refund_image_grant(&grant, "mb1", "msg1", url);
        assert!(store.consume_image_grant(&grant, "mb1", "msg1", url));
        assert!(!store.consume_image_grant(&grant, "mb1", "msg1", url));
    }

    #[test]
    fn tab_and_newline_refs_do_not_hide_a_remote_source() {
        // Browsers strip tab/newline from URLs, so these all fetch
        // as the plain https URL and must rewrite like it.
        for html in [
            "<img src=\"ht&#9;tps://cdn.example.com/a.png\">",
            "<img src=\"https:&#10;//cdn.example.com/a.png\">",
            "<img src=\"/&#13;/cdn.example.com/a.png\">",
            "<img srcset=\"ht&#x9;tps://cdn.example.com/a.png 1x\">",
        ] {
            let (out, urls) = rewrite_remote_images(html, "mb1", "msg1", "grant1");
            assert_eq!(urls, vec!["https://cdn.example.com/a.png"], "{html}");
            assert!(out.contains("img-proxy"), "{html} -> {out}");
            assert!(!out.contains("cdn.example.com/a.png\""), "{out}");
        }
        // Non-remote values stay byte for byte.
        let html = "<img src=\"ci&#9;d:logo\">";
        let (out, urls) = rewrite_remote_images(html, "mb1", "msg1", "grant1");
        assert_eq!(out, html);
        assert!(urls.is_empty());
    }

    #[test]
    fn blocked_remote_images_mint_no_grant() {
        let store = HtmlBodyStore::new();
        let html = "<img src=\"https://cdn.example.com/a.png\">".to_string();
        let token = store
            .mint("user1", "mb1", "msg1", false, false, html.clone())
            .unwrap();
        let (claimed, allow_remote, _) = store.claim(&token, "mb1", "msg1").unwrap();
        assert!(!allow_remote);
        assert_eq!(claimed, html, "no rewrite while remote images are off");
        assert!(store.inner.lock().unwrap().grants.is_empty());
    }

    #[test]
    fn distinct_image_urls_are_capped_per_body() {
        let mut html = String::new();
        for i in 0..MAX_HTML_BODY_IMAGE_URLS + 5 {
            html.push_str(&format!("<img src=\"https://cdn.example.com/{i}.png\">"));
        }
        let (out, urls) = rewrite_remote_images(&html, "mb1", "msg1", "grant1");
        assert_eq!(urls.len(), MAX_HTML_BODY_IMAGE_URLS);
        // Past the cap the source stays as written; the CSP blocks
        // the direct load, so the reader IP still does not leak.
        assert!(out.contains(&format!(
            "src=\"https://cdn.example.com/{}.png\"",
            MAX_HTML_BODY_IMAGE_URLS
        )));
    }
}
