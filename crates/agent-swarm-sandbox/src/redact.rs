//! Leak redaction: exact secret values plus well-known credential token
//! patterns are replaced with [`REDACTED`].
//!
//! * [`LeakRedactor`] — cheap-to-clone, stateless redaction of whole strings.
//! * [`StreamingLeakRedactor`] — incremental redaction of a text stream that
//!   still catches secrets split across chunk boundaries.
//!
//! Unterminated PEM private-key blocks are treated as running to the end of
//! the input (fail closed).

use base64::Engine as _;
use regex::{Regex, RegexSet};
use std::borrow::Cow;
use std::ops::Range;
use std::sync::{Arc, LazyLock};

/// Replacement text for every redacted span.
pub const REDACTED: &str = "[REDACTED]";

/// Exact secrets shorter than this are ignored (too collision-prone).
pub const MIN_SECRET_LEN: usize = 6;

/// Default streaming holdback in bytes (raised to the longest exact secret).
pub const DEFAULT_HOLDBACK: usize = 512;

/// Smallest permitted holdback: long enough to recognise every default
/// pattern's shortest matching prefix (e.g. a full PEM `BEGIN` line).
pub const MIN_HOLDBACK: usize = 64;

/// Default ceiling on bytes held back while waiting for a secret to complete.
pub const DEFAULT_MAX_PENDING: usize = 1 << 20;

/// Bytes retained while discarding an oversized PEM block, so a split
/// `-----END ... PRIVATE KEY-----` marker is still recognised.
const PEM_END_TAIL: usize = 128;

/// Default credential token patterns. A named group `s` narrows the
/// redacted span (e.g. keep the `Bearer ` prefix); otherwise the whole match
/// is redacted.
pub const DEFAULT_PATTERNS: &[&str] = &[
    r"sk-ant-[A-Za-z0-9_\-]{16,}",
    r"sk-[A-Za-z0-9_\-]{16,}",
    r"gh[pousr]_[A-Za-z0-9]{24,}",
    r"github_pat_[A-Za-z0-9_]{22,}",
    r"(?:AKIA|ASIA)[0-9A-Z]{16}",
    r"xox[abprs]-[A-Za-z0-9\-]{10,}",
    r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*",
    r"(?i)\b(?:bearer|basic|token|oauth)\s+(?P<s>[A-Za-z0-9._~+/=\-]{8,})",
    r"(?i)https?://[^/\s:@]+:(?P<s>[^/\s@]+)@",
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
];

/// Stable rule names corresponding 1-to-1 with [`DEFAULT_PATTERNS`].
pub const DEFAULT_PATTERN_NAMES: &[&str] = &[
    "api_key",
    "api_key",
    "github_token",
    "github_token",
    "aws_access_key",
    "slack_token",
    "jwt_token",
    "oauth_bearer_token",
    "url_credentials",
    "pem_private_key",
];

static DEFAULT_REGEXES: LazyLock<Vec<Regex>> =
    LazyLock::new(|| DEFAULT_PATTERNS.iter().map(|p| Regex::new(p).expect("default leak pattern compiles")).collect());
static DEFAULT_REGEX_SET: LazyLock<RegexSet> =
    LazyLock::new(|| RegexSet::new(DEFAULT_PATTERNS).expect("default leak pattern set compiles"));
static DEFAULT_REDACTOR: LazyLock<LeakRedactor> = LazyLock::new(|| LeakRedactor {
    rules: Arc::new(Rules {
        secret_list: Vec::new(),
        exact: None,
        patterns: DEFAULT_REGEXES.clone(),
        pattern_names: DEFAULT_PATTERN_NAMES.to_vec(),
        pattern_set: Some(DEFAULT_REGEX_SET.clone()),
        pem_aware: true,
        max_secret_len: 0,
    }),
});
static PEM_BEGIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----").expect("pem begin compiles"));
static PEM_END: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----").expect("pem end compiles"));

#[derive(Debug)]
struct Rules {
    secret_list: Vec<String>,
    exact: Option<Regex>,
    patterns: Vec<Regex>,
    pattern_names: Vec<&'static str>,
    pattern_set: Option<RegexSet>,
    pem_aware: bool,
    max_secret_len: usize,
}

/// Stateless redactor for exact secrets and credential token patterns.
#[derive(Debug, Clone)]
pub struct LeakRedactor {
    rules: Arc<Rules>,
}

impl Default for LeakRedactor {
    fn default() -> Self {
        DEFAULT_REDACTOR.clone()
    }
}

fn build_exact<I, S>(secrets: I) -> (Vec<String>, Option<Regex>, usize)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut list: Vec<String> =
        secrets.into_iter().map(|s| s.as_ref().to_owned()).filter(|s| s.len() >= MIN_SECRET_LEN).collect();
    list.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    list.dedup();
    let max = list.first().map_or(0, String::len);
    if list.is_empty() {
        return (list, None, 0);
    }
    let alternation = list.iter().map(|s| regex::escape(s)).collect::<Vec<_>>().join("|");
    let re = regex::RegexBuilder::new(&alternation).size_limit(64 << 20).build().ok();
    (list, re, max)
}

fn merge(mut spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    spans.sort_by_key(|r| (r.start, r.end));
    let mut out: Vec<Range<usize>> = Vec::with_capacity(spans.len());
    for s in spans {
        match out.last_mut() {
            Some(last) if s.start <= last.end => last.end = last.end.max(s.end),
            _ => out.push(s),
        }
    }
    out
}

fn apply(text: &str, spans: &[Range<usize>]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    for s in spans {
        out.push_str(&text[pos..s.start]);
        out.push_str(REDACTED);
        pos = s.end;
    }
    out.push_str(&text[pos..]);
    out
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn percent_encode_rfc3986(input: &str, lowercase_hex: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex_digits = if lowercase_hex { LOWER } else { UPPER };
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_digits[(b >> 4) as usize] as char);
            out.push(hex_digits[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Expand a secret into its raw value plus common wire-encoding variants
/// (standard Base64 with/without padding, URL-safe Base64 without padding,
/// and RFC 3986 percent-encoding in uppercase and lowercase hex).
///
/// Secrets shorter than [`MIN_SECRET_LEN`] return an empty list.
pub fn expand_encoded_variants(secret: &str) -> Vec<String> {
    if secret.len() < MIN_SECRET_LEN {
        return Vec::new();
    }
    let bytes = secret.as_bytes();
    let mut variants = vec![
        secret.to_owned(),
        base64::engine::general_purpose::STANDARD.encode(bytes),
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
    ];
    let pct_upper = percent_encode_rfc3986(secret, false);
    if pct_upper != secret {
        variants.push(pct_upper);
        variants.push(percent_encode_rfc3986(secret, true));
    }
    variants.sort();
    variants.dedup();
    variants
}

impl LeakRedactor {
    /// Redact the given exact secrets plus all [`DEFAULT_PATTERNS`].
    pub fn new<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (secret_list, exact, max_secret_len) = build_exact(secrets);
        if secret_list.is_empty() {
            return DEFAULT_REDACTOR.clone();
        }
        Self {
            rules: Arc::new(Rules {
                secret_list,
                exact,
                patterns: DEFAULT_REGEXES.clone(),
                pattern_names: DEFAULT_PATTERN_NAMES.to_vec(),
                pattern_set: Some(DEFAULT_REGEX_SET.clone()),
                pem_aware: true,
                max_secret_len,
            }),
        }
    }

    /// Redact only the given exact secrets (no token patterns).
    pub fn exact_only<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (secret_list, exact, max_secret_len) = build_exact(secrets);
        Self {
            rules: Arc::new(Rules {
                secret_list,
                exact,
                patterns: Vec::new(),
                pattern_names: Vec::new(),
                pattern_set: None,
                pem_aware: false,
                max_secret_len,
            }),
        }
    }

    /// Exact secrets + default patterns + caller-supplied extra patterns.
    pub fn with_extra_patterns<I, S>(secrets: I, extra: &[&str]) -> agent_swarm_core::Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let named: Vec<(&'static str, &str)> = extra.iter().map(|&p| ("custom_pattern", p)).collect();
        Self::with_named_extra_patterns(secrets, &named)
    }

    /// Exact secrets + default patterns + caller-supplied named extra patterns,
    /// all compiled into a single [`RegexSet`] prefilter.
    pub fn with_named_extra_patterns<I, S>(secrets: I, extra: &[(&'static str, &str)]) -> agent_swarm_core::Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (secret_list, exact, max_secret_len) = build_exact(secrets);
        if extra.is_empty() {
            if secret_list.is_empty() {
                return Ok(DEFAULT_REDACTOR.clone());
            }
            return Ok(Self {
                rules: Arc::new(Rules {
                    secret_list,
                    exact,
                    patterns: DEFAULT_REGEXES.clone(),
                    pattern_names: DEFAULT_PATTERN_NAMES.to_vec(),
                    pattern_set: Some(DEFAULT_REGEX_SET.clone()),
                    pem_aware: true,
                    max_secret_len,
                }),
            });
        }
        let mut patterns = DEFAULT_REGEXES.clone();
        let mut pattern_names = DEFAULT_PATTERN_NAMES.to_vec();
        for &(name, p) in extra {
            patterns.push(Regex::new(p).map_err(|e| {
                agent_swarm_core::SwarmError::InvalidRequest(format!("invalid redaction pattern: {e}"))
            })?);
            pattern_names.push(name);
        }
        let pattern_set = RegexSet::new(DEFAULT_PATTERNS.iter().copied().chain(extra.iter().map(|&(_, p)| p)))
            .map_err(|e| agent_swarm_core::SwarmError::InvalidRequest(format!("invalid redaction pattern set: {e}")))?;
        Ok(Self {
            rules: Arc::new(Rules {
                secret_list,
                exact,
                patterns,
                pattern_names,
                pattern_set: Some(pattern_set),
                pem_aware: true,
                max_secret_len,
            }),
        })
    }

    /// Return a new redactor extending this one with additional exact secrets,
    /// preserving all existing exact secrets, patterns, and PEM rules.
    #[must_use]
    pub fn with_secrets<I, S>(&self, extra: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let extra_valid: Vec<String> =
            extra.into_iter().map(|s| s.as_ref().to_owned()).filter(|s| s.len() >= MIN_SECRET_LEN).collect();
        if extra_valid.is_empty() {
            return self.clone();
        }
        let combined = self.rules.secret_list.iter().cloned().chain(extra_valid);
        let (secret_list, exact, max_secret_len) = build_exact(combined);
        Self {
            rules: Arc::new(Rules {
                secret_list,
                exact,
                patterns: self.rules.patterns.clone(),
                pattern_names: self.rules.pattern_names.clone(),
                pattern_set: self.rules.pattern_set.clone(),
                pem_aware: self.rules.pem_aware,
                max_secret_len,
            }),
        }
    }

    /// Return a new redactor that also matches Base64 (standard, unpadded,
    /// URL-safe) and RFC 3986 percent-encoded forms of every configured exact
    /// secret.
    #[must_use]
    pub fn with_encoded_variants(&self) -> Self {
        let expanded: Vec<String> = self.rules.secret_list.iter().flat_map(|s| expand_encoded_variants(s)).collect();
        self.with_secrets(expanded)
    }

    /// Convenience constructor equivalent to
    /// `LeakRedactor::new(secrets).with_encoded_variants()`.
    pub fn new_with_encoded_variants<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::new(secrets).with_encoded_variants()
    }

    /// Length of the longest exact secret (0 when none).
    pub fn max_secret_len(&self) -> usize {
        self.rules.max_secret_len
    }

    /// Complete spans plus the start offsets of unterminated PEM blocks.
    fn scan(&self, text: &str) -> (Vec<Range<usize>>, Vec<usize>) {
        let mut spans = Vec::new();
        if let Some(re) = &self.rules.exact {
            if self.rules.secret_list.len() > 1 {
                if re.is_match(text) {
                    for secret in &self.rules.secret_list {
                        for (start, matched) in text.match_indices(secret.as_str()) {
                            spans.push(start..start + matched.len());
                        }
                    }
                }
            } else {
                spans.extend(re.find_iter(text).map(|m| m.range()));
            }
        } else if !self.rules.secret_list.is_empty() {
            for secret in &self.rules.secret_list {
                for (start, matched) in text.match_indices(secret.as_str()) {
                    spans.push(start..start + matched.len());
                }
            }
        }
        if let Some(set) = &self.rules.pattern_set {
            let matches = set.matches(text);
            if matches.matched_any() {
                for idx in matches.iter() {
                    let re = &self.rules.patterns[idx];
                    for caps in re.captures_iter(text) {
                        let m = caps.name("s").or_else(|| caps.get(0));
                        if let Some(m) = m {
                            if !m.is_empty() {
                                spans.push(m.range());
                            }
                        }
                    }
                }
            }
        }
        let spans = if spans.len() <= 1 { spans } else { merge(spans) };
        let mut open = Vec::new();
        if self.rules.pem_aware && text.contains("-----BEGIN ") {
            for m in PEM_BEGIN.find_iter(text) {
                if !spans.iter().any(|s| s.start <= m.start() && m.end() <= s.end) {
                    open.push(m.start());
                }
            }
        }
        (spans, open)
    }

    fn spans_fail_closed(&self, text: &str) -> Vec<Range<usize>> {
        let (mut spans, open) = self.scan(text);
        if let Some(first) = open.first() {
            spans.push(*first..text.len());
            spans = merge(spans);
        }
        spans
    }

    /// Scan `text` in a single pass and return `(rule_name, byte_range)` for
    /// every matched exact secret, named pattern, or unterminated PEM block.
    #[must_use]
    pub fn find_named_matches(&self, text: &str) -> Vec<(&'static str, Range<usize>)> {
        let mut out = Vec::new();
        let mut pem_covered = Vec::new();
        if let Some(re) = &self.rules.exact {
            if self.rules.secret_list.len() > 1 {
                if re.is_match(text) {
                    for secret in &self.rules.secret_list {
                        for (start, matched) in text.match_indices(secret.as_str()) {
                            out.push(("exact_secret", start..start + matched.len()));
                        }
                    }
                }
            } else {
                out.extend(re.find_iter(text).map(|m| ("exact_secret", m.range())));
            }
        } else if !self.rules.secret_list.is_empty() {
            for secret in &self.rules.secret_list {
                for (start, matched) in text.match_indices(secret.as_str()) {
                    out.push(("exact_secret", start..start + matched.len()));
                }
            }
        }
        if let Some(set) = &self.rules.pattern_set {
            let matches = set.matches(text);
            if matches.matched_any() {
                for idx in matches.iter() {
                    let re = &self.rules.patterns[idx];
                    let rule_name = self.rules.pattern_names.get(idx).copied().unwrap_or("pattern");
                    for caps in re.captures_iter(text) {
                        let m = caps.name("s").or_else(|| caps.get(0));
                        if let Some(m) = m
                            && !m.is_empty()
                        {
                            if rule_name == "pem_private_key" {
                                pem_covered.push(m.range());
                            }
                            out.push((rule_name, m.range()));
                        }
                    }
                }
            }
        }
        if self.rules.pem_aware && text.contains("-----BEGIN ") {
            for m in PEM_BEGIN.find_iter(text) {
                if !pem_covered.iter().any(|s| s.start <= m.start() && m.end() <= s.end) {
                    out.push(("pem_private_key", m.start()..text.len()));
                }
            }
        }
        out
    }

    /// Whether `text` contains anything that would be redacted.
    pub fn contains_leak(&self, text: &str) -> bool {
        !self.spans_fail_closed(text).is_empty()
    }

    /// Redact a complete string, returning a borrowed slice without allocating
    /// when no secret or credential token is present.
    pub fn redact_cow<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let spans = self.spans_fail_closed(text);
        if spans.is_empty() { Cow::Borrowed(text) } else { Cow::Owned(apply(text, &spans)) }
    }

    /// Redact an owned string, returning it unchanged without allocating when
    /// no secret or credential token is present.
    pub fn redact_owned(&self, text: String) -> String {
        let spans = self.spans_fail_closed(&text);
        if spans.is_empty() { text } else { apply(&text, &spans) }
    }

    /// Redact a complete string.
    pub fn redact(&self, text: &str) -> String {
        self.redact_cow(text).into_owned()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuppressMode {
    None,
    Pem,
    Token,
}

fn is_token_continuation(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-' | b':')
}

/// Incremental redactor for chunked text streams.
///
/// `push` returns the redacted text that is safe to emit now and holds back
/// a tail so a secret split across chunks is still caught; `finish` flushes
/// the remainder.
#[derive(Debug, Clone)]
pub struct StreamingLeakRedactor {
    redactor: LeakRedactor,
    pending: String,
    holdback: usize,
    max_pending: usize,
    suppress: SuppressMode,
}

impl Default for StreamingLeakRedactor {
    fn default() -> Self {
        Self::from_redactor(LeakRedactor::default())
    }
}

impl StreamingLeakRedactor {
    /// Streaming redactor for exact `secrets` + default patterns.
    pub fn new<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::from_redactor(LeakRedactor::new(secrets))
    }

    /// Streaming wrapper around an existing redactor.
    pub fn from_redactor(redactor: LeakRedactor) -> Self {
        let holdback = DEFAULT_HOLDBACK.max(redactor.max_secret_len());
        let max_pending = DEFAULT_MAX_PENDING.max(holdback);
        Self { redactor, pending: String::new(), holdback, max_pending, suppress: SuppressMode::None }
    }

    /// Override the holdback (never below [`MIN_HOLDBACK`] or the longest
    /// exact secret).
    #[must_use]
    pub fn with_holdback(mut self, bytes: usize) -> Self {
        self.holdback = bytes.max(self.redactor.max_secret_len()).max(MIN_HOLDBACK);
        self.max_pending = self.max_pending.max(self.holdback);
        self
    }

    /// Override the pending-bytes ceiling.
    #[must_use]
    pub fn with_max_pending(mut self, bytes: usize) -> Self {
        self.max_pending = bytes.max(self.holdback);
        self
    }

    /// Underlying stateless redactor.
    pub fn redactor(&self) -> &LeakRedactor {
        &self.redactor
    }

    /// Redact a complete string (stateless).
    pub fn redact(&self, text: &str) -> String {
        self.redactor.redact(text)
    }

    /// Bytes currently held back.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Feed a chunk; returns the redacted text safe to emit now.
    pub fn push(&mut self, chunk: &str) -> String {
        if self.suppress == SuppressMode::None && self.pending.len().saturating_add(chunk.len()) <= self.holdback {
            self.pending.push_str(chunk);
            return String::new();
        }
        let mut buf = std::mem::take(&mut self.pending);
        buf.push_str(chunk);
        match self.suppress {
            SuppressMode::Pem => {
                let found_end = if buf.contains("-----END ") { PEM_END.find(&buf) } else { None };
                match found_end {
                    Some(m) => {
                        self.suppress = SuppressMode::None;
                        buf.drain(..m.end());
                        if buf.len() <= self.holdback {
                            self.pending = buf;
                            return String::new();
                        }
                    }
                    None => {
                        let keep = floor_char_boundary(&buf, buf.len().saturating_sub(PEM_END_TAIL));
                        self.pending = buf.split_off(keep);
                        return String::new();
                    }
                }
            }
            SuppressMode::Token => {
                if let Some(end_idx) = buf.as_bytes().iter().position(|&b| !is_token_continuation(b)) {
                    self.suppress = SuppressMode::None;
                    buf.drain(..end_idx);
                    if buf.len() <= self.holdback {
                        self.pending = buf;
                        return String::new();
                    }
                } else {
                    return String::new();
                }
            }
            SuppressMode::None => {}
        }
        let (spans, open) = self.redactor.scan(&buf);
        let natural = floor_char_boundary(&buf, buf.len().saturating_sub(self.holdback));
        let mut cut = natural;
        if let Some(first_open) = open.first() {
            cut = cut.min(*first_open);
        }
        for s in spans.iter().rev() {
            if s.start < cut && cut < s.end {
                cut = s.start;
            }
        }
        if buf.len() - cut > self.max_pending {
            if let Some(first_open) = open.first().copied().filter(|o| *o <= natural) {
                let emitted: Vec<Range<usize>> = spans.iter().filter(|s| s.end <= first_open).cloned().collect();
                let mut out = apply(&buf[..first_open], &emitted);
                out.push_str(REDACTED);
                self.suppress = SuppressMode::Pem;
                let keep = floor_char_boundary(&buf, buf.len().saturating_sub(PEM_END_TAIL));
                self.pending = buf.split_off(keep);
                return out;
            }
            if let Some(spanning) = spans.iter().find(|s| s.start <= natural && natural < s.end) {
                let emitted: Vec<Range<usize>> = spans.iter().filter(|s| s.end <= spanning.start).cloned().collect();
                let mut out = apply(&buf[..spanning.start], &emitted);
                out.push_str(REDACTED);
                let tail = &buf[spanning.end..];
                if spanning.end == buf.len() {
                    self.suppress = SuppressMode::Token;
                    self.pending.clear();
                } else {
                    self.pending = tail.to_owned();
                }
                return out;
            }
            cut = natural;
            self.pending = buf.split_off(cut);
            return self.redactor.redact_owned(buf);
        }
        if cut == 0 {
            self.pending = buf;
            return String::new();
        }
        let emitted: Vec<Range<usize>> = spans.iter().filter(|s| s.end <= cut).cloned().collect();
        if emitted.is_empty() {
            self.pending = buf.split_off(cut);
            return buf;
        }
        let out = apply(&buf[..cut], &emitted);
        self.pending = buf.split_off(cut);
        out
    }

    /// Flush everything still held back (fail-closed on unterminated PEM or oversized token).
    pub fn finish(&mut self) -> String {
        let rest = std::mem::take(&mut self.pending);
        if std::mem::replace(&mut self.suppress, SuppressMode::None) != SuppressMode::None {
            return String::new();
        }
        self.redactor.redact_owned(rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENAI_LIKE: &str = "sk-proj-AbCdEfGhIjKlMnOpQrStUv0123";

    #[test]
    fn exact_and_pattern_redaction() {
        let r = LeakRedactor::new(["hunter2-very-secret", "short"]);
        let out = r.redact(&format!("a hunter2-very-secret b short c {OPENAI_LIKE} d"));
        assert_eq!(out, format!("a {REDACTED} b short c {REDACTED} d"));
        assert!(r.contains_leak("AKIAABCDEFGHIJKLMNOP"));
        assert!(!r.contains_leak("nothing to see here"));
    }

    #[test]
    fn bearer_keeps_prefix_and_known_tokens_redacted() {
        let r = LeakRedactor::default();
        assert_eq!(r.redact("Authorization: Bearer abc.def-ghi_jkl"), format!("Authorization: Bearer {REDACTED}"));
        for tok in [
            "ghp_0123456789abcdefghijABCDEFGHIJ012345",
            "gho_0123456789abcdefghijABCDEFGHIJ012345",
            "ghs_0123456789abcdefghijABCDEFGHIJ012345",
            "xoxb-1234567890-abcdefghij",
            "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ] {
            assert_eq!(r.redact(&format!("x {tok} y")), format!("x {REDACTED} y"), "{tok}");
        }
    }

    #[test]
    fn pem_blocks_including_unterminated() {
        let r = LeakRedactor::default();
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nIBAAK\n-----END RSA PRIVATE KEY-----";
        assert_eq!(r.redact(&format!("k={pem};")), format!("k={REDACTED};"));
        assert_eq!(r.redact("x -----BEGIN PRIVATE KEY-----\nMIIE"), format!("x {REDACTED}"));
    }

    #[test]
    fn streaming_catches_split_secrets() {
        let secret = "s3cr3t-value-0123456789";
        let mut s = StreamingLeakRedactor::new([secret]).with_holdback(8);
        let input = format!("prefix {secret} middle {OPENAI_LIKE} tail");
        let mut out = String::new();
        for chunk in input.as_bytes().chunks(3) {
            out.push_str(&s.push(std::str::from_utf8(chunk).unwrap()));
        }
        out.push_str(&s.finish());
        assert_eq!(out, format!("prefix {REDACTED} middle {REDACTED} tail"));
    }

    #[test]
    fn streaming_handles_utf8_and_pem_across_chunks() {
        let mut s = StreamingLeakRedactor::default().with_holdback(4);
        let input = "héllo wörld -----BEGIN EC PRIVATE KEY-----\nAAAA\nBBBB\n-----END EC PRIVATE KEY----- done";
        let mut out = String::new();
        let chars: Vec<char> = input.chars().collect();
        for chunk in chars.chunks(5) {
            out.push_str(&s.push(&chunk.iter().collect::<String>()));
        }
        out.push_str(&s.finish());
        assert_eq!(out, format!("héllo wörld {REDACTED} done"));
    }

    #[test]
    fn streaming_oversized_pem_fails_closed() {
        let mut s = StreamingLeakRedactor::default().with_holdback(16).with_max_pending(96);
        let mut out = s.push("ok -----BEGIN PRIVATE KEY-----\n");
        for _ in 0..20 {
            out.push_str(&s.push("QUJDREVGR0hJSktMTU5PUA==\n"));
        }
        out.push_str(&s.push("-----END PRIVATE KEY----- after"));
        out.push_str(&s.finish());
        assert_eq!(out, format!("ok {REDACTED} after"));
    }

    #[test]
    fn encoded_variants_catch_base64_and_percent_exfiltration() {
        let secret = "canary/key+secret=0123456789";
        let r = LeakRedactor::new_with_encoded_variants([secret]);
        let b64 = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
        let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.as_bytes());
        let pct = percent_encode_rfc3986(secret, false);
        let pct_lower = percent_encode_rfc3986(secret, true);
        assert!(r.contains_leak(&b64));
        assert!(r.contains_leak(&b64_url));
        assert!(r.contains_leak(&pct));
        assert!(r.contains_leak(&pct_lower));
        assert_eq!(
            r.redact(&format!("b64={b64} url={b64_url} pct={pct}")),
            format!("b64={REDACTED} url={REDACTED} pct={REDACTED}")
        );
    }

    #[test]
    fn default_redactor_singleton_and_zero_alloc_cow_owned_fast_paths() {
        let d1 = LeakRedactor::default();
        let d2 = LeakRedactor::new(std::iter::empty::<&str>());
        let d3 = LeakRedactor::new(["short"]);
        assert!(Arc::ptr_eq(&d1.rules, &d2.rules), "default() and empty new() share singleton Rules");
        assert!(Arc::ptr_eq(&d1.rules, &d3.rules), "short-only secrets share singleton Rules");
        let same = d1.with_secrets(["tiny"]);
        assert!(Arc::ptr_eq(&d1.rules, &same.rules), "no-op with_secrets reuses existing Rules");

        // redact_cow borrows clean input without heap allocation and owns redacted output.
        let clean = "plain output with no credentials at all";
        assert!(matches!(d1.redact_cow(clean), Cow::Borrowed(s) if std::ptr::eq(s, clean)));
        let dirty = format!("token={OPENAI_LIKE}");
        assert!(matches!(d1.redact_cow(&dirty), Cow::Owned(s) if s == format!("token={REDACTED}")));

        // redact_owned returns the exact same heap buffer pointer when clean.
        let owned = String::from("clean owned buffer 12345");
        let ptr_before = owned.as_ptr();
        let out = d1.redact_owned(owned);
        assert_eq!(out.as_ptr(), ptr_before, "clean redact_owned must not reallocate");
        assert_eq!(d1.redact_owned(dirty), format!("token={REDACTED}"));
    }

    #[test]
    fn extra_patterns_and_pem_guard_match_via_regex_set_prefilter() {
        let r = LeakRedactor::with_extra_patterns(
            ["exact-canary-012345"],
            &[r"custom_tok_(?P<s>[a-z0-9]{10,})", r"secret_[0-9]{6}"],
        )
        .unwrap();
        assert_eq!(
            r.redact("a custom_tok_abcdefghij12 b secret_123456 c exact-canary-012345"),
            format!("a custom_tok_{REDACTED} b {REDACTED} c {REDACTED}")
        );
        // Unterminated PEM still caught through PEM_BEGIN guard, while non-PEM dashes pass cleanly.
        assert_eq!(r.redact("-----BEGIN NOT A KEY----- ok"), "-----BEGIN NOT A KEY----- ok");
        assert_eq!(r.redact("k=-----BEGIN RSA PRIVATE KEY-----\nMIIE"), format!("k={REDACTED}"));
        assert!(LeakRedactor::with_extra_patterns(std::iter::empty::<&str>(), &["[invalid"]).is_err());
    }

    #[test]
    fn streaming_holdback_skip_scan_buffers_until_boundary_then_flushes() {
        let mut s = StreamingLeakRedactor::default().with_holdback(64);
        // Pushing chunks while total <= holdback buffers everything and emits nothing.
        assert_eq!(s.push("hello "), "");
        assert_eq!(s.push("world "), "");
        assert_eq!(s.pending_len(), 12);
        // Crossing holdback emits the safe prefix and holds back at most holdback bytes.
        let emitted = s.push(&"x".repeat(80));
        assert_eq!(emitted.len(), 12 + 80 - 64);
        assert!(emitted.starts_with("hello world "));
        assert_eq!(s.pending_len(), 64);
        // Secret arriving entirely within <= holdback tail is still caught on finish().
        let mut s2 = StreamingLeakRedactor::default().with_holdback(64);
        assert_eq!(s2.push("prefix "), "");
        assert_eq!(s2.push(OPENAI_LIKE), "");
        assert_eq!(s2.finish(), format!("prefix {REDACTED}"));
    }
}
