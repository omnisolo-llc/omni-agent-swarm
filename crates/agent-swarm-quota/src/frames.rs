//! Quota-exhaustion frame parsing.
//!
//! Providers signal exhaustion in many dialects: HTTP 429, 503 bodies that
//! carry `RESOURCE_EXHAUSTED`, `Retry-After` (delta seconds or HTTP-date),
//! `*ratelimit*reset*` headers (delta seconds, Go-style durations or epochs
//! in s/ms/us), JSON bodies with `retryDelay` / `reset_at`, and free-form CLI
//! stderr ("usage limit reached, try again in 2h 5m"). [`QuotaFrameParser`]
//! normalizes all of them into a [`QuotaFrame`] whose reset time is always
//! within `[now + MIN_BACKOFF_MS, now + MAX_HORIZON_MS]`, so a corrupt or
//! hostile hint can never disable a credential slot forever.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Upper bound on how far into the future a reset may be scheduled (30 days).
pub const MAX_HORIZON_MS: u64 = 30 * 24 * 3600 * 1000;
/// Backoff used when exhaustion is detected without any timing hint.
pub const DEFAULT_BACKOFF_MS: u64 = 60_000;
/// Floor applied to past, zero or tiny reset hints.
pub const MIN_BACKOFF_MS: u64 = 1_000;

/// Delta values below this many seconds are relative; above, they are epochs.
const RELATIVE_SECS_CEILING: f64 = 1_000_000_000.0;
const MAX_JSON_DEPTH: usize = 8;

const EXHAUSTION_MARKERS: &[&str] = &[
    "resource_exhausted",
    "resource exhausted",
    "resourceexhausted",
    "too many requests",
    "rate limit",
    "rate-limit",
    "rate_limit",
    "ratelimit",
    "rate limited",
    "individual quota reached",
    "quota reached",
    "quota exceeded",
    "exceeded your current quota",
    "exceeded quota",
    "quota exhausted",
    "quota_exhausted",
    "quota limit reached",
    "quota limit exceeded",
    "out of quota",
    "insufficient_quota",
    "daily free allocation",
    "10,000 neurons",
    "neurons limit",
    "credit balance is too low",
    "session limit reached",
    "usage limit",
    "usage_limit",
    "5-hour limit",
    "5 hour limit",
    "5h limit",
    "five-hour limit",
    "five hour limit",
    "5-hour quota",
    "5 hour quota",
    "5h quota",
    "five-hour quota",
    "five hour quota",
];

const TERMINAL_BANNER_PREFIXES: &[&str] = &[
    "individual quota reached",
    "quota reached",
    "quota exceeded",
    "quota exhausted",
    "quota_exhausted",
    "quota limit reached",
    "quota limit exceeded",
    "out of quota",
    "insufficient_quota",
    "daily free allocation",
    "10,000 neurons",
    "neurons limit",
    "credit balance is too low",
    "session limit reached",
    "usage limit reached",
    "usage limit exceeded",
    "rate limit reached",
    "rate limit exceeded",
    "rate-limit reached",
    "rate-limit exceeded",
    "you've hit your usage limit",
    "you have hit your usage limit",
    "you've reached your usage limit",
    "you have reached your usage limit",
    "you've reached your quota",
    "you have reached your quota",
    "you exceeded your current quota",
    "too many requests",
    "resource_exhausted",
    "resourceexhausted",
    "transport error:",
    "transport error (",
    "provider error:",
    "api error:",
    "upstream error:",
    "error:",
];

const MAX_TERMINAL_BANNER_CHARS: usize = 500;

const DELAY_PHRASES: &[&str] = &[
    "try again in",
    "try again after",
    "retry after",
    "retry-after",
    "retry_after",
    "retry in",
    "retrydelay",
    "resets in",
    "reset in",
    "available in",
    "please wait",
    "wait for",
];

const ABSOLUTE_PHRASES: &[&str] =
    &["resets at", "reset at", "resets_at", "reset_at", "resetsat", "resetat", "available at", "available again at"];

/// A normalized "slot exhausted, come back later" signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaFrame {
    /// Delay from the observation time until the slot may be retried.
    pub retry_after_ms: u64,
    /// Absolute reset time (ms since the Unix epoch).
    pub reset_at_ms: u64,
    /// `true` when the provider hint exceeded [`MAX_HORIZON_MS`] and was capped.
    pub clamped: bool,
    /// Human-readable origin of the frame (marker and hint source).
    pub reason: String,
}

impl QuotaFrame {
    /// Build a frame from an absolute reset time, applying floor and horizon clamp.
    pub fn from_reset(reset_at_ms: u64, now_ms: u64, reason: impl Into<String>) -> Self {
        let floor = now_ms.saturating_add(MIN_BACKOFF_MS);
        let cap = now_ms.saturating_add(MAX_HORIZON_MS);
        let (reset, clamped) = if reset_at_ms > cap {
            (cap, true)
        } else if reset_at_ms < floor {
            (floor, false)
        } else {
            (reset_at_ms, false)
        };
        QuotaFrame { retry_after_ms: reset - now_ms, reset_at_ms: reset, clamped, reason: reason.into() }
    }

    /// Build a frame from a relative delay, applying floor and horizon clamp.
    pub fn from_delay(delay_ms: u64, now_ms: u64, reason: impl Into<String>) -> Self {
        let clamped = delay_ms > MAX_HORIZON_MS;
        let mut frame = Self::from_reset(now_ms.saturating_add(delay_ms), now_ms, reason);
        frame.clamped |= clamped;
        frame
    }
}

/// Stateless parser for quota-exhaustion signals.
#[derive(Debug, Clone, Copy, Default)]
pub struct QuotaFrameParser;

/// A timing hint, before clamping.
#[derive(Debug, Clone, Copy)]
enum Hint {
    Delay(u64),
    Reset(u64),
}

impl Hint {
    fn absolute(self, now_ms: u64) -> u64 {
        match self {
            Hint::Delay(d) => now_ms.saturating_add(d),
            Hint::Reset(r) => r,
        }
    }
}

impl QuotaFrameParser {
    /// Parse an HTTP response. Returns `None` unless it signals exhaustion
    /// (429, or 403/503 whose body carries an exhaustion marker).
    pub fn parse_http(status: u16, headers: &[(String, String)], body: &str, now_ms: u64) -> Option<QuotaFrame> {
        let body_marker = exhaustion_marker(body);
        let label = match status {
            429 => "http 429".to_owned(),
            403 | 503 => format!("http {status} {}", body_marker?),
            _ => return None,
        };

        let mut explicit: Option<(Hint, &'static str)> = None;
        let mut reset_max: Option<u64> = None;
        for (name, value) in headers {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name == "retry-after" {
                if let Some(h) = parse_retry_after(value) {
                    explicit = Some((h, "retry-after"));
                }
            } else if name == "retry-after-ms" {
                if explicit.is_none() {
                    if let Some(ms) = parse_number(value) {
                        explicit = Some((Hint::Delay(f64_to_u64(ms)), "retry-after-ms"));
                    }
                }
            } else if name.contains("reset") && (name.contains("ratelimit") || name.contains("rate-limit")) {
                if let Some(h) = parse_reset_value(value) {
                    let abs = h.absolute(now_ms);
                    reset_max = Some(reset_max.map_or(abs, |m| m.max(abs)));
                }
            }
        }

        if let Some((hint, source)) = explicit {
            return Some(build(hint, now_ms, &label, source));
        }
        if let Some(abs) = reset_max {
            return Some(build(Hint::Reset(abs), now_ms, &label, "ratelimit-reset header"));
        }
        if let Some(hint) = json_hint_in_text(body) {
            return Some(build(hint, now_ms, &label, "json body"));
        }
        if let Some(hint) = text_hint(&body.to_ascii_lowercase()) {
            return Some(build(hint, now_ms, &label, "body text"));
        }
        Some(build(Hint::Delay(DEFAULT_BACKOFF_MS), now_ms, &label, "default backoff"))
    }

    /// Parse free-form agent stderr / error text. Returns `None` unless the
    /// text carries an exhaustion marker.
    pub fn parse_text(text: &str, now_ms: u64) -> Option<QuotaFrame> {
        let marker = exhaustion_marker(text)?;
        let label = format!("text {marker}");
        if let Some(hint) = text_hint(&text.to_ascii_lowercase()) {
            return Some(build(hint, now_ms, &label, "text hint"));
        }
        if let Some(hint) = json_hint_in_text(text) {
            return Some(build(hint, now_ms, &label, "json hint"));
        }
        Some(build(Hint::Delay(DEFAULT_BACKOFF_MS), now_ms, &label, "default backoff"))
    }

    /// Normalize a Unix epoch given in seconds, milliseconds, microseconds or
    /// nanoseconds to milliseconds (saturating).
    pub fn normalize_epoch_ms(raw: u64) -> u64 {
        if raw < 1_000_000_000_000 {
            raw.saturating_mul(1_000)
        } else if raw < 1_000_000_000_000_000 {
            raw
        } else if raw < 1_000_000_000_000_000_000 {
            raw / 1_000
        } else {
            raw / 1_000_000
        }
    }
}

fn build(hint: Hint, now_ms: u64, label: &str, source: &str) -> QuotaFrame {
    let reason = format!("{label} ({source})");
    match hint {
        Hint::Delay(d) => QuotaFrame::from_delay(d, now_ms, reason),
        Hint::Reset(r) => QuotaFrame::from_reset(r, now_ms, reason),
    }
}

fn f64_to_u64(v: f64) -> u64 {
    if v.is_nan() || v <= 0.0 {
        0
    } else {
        // `as` saturates for out-of-range floats.
        v as u64
    }
}

fn secs_to_ms(secs: f64) -> u64 {
    f64_to_u64(secs * 1_000.0)
}

/// Zero-allocation ASCII case-insensitive substring search (`needle` must be lowercase ASCII).
fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let first_lo = needle[0];
    let first_hi = first_lo.to_ascii_uppercase();
    let last_start = haystack.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        let b = haystack[i];
        if (b == first_lo || b == first_hi) && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            return true;
        }
        i += 1;
    }
    false
}

/// Zero-allocation standalone `429` token scan (not bounded by ASCII alphanumerics).
fn contains_standalone_429(bytes: &[u8]) -> bool {
    if bytes.len() < 3 {
        return false;
    }
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if &bytes[i..i + 3] == b"429" {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after = i + 3;
            let after_ok = after >= bytes.len() || !bytes[after].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

/// Return the first exhaustion marker found (case-insensitive), treating a
/// standalone `429` as a marker too.
fn exhaustion_marker(text: &str) -> Option<&'static str> {
    let bytes = text.as_bytes();
    if let Some(m) = EXHAUSTION_MARKERS.iter().find(|m| contains_ascii_ignore_case(bytes, m.as_bytes())) {
        return Some(m);
    }
    if contains_standalone_429(bytes) {
        return Some("429");
    }
    None
}

fn parse_number(s: &str) -> Option<f64> {
    let v: f64 = s.trim().parse().ok()?;
    v.is_finite().then_some(v)
}

/// `Retry-After`: delta seconds, HTTP-date, ISO-8601 or a unit duration.
fn parse_retry_after(value: &str) -> Option<Hint> {
    if let Some(secs) = parse_number(value) {
        return Some(Hint::Delay(secs_to_ms(secs)));
    }
    if let Some(ms) = parse_http_date_ms(value) {
        return Some(Hint::Reset(ms));
    }
    if let Some((ms, _)) = parse_iso8601_prefix(value) {
        return Some(Hint::Reset(ms));
    }
    parse_duration_exact(&value.to_ascii_lowercase()).map(Hint::Delay)
}

/// Rate-limit reset values: unit durations, bare numbers (small = delta
/// seconds, large = epoch in s/ms/us/ns), ISO-8601 or HTTP-date.
fn parse_reset_value(value: &str) -> Option<Hint> {
    if let Some(n) = parse_number(value) {
        return Some(number_to_hint(n));
    }
    if let Some(ms) = parse_duration_exact(&value.to_ascii_lowercase()) {
        return Some(Hint::Delay(ms));
    }
    if let Some((ms, _)) = parse_iso8601_prefix(value) {
        return Some(Hint::Reset(ms));
    }
    parse_http_date_ms(value).map(Hint::Reset)
}

fn number_to_hint(n: f64) -> Hint {
    if n < RELATIVE_SECS_CEILING {
        Hint::Delay(secs_to_ms(n))
    } else {
        Hint::Reset(QuotaFrameParser::normalize_epoch_ms(f64_to_u64(n)))
    }
}

fn unit_multiplier_ms(unit: &str) -> Option<u64> {
    Some(match unit {
        "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" => 1,
        "s" | "sec" | "secs" | "second" | "seconds" => 1_000,
        "m" | "min" | "mins" | "minute" | "minutes" => 60_000,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3_600_000,
        "d" | "day" | "days" => 86_400_000,
        "w" | "wk" | "wks" | "week" | "weeks" => 604_800_000,
        _ => return None,
    })
}

/// Parse a leading compound duration from lowercase text ("1m30s",
/// "2h 5m", "1.5 seconds", "6m0s"). Returns `(ms, bytes consumed)`.
fn parse_duration_prefix(s: &str) -> Option<(u64, usize)> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut total = 0.0_f64;
    let mut end = None;
    loop {
        let mut j = i;
        while j < b.len() && (b[j] == b' ' || (end.is_some() && b[j] == b',')) {
            j += 1;
        }
        if end.is_some() && s[j..].starts_with("and ") {
            j += 4;
        }
        let num_start = j;
        while j < b.len() && (b[j].is_ascii_digit() || b[j] == b'.') {
            j += 1;
        }
        if j == num_start {
            break;
        }
        let Ok(n) = s[num_start..j].parse::<f64>() else { break };
        while j < b.len() && b[j] == b' ' {
            j += 1;
        }
        let unit_start = j;
        while j < b.len() && (b[j].is_ascii_lowercase() || b[j].is_ascii_uppercase()) {
            j += 1;
        }
        let Some(mult) = unit_multiplier_ms(&s[unit_start..j]) else { break };
        total += n * mult as f64;
        end = Some(j);
        i = j;
    }
    end.map(|e| (f64_to_u64(total), e))
}

fn parse_duration_exact(s: &str) -> Option<u64> {
    let s = s.trim();
    let (ms, used) = parse_duration_prefix(s)?;
    s[used..].trim().is_empty().then_some(ms)
}

/// Leading bare number (seconds) — used after a delay phrase without unit.
fn parse_number_prefix(s: &str) -> Option<(f64, usize)> {
    let b = s.as_bytes();
    let mut j = 0;
    while j < b.len() && (b[j].is_ascii_digit() || b[j] == b'.') {
        j += 1;
    }
    if j == 0 {
        return None;
    }
    let v: f64 = s[..j].parse().ok()?;
    v.is_finite().then_some((v, j))
}

fn skip_separators(s: &str) -> &str {
    s.trim_start_matches([' ', ':', '=', '"', '\''])
}

/// Find a timing hint in lowercase free-form text.
fn text_hint(lower: &str) -> Option<Hint> {
    for phrase in DELAY_PHRASES {
        let mut search = 0;
        while let Some(pos) = lower[search..].find(phrase) {
            let after_idx = search + pos + phrase.len();
            let rest = skip_separators(&lower[after_idx..]);
            if let Some((ms, _)) = parse_duration_prefix(rest) {
                return Some(Hint::Delay(ms));
            }
            if let Some((secs, _)) = parse_number_prefix(rest) {
                return Some(Hint::Delay(secs_to_ms(secs)));
            }
            search = after_idx;
        }
    }
    for phrase in ABSOLUTE_PHRASES {
        let mut search = 0;
        while let Some(pos) = lower[search..].find(phrase) {
            let after_idx = search + pos + phrase.len();
            let rest = skip_separators(&lower[after_idx..]);
            if let Some((ms, _)) = parse_iso8601_prefix(rest) {
                return Some(Hint::Reset(ms));
            }
            if let Some((n, _)) = parse_number_prefix(rest) {
                return Some(number_to_hint(n));
            }
            search = after_idx;
        }
    }
    None
}

fn json_hint_in_text(text: &str) -> Option<Hint> {
    let start = text.find(['{', '['])?;
    let end = text.rfind(['}', ']'])?;
    if end < start {
        return None;
    }
    let value: Value = serde_json::from_str(&text[start..=end]).ok()?;
    let mut best: Option<(u8, Hint)> = None;
    collect_json_hints(&value, 0, &mut best);
    best.map(|(_, h)| h)
}

/// Priority: explicit retry delays (2) beat reset timestamps (1).
fn collect_json_hints(value: &Value, depth: usize, best: &mut Option<(u8, Hint)>) {
    if depth > MAX_JSON_DEPTH {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                let norm: String =
                    key.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
                if let Some(cand) = json_key_hint(&norm, v) {
                    if best.is_none_or(|(p, _)| cand.0 > p) {
                        *best = Some(cand);
                    }
                }
                collect_json_hints(v, depth + 1, best);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json_hints(item, depth + 1, best);
            }
        }
        _ => {}
    }
}

fn json_key_hint(key: &str, v: &Value) -> Option<(u8, Hint)> {
    let as_f64 = || match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => parse_number(s),
        _ => None,
    };
    let as_str = || v.as_str().map(|s| s.trim().to_ascii_lowercase());
    match key {
        "retrydelay" | "retryafter" | "retryaftersecs" | "retryafterseconds" | "resetsinseconds" | "resetinseconds"
        | "resetsin" | "resetin" => {
            if let Some(n) = as_f64() {
                return Some((2, Hint::Delay(secs_to_ms(n))));
            }
            let s = as_str()?;
            parse_duration_exact(&s).map(|ms| (2, Hint::Delay(ms)))
        }
        "retryafterms" | "retrydelayms" => as_f64().map(|n| (2, Hint::Delay(f64_to_u64(n)))),
        "resetat" | "resetsat" | "reset" | "resettime" | "resetsatms" | "resetatms" => {
            if let Some(n) = as_f64() {
                return Some((1, number_to_hint(n)));
            }
            let raw = v.as_str()?.trim();
            if let Some((ms, _)) = parse_iso8601_prefix(raw) {
                return Some((1, Hint::Reset(ms)));
            }
            if let Some(ms) = parse_http_date_ms(raw) {
                return Some((1, Hint::Reset(ms)));
            }
            parse_duration_exact(&raw.to_ascii_lowercase()).map(|ms| (1, Hint::Delay(ms)))
        }
        _ => None,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, mo: i64) -> Option<i64> {
    Some(match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => return None,
    })
}

fn epoch_ms_from_parts(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Option<i64> {
    if !(1..=9999).contains(&y) {
        return None;
    }
    let max_d = days_in_month(y, mo)?;
    if !(1..=max_d).contains(&d) || !(0..=23).contains(&h) || !(0..=59).contains(&mi) || !(0..=60).contains(&s) {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(h.checked_mul(3_600)?)?
        .checked_add(mi.checked_mul(60)?)?
        .checked_add(s)?;
    secs.checked_mul(1_000)
}

fn clamp_epoch(ms: i64) -> u64 {
    u64::try_from(ms).unwrap_or(0)
}

fn digits(b: &[u8], from: usize, len: usize) -> Option<i64> {
    let slice = b.get(from..from + len)?;
    if !slice.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(slice).ok()?.parse().ok()
}

/// Parse a leading ISO-8601 / RFC 3339 timestamp. Returns `(epoch ms, consumed)`.
fn parse_iso8601_prefix(s: &str) -> Option<(u64, usize)> {
    let b = s.as_bytes();
    let y = digits(b, 0, 4)?;
    if b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return None;
    }
    let mo = digits(b, 5, 2)?;
    let d = digits(b, 8, 2)?;
    let mut i = 10;
    let (mut h, mut mi, mut sec, mut frac_ms) = (0, 0, 0, 0);
    let mut has_time = false;
    let time_sep = matches!(b.get(i), Some(b'T' | b't' | b' '));
    if time_sep && b.get(i + 3) == Some(&b':') && b.get(i + 6) == Some(&b':') {
        if let (Some(hh), Some(mm), Some(ss)) = (digits(b, i + 1, 2), digits(b, i + 4, 2), digits(b, i + 7, 2)) {
            h = hh;
            mi = mm;
            sec = ss;
            has_time = true;
            i += 9;
            if b.get(i) == Some(&b'.') {
                i += 1;
                let start = i;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                let frac = &s[start..i];
                let first3: String = frac.chars().chain("000".chars()).take(3).collect();
                frac_ms = first3.parse().unwrap_or(0);
            }
        }
    }
    let mut offset_secs = 0;
    match b.get(i) {
        Some(b'Z' | b'z') => i += 1,
        Some(sign @ (b'+' | b'-')) if has_time => {
            let sign = if *sign == b'-' { -1 } else { 1 };
            let (oh, om, adv) = if b.get(i + 3) == Some(&b':') {
                (digits(b, i + 1, 2)?, digits(b, i + 4, 2)?, 6)
            } else {
                (digits(b, i + 1, 2)?, digits(b, i + 3, 2)?, 5)
            };
            if oh > 23 || om > 59 {
                return None;
            }
            offset_secs = sign * (oh * 3_600 + om * 60);
            i += adv;
        }
        _ => {}
    }
    let ms = epoch_ms_from_parts(y, mo, d, h, mi, sec)? - offset_secs * 1_000 + frac_ms;
    Some((clamp_epoch(ms), i))
}

/// Parse an IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`), weekday optional.
fn parse_http_date_ms(s: &str) -> Option<u64> {
    let mut parts: Vec<&str> = s.split_whitespace().collect();
    if parts
        .first()
        .is_some_and(|p| p.ends_with(',') || p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_uppercase()))
    {
        parts.remove(0);
    }
    if parts.len() < 4 {
        return None;
    }
    let d: i64 = parts[0].trim_end_matches(',').parse().ok()?;
    let month = match parts[1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let y: i64 = parts[2].parse().ok()?;
    let mut hms = parts[3].split(':');
    let h: i64 = hms.next()?.parse().ok()?;
    let mi: i64 = hms.next()?.parse().ok()?;
    let sec: i64 = hms.next()?.parse().ok()?;
    if let Some(tz) = parts.get(4) {
        if !matches!(tz.to_ascii_uppercase().as_str(), "GMT" | "UTC" | "Z" | "+0000") {
            return None;
        }
    }
    epoch_ms_from_parts(y, month, d, h, mi, sec).map(clamp_epoch)
}

/// Strictly parse an ISO-8601 / RFC-3339 timestamp string into Unix epoch
/// milliseconds, rejecting invalid calendar dates and trailing non-timestamp junk.
pub(crate) fn parse_iso8601_utc_epoch_ms(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    let (ms, consumed) = parse_iso8601_prefix(trimmed)?;
    if consumed != trimmed.len() {
        return None;
    }
    Some(ms)
}

/// Parse a leading ISO-8601 / RFC-3339 timestamp prefix into Unix epoch seconds.
pub(crate) fn parse_iso8601_utc_epoch_secs_prefix(s: &str) -> Option<u64> {
    let (ms, _) = parse_iso8601_prefix(s.trim_start())?;
    Some(ms / 1_000)
}

/// Strictly parse an ISO-8601 / RFC-3339 timestamp string into Unix epoch
/// seconds, rejecting invalid calendar dates such as `2025-02-29` or trailing
/// non-timestamp junk.
#[must_use]
pub fn parse_iso8601_utc_epoch_secs(s: &str) -> Option<u64> {
    parse_iso8601_utc_epoch_ms(s).map(|ms| ms / 1_000)
}

/// Return `true` when an error or quota reason references a 5-hour rolling
/// quota window (e.g. `"5-hour limit"`, `"5h rolling"`, `"five hour"`).
#[must_use]
pub fn reason_mentions_five_hour_limit(text: &str) -> bool {
    const MARKERS: &[&[u8]] = &[
        b"5-hour",
        b"5 hour",
        b"five-hour",
        b"five hour",
        b"5h limit",
        b"5h window",
        b"5h rolling",
        b"5h quota",
        b"rolling_5h",
        b"(5h",
        b"5_hour",
        b"five_hour",
    ];
    let bytes = text.as_bytes();
    MARKERS.iter().any(|m| contains_ascii_ignore_case(bytes, m))
}

/// Detect a bare plain-text provider quota-exhaustion banner returned as an
/// entire assistant turn when an ACP CLI maps upstream `HTTP 429` / exhaustion
/// onto normal message text instead of a JSON-RPC `error`.
///
/// Prose-safe by construction: ignores empty text, outputs exceeding 500
/// characters, JSON payloads (`{...}` / `[...]`), fenced code blocks, and
/// conversational sentences that merely discuss rate limits or status 429.
#[must_use]
pub fn parse_terminal_quota_banner(text: &str, now_ms: u64) -> Option<QuotaFrame> {
    let trimmed = text.trim().trim_start_matches(['⚠', '\u{fe0f}', '❌']).trim();
    if trimmed.is_empty() || trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with("```") {
        return None;
    }
    if trimmed.chars().count() > MAX_TERMINAL_BANNER_CHARS {
        return None;
    }
    let normalized = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    let lower = normalized.to_ascii_lowercase();
    let matched_prefix = TERMINAL_BANNER_PREFIXES.iter().any(|prefix| {
        let Some(rest) = lower.strip_prefix(prefix) else {
            return false;
        };
        prefix.ends_with([':', '('])
            || rest.is_empty()
            || rest.starts_with(['.', ':', ',', '!', ';', '(', ')', '-', '/'])
            || (prefix.len() >= 18 && rest.starts_with(' '))
    });
    if !matched_prefix {
        return None;
    }
    QuotaFrameParser::parse_text(&normalized, now_ms)
}

/// Return `true` when a single raw text line carries a quota-exhaustion marker.
#[must_use]
pub fn line_indicates_quota_exhausted(line: &str) -> bool {
    exhaustion_marker(line).is_some()
}

/// Prose-safe check for whether an ACP / JSON-RPC NDJSON line signals genuine
/// quota exhaustion.
///
/// Normal streaming assistant prose inside `session/update` notifications may
/// legitimately discuss `"429"` or `"rate limit"` without the session itself
/// being exhausted. This filter inspects structured JSON-RPC `error`, terminal
/// `result.stopReason`, and explicit `quotaExceeded`/`status == "error"`
/// frames, falling back to plain-line detection only for non-JSON lines.
#[must_use]
pub fn acp_frame_indicates_quota_exhausted(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    if !trimmed.starts_with('{') {
        return line_indicates_quota_exhausted(trimmed);
    }
    // Zero-JSON-parse fast reject for clean streaming ACP frames.
    // Any JSON object that could trigger exhaustion (or malformed `{...` text
    // carrying an exhaustion marker) must contain at least one of these tokens
    // or a `\u` escape that could spell one.
    let bytes = trimmed.as_bytes();
    let may_signal = contains_ascii_ignore_case(bytes, b"quota")
        || contains_ascii_ignore_case(bytes, b"error")
        || contains_ascii_ignore_case(bytes, b"stopreason")
        || contains_ascii_ignore_case(bytes, b"stop_reason")
        || contains_ascii_ignore_case(bytes, b"rate")
        || contains_ascii_ignore_case(bytes, b"resource")
        || contains_ascii_ignore_case(bytes, b"too many requests")
        || contains_ascii_ignore_case(bytes, b"usage limit")
        || contains_ascii_ignore_case(bytes, b"usage_limit")
        || contains_standalone_429(bytes)
        || bytes.windows(2).any(|w| w == b"\\u");
    if !may_signal {
        return false;
    }
    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return line_indicates_quota_exhausted(trimmed);
    };
    let Some(obj) = value.as_object() else {
        return false;
    };

    if let Some(err) = obj.get("error") {
        if err.get("code").and_then(Value::as_i64) == Some(429) {
            return true;
        }
        return line_indicates_quota_exhausted(&err.to_string());
    }

    if let Some(method) = obj.get("method").and_then(Value::as_str) {
        if method == "session/update" {
            if crate::acp_frames::is_untrusted_acp_session_update(&value) {
                return false;
            }
            if let Some(params) = obj.get("params").and_then(Value::as_object) {
                if params.get("quotaExceeded").and_then(Value::as_bool) == Some(true)
                    || params.get("update").and_then(|u| u.get("quotaExceeded")).and_then(Value::as_bool) == Some(true)
                {
                    return true;
                }
                let status = params
                    .get("status")
                    .or_else(|| params.get("update").and_then(|u| u.get("status")))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if status.eq_ignore_ascii_case("error") || status.eq_ignore_ascii_case("quota_exhausted") {
                    let serialized = serde_json::to_string(params).unwrap_or_default();
                    return line_indicates_quota_exhausted(&serialized);
                }
            }
            return false;
        }
    }

    if let Some(result) = obj.get("result").and_then(Value::as_object) {
        if let Some(stop) = result.get("stopReason").or_else(|| result.get("stop_reason")).and_then(Value::as_str) {
            if stop.eq_ignore_ascii_case("quota_exhausted")
                || stop.eq_ignore_ascii_case("rate_limited")
                || line_indicates_quota_exhausted(stop)
            {
                return true;
            }
        }
        if result.get("quotaExceeded").and_then(Value::as_bool) == Some(true) {
            return true;
        }
    }

    obj.get("quotaExceeded").and_then(Value::as_bool) == Some(true)
        || obj.get("quota_exhausted").and_then(Value::as_bool) == Some(true)
}

/// Normalized view of one provider quota window (e.g. 5-hour rolling or 7-day weekly).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaWindowMetadata {
    /// Window label (`"five_hour"`, `"weekly"`, `"daily"`, `"primary"`, etc.).
    pub window_label: String,
    /// Remaining percentage in `0.0..=100.0`, if reported.
    pub remaining_pct: Option<f64>,
    /// Used percentage in `0.0..=100.0`, if reported.
    pub used_pct: Option<f64>,
    /// Reset time as Unix epoch seconds (clamped to [`MAX_HORIZON_MS`]), if reported.
    pub reset_at_epoch_secs: Option<u64>,
    /// Window duration in seconds, if known.
    pub window_seconds: Option<u64>,
}

/// Multi-window quota summary extracted from a JSON error or status payload.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MultiWindowQuotaMetadata {
    /// Extracted quota windows.
    pub windows: Vec<QuotaWindowMetadata>,
    /// Earliest or primary reset timestamp in Unix epoch seconds.
    pub primary_reset_at_epoch_secs: Option<u64>,
    /// `true` if a 5-hour rolling window limit was explicitly referenced.
    pub five_hour_limited: bool,
    /// Human-readable reason message, if present.
    pub raw_reason: Option<String>,
}

fn extract_pct_field(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<f64> {
    for key in keys {
        if let Some(v) = obj.get(*key) {
            if let Some(n) = v.as_f64().filter(|n| n.is_finite()) {
                let pct = if (0.0..=1.0).contains(&n) && key.contains("fraction") { n * 100.0 } else { n };
                return Some(pct.clamp(0.0, 100.0));
            }
        }
    }
    None
}

fn extract_window_from_obj(
    label: &str,
    obj: &serde_json::Map<String, Value>,
    now_ms: u64,
) -> Option<QuotaWindowMetadata> {
    let mut remaining_pct = extract_pct_field(
        obj,
        &[
            "remainingPct",
            "remaining_pct",
            "remainingPercent",
            "remaining_percent",
            "remainingFraction",
            "remaining_fraction",
        ],
    );
    let mut used_pct = extract_pct_field(
        obj,
        &[
            "usedPct",
            "used_pct",
            "usedPercent",
            "used_percent",
            "utilizationPct",
            "utilization_pct",
            "usedFraction",
            "used_fraction",
        ],
    );
    if remaining_pct.is_none() {
        remaining_pct = used_pct.map(|u| (100.0 - u).clamp(0.0, 100.0));
    }
    if used_pct.is_none() {
        used_pct = remaining_pct.map(|r| (100.0 - r).clamp(0.0, 100.0));
    }

    let mut best_hint: Option<(u8, Hint)> = None;
    for (k, v) in obj {
        let norm: String = k.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
        if let Some(cand) = json_key_hint(&norm, v) {
            if best_hint.is_none_or(|(p, _)| cand.0 > p) {
                best_hint = Some(cand);
            }
        }
    }
    let reset_at_epoch_secs = best_hint.map(|(_, h)| {
        let frame = match h {
            Hint::Delay(d) => QuotaFrame::from_delay(d, now_ms, label),
            Hint::Reset(r) => QuotaFrame::from_reset(r, now_ms, label),
        };
        frame.reset_at_ms / 1_000
    });
    let window_seconds = obj.get("windowSeconds").or_else(|| obj.get("window_seconds")).and_then(Value::as_u64);

    if remaining_pct.is_none() && used_pct.is_none() && reset_at_epoch_secs.is_none() && window_seconds.is_none() {
        return None;
    }

    Some(QuotaWindowMetadata {
        window_label: label.to_owned(),
        remaining_pct,
        used_pct,
        reset_at_epoch_secs,
        window_seconds,
    })
}

/// Extract normalized multi-window quota metadata from an arbitrary JSON payload
/// (ACP status frames, provider usage endpoints, or structured 429 error bodies).
#[must_use]
pub fn extract_multi_window_quota_from_json(value: &Value, now_ms: u64) -> Option<MultiWindowQuotaMetadata> {
    let mut meta = MultiWindowQuotaMetadata::default();
    let serialized = value.to_string();
    meta.five_hour_limited = reason_mentions_five_hour_limit(&serialized);

    fn walk(value: &Value, depth: usize, now_ms: u64, meta: &mut MultiWindowQuotaMetadata) {
        if depth > MAX_JSON_DEPTH {
            return;
        }
        let Some(obj) = value.as_object() else {
            if let Some(arr) = value.as_array() {
                for item in arr {
                    walk(item, depth + 1, now_ms, meta);
                }
            }
            return;
        };

        if meta.raw_reason.is_none() {
            if let Some(msg) = obj
                .get("message")
                .or_else(|| obj.get("reason"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                meta.raw_reason = Some(msg.to_owned());
            }
        }

        for (k, v) in obj {
            let norm = k.to_ascii_lowercase();
            if matches!(
                norm.as_str(),
                "five_hour"
                    | "fivehour"
                    | "5h"
                    | "rolling_5h"
                    | "weekly"
                    | "seven_day"
                    | "sevenday"
                    | "7d"
                    | "daily"
                    | "primary"
                    | "secondary"
            ) {
                if let Some(child) = v.as_object() {
                    if let Some(win) = extract_window_from_obj(&norm, child, now_ms) {
                        if norm.contains("five") || norm.contains("5h") {
                            meta.five_hour_limited = true;
                        }
                        if meta.windows.len() < 64 {
                            meta.windows.push(win);
                        }
                        continue;
                    }
                }
            }
            if norm == "windows" || norm == "rate_limits" || norm == "ratelimits" {
                if let Some(arr) = v.as_array() {
                    for (idx, item) in arr.iter().take(64).enumerate() {
                        if meta.windows.len() >= 64 {
                            break;
                        }
                        if let Some(child) = item.as_object() {
                            let label = child
                                .get("label")
                                .or_else(|| child.get("name"))
                                .or_else(|| child.get("window"))
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned)
                                .unwrap_or_else(|| format!("window_{idx}"));
                            if let Some(win) = extract_window_from_obj(&label, child, now_ms) {
                                meta.windows.push(win);
                            }
                        }
                    }
                    continue;
                }
            }
            walk(v, depth + 1, now_ms, meta);
        }
    }

    walk(value, 0, now_ms, &mut meta);

    if meta.windows.is_empty() {
        if let Some(obj) = value.as_object() {
            if let Some(win) = extract_window_from_obj("primary", obj, now_ms) {
                meta.windows.push(win);
            }
        }
    }

    meta.primary_reset_at_epoch_secs = meta.windows.iter().filter_map(|w| w.reset_at_epoch_secs).max().or_else(|| {
        let mut best = None;
        collect_json_hints(value, 0, &mut best);
        best.map(|(_, h)| {
            let frame = match h {
                Hint::Delay(d) => QuotaFrame::from_delay(d, now_ms, "json"),
                Hint::Reset(r) => QuotaFrame::from_reset(r, now_ms, "json"),
            };
            frame.reset_at_ms / 1_000
        })
    });

    if meta.windows.is_empty() && meta.primary_reset_at_epoch_secs.is_none() && !meta.five_hour_limited {
        None
    } else {
        Some(meta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_764_000_000_000; // late 2025, in ms

    fn hdr(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    #[test]
    fn normalize_epoch_units() {
        assert_eq!(QuotaFrameParser::normalize_epoch_ms(1_764_000_000), 1_764_000_000_000);
        assert_eq!(QuotaFrameParser::normalize_epoch_ms(1_764_000_000_123), 1_764_000_000_123);
        assert_eq!(QuotaFrameParser::normalize_epoch_ms(1_764_000_000_123_456), 1_764_000_000_123);
        assert_eq!(QuotaFrameParser::normalize_epoch_ms(1_764_000_000_123_456_789), 1_764_000_000_123);
        assert_eq!(QuotaFrameParser::normalize_epoch_ms(0), 0);
        // year 9999 in seconds stays seconds and saturates nothing
        assert_eq!(QuotaFrameParser::normalize_epoch_ms(253_402_300_799), 253_402_300_799_000);
        assert_eq!(QuotaFrameParser::normalize_epoch_ms(u64::MAX), u64::MAX / 1_000_000);
    }

    #[test]
    fn non_exhaustion_responses_are_ignored() {
        assert!(QuotaFrameParser::parse_http(200, &[], "ok", NOW).is_none());
        assert!(QuotaFrameParser::parse_http(500, &[], "RESOURCE_EXHAUSTED", NOW).is_none());
        assert!(QuotaFrameParser::parse_http(503, &[], "upstream connect error", NOW).is_none());
        assert!(QuotaFrameParser::parse_text("all good, 14290 tokens used", NOW).is_none());
        assert!(QuotaFrameParser::parse_text("compiled crate in 2m", NOW).is_none());
    }

    #[test]
    fn http_429_retry_after_seconds() {
        let f = QuotaFrameParser::parse_http(429, &hdr(&[("Retry-After", "30")]), "", NOW).unwrap();
        assert_eq!(f.retry_after_ms, 30_000);
        assert_eq!(f.reset_at_ms, NOW + 30_000);
        assert!(!f.clamped);
        assert!(f.reason.contains("retry-after"));
    }

    #[test]
    fn http_429_retry_after_http_date() {
        // 2025-11-24T16:00:30Z == NOW + 30s
        let date = "Mon, 24 Nov 2025 16:00:30 GMT";
        assert_eq!(parse_http_date_ms(date), Some(NOW + 30_000));
        let f = QuotaFrameParser::parse_http(429, &hdr(&[("retry-after", date)]), "", NOW).unwrap();
        assert_eq!(f.retry_after_ms, 30_000);
    }

    #[test]
    fn http_year_9999_headers_clamp_to_horizon() {
        let date = "Fri, 31 Dec 9999 23:59:59 GMT";
        let f = QuotaFrameParser::parse_http(429, &hdr(&[("Retry-After", date)]), "", NOW).unwrap();
        assert!(f.clamped);
        assert_eq!(f.reset_at_ms, NOW + MAX_HORIZON_MS);
        assert_eq!(f.retry_after_ms, MAX_HORIZON_MS);

        for raw in ["253402300799", "253402300799000", "253402300799000000", "18446744073709551615"] {
            let f = QuotaFrameParser::parse_http(429, &hdr(&[("x-ratelimit-reset", raw)]), "", NOW).unwrap();
            assert!(f.clamped, "{raw}");
            assert_eq!(f.reset_at_ms, NOW + MAX_HORIZON_MS, "{raw}");
        }
        let f = QuotaFrameParser::parse_http(429, &hdr(&[("Retry-After", "99999999999")]), "", NOW).unwrap();
        assert!(f.clamped);
        assert_eq!(f.retry_after_ms, MAX_HORIZON_MS);
    }

    #[test]
    fn http_ratelimit_reset_variants() {
        // Go-style duration
        let f = QuotaFrameParser::parse_http(429, &hdr(&[("x-ratelimit-reset-requests", "1m30s")]), "", NOW).unwrap();
        assert_eq!(f.retry_after_ms, 90_000);
        // epoch seconds / ms / us
        let epoch_s = (NOW / 1_000 + 120).to_string();
        let epoch_ms = (NOW + 120_000).to_string();
        let epoch_us = ((NOW + 120_000) * 1_000).to_string();
        for raw in [&epoch_s, &epoch_ms, &epoch_us] {
            let f = QuotaFrameParser::parse_http(429, &hdr(&[("X-RateLimit-Reset", raw)]), "", NOW).unwrap();
            assert_eq!(f.retry_after_ms, 120_000, "{raw}");
        }
        // relative seconds
        let f = QuotaFrameParser::parse_http(429, &hdr(&[("ratelimit-reset", "45")]), "", NOW).unwrap();
        assert_eq!(f.retry_after_ms, 45_000);
        // max of requests/tokens resets is used
        let f = QuotaFrameParser::parse_http(
            429,
            &hdr(&[("x-ratelimit-reset-requests", "2s"), ("x-ratelimit-reset-tokens", "6m0s")]),
            "",
            NOW,
        )
        .unwrap();
        assert_eq!(f.retry_after_ms, 360_000);
        // Retry-After wins over reset headers
        let f = QuotaFrameParser::parse_http(
            429,
            &hdr(&[("x-ratelimit-reset-tokens", "6m0s"), ("Retry-After", "5")]),
            "",
            NOW,
        )
        .unwrap();
        assert_eq!(f.retry_after_ms, 5_000);
        // ISO reset header
        let f =
            QuotaFrameParser::parse_http(429, &hdr(&[("x-ratelimit-requests-reset", "2025-11-24T16:01:00Z")]), "", NOW)
                .unwrap();
        assert_eq!(f.retry_after_ms, 60_000);
    }

    #[test]
    fn http_503_resource_exhausted_json_body() {
        let body = r#"{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"Quota exceeded",
            "details":[{"@type":"type.example/RetryInfo","retryDelay":"30s"}]}}"#;
        let f = QuotaFrameParser::parse_http(503, &[], body, NOW).unwrap();
        assert_eq!(f.retry_after_ms, 30_000);
        assert!(f.reason.contains("resource_exhausted"));
        assert!(f.reason.contains("json"));
    }

    #[test]
    fn http_json_reset_epoch_and_default() {
        let body = format!(r#"{{"error":{{"type":"rate_limit","resets_at":{}}}}}"#, NOW / 1_000 + 600);
        let f = QuotaFrameParser::parse_http(429, &[], &body, NOW).unwrap();
        assert_eq!(f.retry_after_ms, 600_000);

        let f = QuotaFrameParser::parse_http(429, &[], "slow down", NOW).unwrap();
        assert_eq!(f.retry_after_ms, DEFAULT_BACKOFF_MS);
        assert!(f.reason.contains("default"));

        let f = QuotaFrameParser::parse_http(429, &[], "Rate limit reached. Please try again in 20s.", NOW).unwrap();
        assert_eq!(f.retry_after_ms, 20_000);
    }

    #[test]
    fn past_and_zero_resets_get_floor() {
        let f = QuotaFrameParser::parse_http(429, &hdr(&[("Retry-After", "0")]), "", NOW).unwrap();
        assert_eq!(f.retry_after_ms, MIN_BACKOFF_MS);
        let past = (NOW / 1_000 - 3_600).to_string();
        let f = QuotaFrameParser::parse_http(429, &hdr(&[("x-ratelimit-reset", &past)]), "", NOW).unwrap();
        assert_eq!(f.retry_after_ms, MIN_BACKOFF_MS);
        assert!(!f.clamped);
        let f = QuotaFrameParser::parse_http(429, &hdr(&[("Retry-After", "-5")]), "", NOW).unwrap();
        assert_eq!(f.retry_after_ms, MIN_BACKOFF_MS);
        let f = QuotaFrame::from_reset(0, NOW, "x");
        assert_eq!(f.reset_at_ms, NOW + MIN_BACKOFF_MS);
    }

    #[test]
    fn corrupt_headers_fall_back_to_default() {
        let f = QuotaFrameParser::parse_http(
            429,
            &hdr(&[("Retry-After", "soon-ish"), ("x-ratelimit-reset", "NaN")]),
            "",
            NOW,
        )
        .unwrap();
        assert_eq!(f.retry_after_ms, DEFAULT_BACKOFF_MS);
    }

    #[test]
    fn text_variants() {
        let cases: &[(&str, u64)] = &[
            ("Error: 429 Too Many Requests", DEFAULT_BACKOFF_MS),
            ("You've hit your usage limit. Try again in 2h 5m.", 7_500_000),
            ("rate limit exceeded, retry after 30s", 30_000),
            ("RESOURCE_EXHAUSTED: retry in 1m30s", 90_000),
            ("quota exceeded; Retry-After: 12", 12_000),
            ("stream error: rate_limit_error (try again in 3 minutes)", 180_000),
            ("Usage limit reached. Try again in 1 day 2 hours", 93_600_000),
            ("429: please wait 500ms", 1_000), // floored
        ];
        for (text, expect) in cases {
            let f = QuotaFrameParser::parse_text(text, NOW).unwrap_or_else(|| panic!("{text}"));
            assert_eq!(f.retry_after_ms, *expect, "{text}");
        }
    }

    #[test]
    fn text_absolute_resets() {
        let epoch = NOW / 1_000 + 300;
        let f = QuotaFrameParser::parse_text(&format!("usage limit; resets at {epoch}"), NOW).unwrap();
        assert_eq!(f.retry_after_ms, 300_000);
        let f =
            QuotaFrameParser::parse_text(&format!("usage limit; resets at {}", (NOW + 300_000) * 1_000), NOW).unwrap();
        assert_eq!(f.retry_after_ms, 300_000);
        let f = QuotaFrameParser::parse_text("quota exhausted, resets at 2025-11-24T17:00:00+01:00", NOW).unwrap();
        assert_eq!(f.retry_after_ms, MIN_BACKOFF_MS);
        let f = QuotaFrameParser::parse_text("quota exhausted, resets at 2025-11-24T18:00:00.500+01:00", NOW).unwrap();
        assert_eq!(f.retry_after_ms, 3_600_500);
        let f = QuotaFrameParser::parse_text(r#"{"error":"rate_limit","retry_after_ms":4500}"#, NOW).unwrap();
        assert_eq!(f.retry_after_ms, 4_500);
        let f = QuotaFrameParser::parse_text("usage limit; resets at 99999999999999999999", NOW).unwrap();
        assert!(f.clamped);
        assert_eq!(f.retry_after_ms, MAX_HORIZON_MS);
        let f = QuotaFrameParser::parse_text("usage limit, try again in 9999999 weeks", NOW).unwrap();
        assert!(f.clamped);
        assert_eq!(f.retry_after_ms, MAX_HORIZON_MS);
    }

    #[test]
    fn duration_parser() {
        assert_eq!(parse_duration_exact("1m30s"), Some(90_000));
        assert_eq!(parse_duration_exact("6m0s"), Some(360_000));
        assert_eq!(parse_duration_exact("1.5s"), Some(1_500));
        assert_eq!(parse_duration_exact("250ms"), Some(250));
        assert_eq!(parse_duration_exact("2h, 5m and 10s"), Some(7_510_000));
        assert_eq!(parse_duration_exact("30"), None);
        assert_eq!(parse_duration_exact("30 parsecs"), None);
        assert_eq!(parse_duration_prefix("3 minutes."), Some((180_000, 9)));
    }

    #[test]
    fn iso_and_http_dates() {
        assert_eq!(parse_iso8601_prefix("1970-01-01T00:00:00Z"), Some((0, 20)));
        assert_eq!(parse_iso8601_prefix("2025-11-24T16:00:00Z").map(|x| x.0), Some(NOW));
        assert_eq!(parse_iso8601_prefix("2025-11-24").map(|x| x.0), Some(NOW - 16 * 3_600_000));
        assert_eq!(parse_iso8601_prefix("1969-01-01T00:00:00Z").map(|x| x.0), Some(0));
        assert!(parse_iso8601_prefix("2025-13-01T00:00:00Z").is_none());
        assert_eq!(parse_http_date_ms("24 Nov 2025 16:00:00 GMT"), Some(NOW));
        assert!(parse_http_date_ms("Mon, 24 Foo 2025 16:00:00 GMT").is_none());
        assert!(parse_http_date_ms("Mon, 24 Nov 2025 16:00:00 PST").is_none());
        // Strict calendar validation rejects invalid dates and accepts valid leap days.
        assert_eq!(parse_iso8601_utc_epoch_secs("2025-02-29T00:00:00Z"), None);
        assert_eq!(parse_iso8601_utc_epoch_secs("2025-02-31T00:00:00Z"), None);
        assert!(parse_iso8601_utc_epoch_secs("2024-02-29T12:00:00Z").is_some());
        assert_eq!(parse_iso8601_utc_epoch_secs("2025-11-24T16:00:00Z trailing"), None);
        assert_eq!(parse_iso8601_utc_epoch_secs("2025-11-24T16:00:00Z"), Some(NOW / 1_000));
    }

    #[test]
    fn acp_frame_filter_ignores_assistant_prose_but_catches_real_exhaustion() {
        let prose = r#"{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"HTTP 429 RESOURCE_EXHAUSTED means rate limit exceeded"}}}}"#;
        assert!(!acp_frame_indicates_quota_exhausted(prose));

        let rpc_err = r#"{"jsonrpc":"2.0","id":3,"error":{"code":429,"message":"5-hour usage limit reached"}}"#;
        assert!(acp_frame_indicates_quota_exhausted(rpc_err));
        assert!(reason_mentions_five_hour_limit(rpc_err));

        let stop_reason = r#"{"jsonrpc":"2.0","id":4,"result":{"stopReason":"quota_exhausted"}}"#;
        assert!(acp_frame_indicates_quota_exhausted(stop_reason));

        // Clean streaming chunk hits zero-JSON-parse fast reject.
        let clean = r#"{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Compiling workspace crates cleanly"}}}}"#;
        assert!(!acp_frame_indicates_quota_exhausted(clean));

        // Non-JSON plain lines skip JSON parse and detect mixed-case markers + standalone 429.
        assert!(acp_frame_indicates_quota_exhausted("HTTP 429: Too Many Requests"));
        assert!(acp_frame_indicates_quota_exhausted("RaTe_LiMiT hit"));
        assert!(!acp_frame_indicates_quota_exhausted("processed 14290 rows and 429429 bytes"));
        assert!(acp_frame_indicates_quota_exhausted("status=429!"));
        assert!(acp_frame_indicates_quota_exhausted("x429-429"));

        // Malformed `{...` line still falls back to plain-line exhaustion check.
        assert!(acp_frame_indicates_quota_exhausted("{truncated json: usage limit reached"));
        // Unicode-escaped JSON key still parses accurately.
        assert!(acp_frame_indicates_quota_exhausted(r#"{"jsonrpc":"2.0","id":9,"\u0065rror":{"code":429}}"#));
        // Status error / top-level quotaExceeded / stop_reason snake_case variants.
        assert!(acp_frame_indicates_quota_exhausted(
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"status":"error","message":"rate_limit"}}"#
        ));
        assert!(acp_frame_indicates_quota_exhausted(r#"{"quotaExceeded":true}"#));
        assert!(acp_frame_indicates_quota_exhausted(r#"{"result":{"stop_reason":"rate_limited"}}"#));
        // Non-ASCII UTF-8 bytes around markers stay safe.
        assert!(line_indicates_quota_exhausted("éàü ReSoUrCe_ExHaUsTeD 中文"));
        assert!(!line_indicates_quota_exhausted("éàü normal status 中文"));
    }

    #[test]
    fn terminal_quota_banner_extracts_reset_duration_without_matching_prose() {
        let banner =
            "Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 65h27m58s.";
        let frame = parse_terminal_quota_banner(banner, NOW).expect("must classify bare quota banner");
        assert_eq!(frame.retry_after_ms, (65 * 3600 + 27 * 60 + 58) * 1_000);

        let wrapped = "⚠️ Transport error (ResourceExhausted, HTTP 429): quota reached; resets in 2h 15m";
        let frame2 = parse_terminal_quota_banner(wrapped, NOW).expect("must classify prefixed transport banner");
        assert_eq!(frame2.retry_after_ms, (2 * 3600 + 15 * 60) * 1_000);

        // Prose discussing 429 / JSON outputs / fenced blocks must not trigger false cooldowns.
        assert!(parse_terminal_quota_banner("HTTP 429 RESOURCE_EXHAUSTED means rate limit exceeded", NOW).is_none());
        assert!(
            parse_terminal_quota_banner("The upstream API returned Individual quota reached yesterday.", NOW).is_none()
        );
        assert!(parse_terminal_quota_banner(r#"{"status":"Individual quota reached"}"#, NOW).is_none());
        assert!(parse_terminal_quota_banner("```\nIndividual quota reached.\n```", NOW).is_none());
    }

    #[test]
    fn extracts_multi_window_quota_metadata() {
        let payload: Value = serde_json::json!({
            "message": "5-hour rolling window exhausted",
            "five_hour": { "remaining_pct": 0.0, "reset_at": "2025-11-24T17:00:00Z", "window_seconds": 18000 },
            "weekly": { "used_pct": 42.5, "reset_at": "2025-11-29T00:00:00Z", "window_seconds": 604800 }
        });
        let meta = extract_multi_window_quota_from_json(&payload, NOW).unwrap();
        assert!(meta.five_hour_limited);
        assert_eq!(meta.windows.len(), 2);
        let weekly = meta.windows.iter().find(|w| w.window_label == "weekly").unwrap();
        assert!((weekly.remaining_pct.unwrap() - 57.5).abs() < 1e-6);
        assert!(meta.primary_reset_at_epoch_secs.unwrap() > NOW / 1_000);
    }

    #[test]
    fn frame_invariants_hold_for_any_hint() {
        for hint in [0, 1, 999, 1_000, MAX_HORIZON_MS, MAX_HORIZON_MS + 1, u64::MAX] {
            let f = QuotaFrame::from_delay(hint, NOW, "t");
            assert!(f.reset_at_ms <= NOW + MAX_HORIZON_MS);
            assert!(f.reset_at_ms >= NOW + MIN_BACKOFF_MS);
            assert_eq!(f.reset_at_ms - NOW, f.retry_after_ms);
            assert_eq!(f.clamped, hint > MAX_HORIZON_MS);
            let f = QuotaFrame::from_reset(hint, NOW, "t");
            assert!(f.reset_at_ms <= NOW + MAX_HORIZON_MS);
        }
        // now near u64::MAX must not overflow
        let f = QuotaFrame::from_delay(u64::MAX, u64::MAX - 5, "t");
        assert_eq!(f.reset_at_ms, u64::MAX);
    }
}
