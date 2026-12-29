//! Fail-closed secret scanner preventing credentials from being persisted in
//! memory proposals, durable memory records, or knowledge documents.
//!
//! Backed directly by `agent-swarm-sandbox`'s single-pass [`LeakRedactor`]
//! `RegexSet` prefilter plus the non-overlapping `credential_assignment` rule so
//! overlapping token/PEM/OAuth regexes are never compiled or executed twice.

use agent_swarm_core::{Result, SwarmError};
use agent_swarm_sandbox::LeakRedactor;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

/// Non-overlapping credential-assignment pattern added on top of
/// `agent-swarm-sandbox`'s default credential/PEM/OAuth patterns.
const CREDENTIAL_ASSIGNMENT_PATTERN: &str = r#"(?i)\b(?:password|passwd|secret|client_secret|api_key|apikey|access_token|refresh_token|oauth_token|private_key)\s*[:=]\s*['"]?[^\s'"`,;]{6,}"#;

static DEFAULT_GUARD_REDACTOR: LazyLock<LeakRedactor> = LazyLock::new(|| {
    LeakRedactor::with_named_extra_patterns(
        std::iter::empty::<&str>(),
        &[("credential_assignment", CREDENTIAL_ASSIGNMENT_PATTERN)],
    )
    .expect("secret guard redactor compiles")
});

/// A single secret detection finding (never includes the secret text itself).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    /// Stable rule identifier that triggered.
    pub rule: String,
    /// Byte length of the matched span (metadata only).
    pub match_len: usize,
}

/// Outcome of scanning one or more text fields for secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretScanReport {
    /// Detected credential findings (empty when clean).
    pub findings: Vec<SecretFinding>,
}

impl SecretScanReport {
    /// Returns `true` when zero secrets were detected.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// Unique triggered rule names in stable order.
    #[must_use]
    pub fn rule_names(&self) -> Vec<&str> {
        let mut names = Vec::new();
        for f in &self.findings {
            if !names.contains(&f.rule.as_str()) {
                names.push(f.rule.as_str());
            }
        }
        names
    }
}

/// Fail-closed secret scanner built directly on `agent-swarm-sandbox`'s
/// [`LeakRedactor`] with single-pass `RegexSet` prefiltering.
#[derive(Debug, Clone)]
pub struct SecretGuard {
    redactor: LeakRedactor,
}

impl Default for SecretGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretGuard {
    /// Construct a default guard covering all well-known token, PEM, OAuth, and
    /// credential-assignment patterns.
    #[must_use]
    pub fn new() -> Self {
        Self { redactor: DEFAULT_GUARD_REDACTOR.clone() }
    }

    /// Construct a guard that also detects exact caller-supplied secret values
    /// (including their Base64 and percent-encoded variants).
    #[must_use]
    pub fn with_exact_secrets<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self { redactor: DEFAULT_GUARD_REDACTOR.with_secrets(secrets).with_encoded_variants() }
    }

    /// Scan a single text field in a single `RegexSet` pass without mutating it.
    #[must_use]
    pub fn scan(&self, text: &str) -> SecretScanReport {
        let findings = self
            .redactor
            .find_named_matches(text)
            .into_iter()
            .map(|(rule, range)| SecretFinding { rule: rule.to_owned(), match_len: range.len() })
            .collect();
        SecretScanReport { findings }
    }

    /// Scan multiple fields and merge all findings.
    #[must_use]
    pub fn scan_fields(&self, fields: &[&str]) -> SecretScanReport {
        let mut findings = Vec::new();
        for field in fields {
            findings.extend(self.scan(field).findings);
        }
        SecretScanReport { findings }
    }

    /// Fail closed with [`SwarmError::InvalidRequest`] if `text` contains any
    /// secret or credential pattern. Error messages never echo the secret.
    pub fn reject_if_secret(&self, text: &str) -> Result<()> {
        self.reject_fields(&[text])
    }

    /// Fail closed with [`SwarmError::InvalidRequest`] if any field contains a
    /// secret or credential pattern.
    pub fn reject_fields(&self, fields: &[&str]) -> Result<()> {
        let report = self.scan_fields(fields);
        if report.is_clean() {
            return Ok(());
        }
        let rules = report.rule_names().join(", ");
        Err(SwarmError::InvalidRequest(format!("memory persistence blocked by secret guard (matched rules: {rules})")))
    }

    /// Redact detected secrets in a single pass via the underlying [`LeakRedactor`].
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        self.redactor.redact(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_api_keys_tokens_pems_and_assignments() {
        let guard = SecretGuard::new();
        let samples = [
            ("api_key", "key is sk-proj-canary0123456789abcdefghij"),
            ("api_key", "anthropic sk-ant-canary0123456789abcdefghij"),
            ("github_token", "token ghp_0123456789abcdefghij0123456789abcd"),
            ("github_token", "fine github_pat_0123456789abcdefghij_012345"),
            ("aws_access_key", "aws AKIA0123456789ABCDEF"),
            ("oauth_bearer_token", "Authorization: Bearer canary-oauth-token-012345"),
            ("oauth_bearer_token", "Authorization: OAuth canary-oauth-token-012345"),
            ("pem_private_key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE_canary\n-----END RSA PRIVATE KEY-----"),
            ("pem_private_key", "unterminated -----BEGIN PRIVATE KEY-----\nMIIE_canary"),
            ("credential_assignment", "db_config password=canary-pass-012345"),
            ("credential_assignment", "service secret=\"canary-secret-012345\""),
            ("credential_assignment", "api_key: canary-key-012345"),
            ("url_credentials", "https://user:canarypass123@example.com/hook"),
        ];
        for (expected_rule, payload) in samples {
            let report = guard.scan(payload);
            assert!(
                report.findings.iter().any(|f| f.rule == expected_rule),
                "expected rule `{expected_rule}` for `{payload}`, got {:?}",
                report.findings
            );
            let err = guard.reject_if_secret(payload).unwrap_err();
            assert!(matches!(err, SwarmError::InvalidRequest(_)));
            assert!(!err.to_string().contains("canary"), "error message must never leak secret text: {err}");
            let redacted = guard.redact(payload);
            assert!(!redacted.contains("canary"), "redacted text must not retain secret: {redacted}");
        }
    }

    #[test]
    fn allows_clean_technical_memory_and_catches_exact_secrets_and_assignments() {
        let guard = SecretGuard::with_exact_secrets(["exact-canary-value-987654"]);
        assert!(guard.reject_if_secret("SQLite WAL mode improves concurrent read latency for FTS5 queries.").is_ok());
        assert!(guard.reject_if_secret("Prefer deterministic Rust algorithms for scoring.").is_ok());
        let exact_report = guard.scan("leaked exact-canary-value-987654 here");
        assert!(exact_report.findings.iter().any(|f| f.rule == "exact_secret"));
        // Exact-secret guard still enforces credential_assignment via single shared pattern set.
        let assign_report = guard.scan("password=canary-pass-012345");
        assert!(assign_report.findings.iter().any(|f| f.rule == "credential_assignment"));
    }
}
