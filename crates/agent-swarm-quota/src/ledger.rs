//! Micro-USD budget ledger with atomic check-and-reserve.
//!
//! Budgets are scoped by `(tenant, payer mode)`. Only API-billed payer modes
//! (`ManagedApi`, `ByokApi`) with a configured budget are enforced;
//! `NativeSubscription` and `Local` usage is tracked for tokens and task
//! counts but never consumes USD budget.

use agent_swarm_core::{PayerMode, SwarmError, Usage};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Token breakdown used with [`RateCard`] to compute deterministic micro-USD cost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenCounts {
    /// Total input/prompt tokens (including cached tokens, if any).
    pub input_tokens: u64,
    /// Output/completion tokens.
    pub output_tokens: u64,
    /// Prompt tokens served from provider prompt cache (never double-billed).
    pub cached_input_tokens: u64,
}

impl From<&Usage> for TokenCounts {
    fn from(u: &Usage) -> Self {
        Self {
            input_tokens: u.input_tokens,
            output_tokens: u.output_tokens,
            cached_input_tokens: u.cached_input_tokens,
        }
    }
}

/// Versioned per-million-token pricing table in micro-USD (`1 USD = 1_000_000 micro-USD`).
///
/// Uses exact `i128` ceiling division so small token counts never round down
/// to zero while cached input tokens are subtracted from uncached input tokens
/// to prevent double billing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateCard {
    /// Monotonic pricing revision identifier (e.g. `"2026-01"`).
    pub revision: String,
    /// Uncached input cost in micro-USD per 1,000,000 tokens.
    pub input_micros_per_million: u64,
    /// Output cost in micro-USD per 1,000,000 tokens.
    pub output_micros_per_million: u64,
    /// Cached input cost in micro-USD per 1,000,000 tokens.
    pub cached_input_micros_per_million: u64,
}

impl RateCard {
    /// Compute exact ceiling micro-USD cost for `tokens` without double-billing cached input.
    #[must_use]
    pub fn cost(&self, tokens: &TokenCounts) -> u64 {
        let cached = tokens.cached_input_tokens.min(tokens.input_tokens);
        let uncached_input = tokens.input_tokens.saturating_sub(cached);
        let numerator: i128 = i128::from(uncached_input) * i128::from(self.input_micros_per_million)
            + i128::from(cached) * i128::from(self.cached_input_micros_per_million)
            + i128::from(tokens.output_tokens) * i128::from(self.output_micros_per_million);
        if numerator <= 0 {
            return 0;
        }
        let micros = (numerator + 999_999) / 1_000_000;
        u64::try_from(micros).unwrap_or(u64::MAX)
    }

    /// Convenience helper computing [`Self::cost`] directly from [`Usage`].
    #[must_use]
    pub fn cost_for_usage(&self, usage: &Usage) -> u64 {
        self.cost(&TokenCounts::from(usage))
    }
}

/// Budget scope: one tenant under one payer mode.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BudgetScope {
    /// Tenant identifier.
    pub tenant: String,
    /// Payer mode.
    pub payer: PayerMode,
}

impl BudgetScope {
    /// Build a scope.
    pub fn new(tenant: impl Into<String>, payer: PayerMode) -> Self {
        BudgetScope { tenant: tenant.into(), payer }
    }

    /// `true` for payer modes billed in USD (and therefore budgeted).
    pub fn is_billed(&self) -> bool {
        matches!(self.payer, PayerMode::ManagedApi | PayerMode::ByokApi)
    }
}

/// An outstanding hold on budget. Settle it with [`UsageLedger::commit`] or
/// [`UsageLedger::release`]; settling twice is a no-op.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reservation {
    /// Ledger-unique reservation id.
    pub id: u64,
    /// Scope the hold applies to.
    pub scope: BudgetScope,
    /// Held amount (always 0 for unbilled payer modes).
    pub amount_micro_usd: u64,
}

/// Per-scope totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeSnapshot {
    /// Scope.
    pub scope: BudgetScope,
    /// Configured budget, if any.
    pub budget_micro_usd: Option<u64>,
    /// Remaining budget (`budget - reserved - spent`, saturating), if budgeted.
    pub remaining_micro_usd: Option<u64>,
    /// Currently held by outstanding reservations.
    pub reserved_micro_usd: u64,
    /// Committed spend.
    pub spent_micro_usd: u64,
    /// Committed prompt tokens.
    pub input_tokens: u64,
    /// Committed completion tokens.
    pub output_tokens: u64,
    /// Committed cached prompt tokens.
    pub cached_input_tokens: u64,
    /// Committed tasks.
    pub tasks: u64,
}

/// Alias kept for callers that think of snapshot rows as ledger entries.
pub type LedgerEntry = ScopeSnapshot;

/// Versioned serializable snapshot of [`UsageLedger`] committed state for
/// durable SQLite / checkpoint persistence across daemon restarts.
///
/// Only committed spend, token counters, task counts, and configured budgets
/// are persisted; transient in-flight reservations are intentionally NOT
/// restored across a crash so leaked holds cannot permanently lock a tenant's
/// budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerPersistenceSnapshot {
    /// Schema version (`1`).
    pub version: u32,
    /// Persisted scope rows.
    pub scopes: Vec<ScopeSnapshot>,
}

#[derive(Debug, Default, Clone)]
struct ScopeState {
    budget: Option<u64>,
    reserved: u64,
    spent: u64,
    input_tokens: u64,
    output_tokens: u64,
    cached_input_tokens: u64,
    tasks: u64,
}

impl ScopeState {
    fn remaining(&self) -> Option<u64> {
        self.budget.map(|b| b.saturating_sub(self.reserved.saturating_add(self.spent)))
    }
}

#[derive(Debug, Default)]
struct Inner {
    next_id: u64,
    scopes: BTreeMap<BudgetScope, ScopeState>,
    outstanding: HashMap<u64, (BudgetScope, u64)>,
}

/// Thread-safe usage and budget ledger.
#[derive(Debug, Default)]
pub struct UsageLedger {
    inner: Mutex<Inner>,
}

impl UsageLedger {
    /// Empty ledger (no budgets: everything allowed).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set (or replace) the budget of a scope. Has no enforcing effect on
    /// unbilled payer modes.
    pub fn set_budget(&self, scope: BudgetScope, micro_usd: u64) {
        self.inner.lock().scopes.entry(scope).or_default().budget = Some(micro_usd);
    }

    /// Remove a scope's budget (unlimited).
    pub fn clear_budget(&self, scope: &BudgetScope) {
        if let Some(s) = self.inner.lock().scopes.get_mut(scope) {
            s.budget = None;
        }
    }

    /// Remaining budget of a scope (`None` when unbudgeted or unbilled).
    pub fn remaining(&self, scope: &BudgetScope) -> Option<u64> {
        if !scope.is_billed() {
            return None;
        }
        self.inner.lock().scopes.get(scope).and_then(ScopeState::remaining)
    }

    /// Atomically check the remaining budget and hold `micro_usd`.
    pub fn reserve(&self, scope: &BudgetScope, micro_usd: u64) -> Result<Reservation, SwarmError> {
        let mut guard = self.inner.lock();
        let inner = &mut *guard;
        let state = inner.scopes.entry(scope.clone()).or_default();
        let amount = if scope.is_billed() { micro_usd } else { 0 };
        if scope.is_billed() {
            if let Some(remaining) = state.remaining() {
                if amount > remaining {
                    return Err(SwarmError::BudgetExceeded {
                        requested_micro_usd: amount,
                        remaining_micro_usd: remaining,
                    });
                }
            }
        }
        state.reserved = state.reserved.saturating_add(amount);
        inner.next_id = inner
            .next_id
            .checked_add(1)
            .ok_or_else(|| SwarmError::NoCapacity("reservation id counter overflow".into()))?;
        let id = inner.next_id;
        inner.outstanding.insert(id, (scope.clone(), amount));
        Ok(Reservation { id, scope: scope.clone(), amount_micro_usd: amount })
    }

    /// Settle a reservation with actual usage: releases the hold, adds the
    /// actual cost (billed scopes only), tokens and one task.
    pub fn commit(&self, reservation: Reservation, usage: &Usage) {
        let mut guard = self.inner.lock();
        let inner = &mut *guard;
        let Some((scope, amount)) = inner.outstanding.remove(&reservation.id) else {
            return;
        };
        let state = inner.scopes.entry(scope.clone()).or_default();
        state.reserved = state.reserved.saturating_sub(amount);
        if scope.is_billed() {
            state.spent = state.spent.saturating_add(usage.cost_micro_usd);
        }
        state.input_tokens = state.input_tokens.saturating_add(usage.input_tokens);
        state.output_tokens = state.output_tokens.saturating_add(usage.output_tokens);
        state.cached_input_tokens = state.cached_input_tokens.saturating_add(usage.cached_input_tokens);
        state.tasks = state.tasks.saturating_add(1);
    }

    /// Drop a reservation without recording usage.
    pub fn release(&self, reservation: Reservation) {
        let mut guard = self.inner.lock();
        let inner = &mut *guard;
        if let Some((scope, amount)) = inner.outstanding.remove(&reservation.id) {
            if let Some(state) = inner.scopes.get_mut(&scope) {
                state.reserved = state.reserved.saturating_sub(amount);
            }
        }
    }

    /// All scopes, ordered by scope.
    pub fn snapshot(&self) -> Vec<ScopeSnapshot> {
        let inner = self.inner.lock();
        inner
            .scopes
            .iter()
            .map(|(scope, s)| ScopeSnapshot {
                scope: scope.clone(),
                budget_micro_usd: if scope.is_billed() { s.budget } else { None },
                remaining_micro_usd: if scope.is_billed() { s.remaining() } else { None },
                reserved_micro_usd: s.reserved,
                spent_micro_usd: s.spent,
                input_tokens: s.input_tokens,
                output_tokens: s.output_tokens,
                cached_input_tokens: s.cached_input_tokens,
                tasks: s.tasks,
            })
            .collect()
    }

    /// Export a durable [`LedgerPersistenceSnapshot`] suitable for JSON / SQLite
    /// persistence across daemon restarts.
    #[must_use]
    pub fn export_persistence_snapshot(&self) -> LedgerPersistenceSnapshot {
        let scopes = self
            .snapshot()
            .into_iter()
            .map(|mut row| {
                // Transient in-flight holds are cleared on restart; compute remaining from committed spend.
                row.reserved_micro_usd = 0;
                row.remaining_micro_usd = row.budget_micro_usd.map(|b| b.saturating_sub(row.spent_micro_usd));
                row
            })
            .collect();
        LedgerPersistenceSnapshot { version: 1, scopes }
    }

    /// Restore committed budgets, spend, tokens, and task counts from a
    /// persisted [`LedgerPersistenceSnapshot`]. Ignores unsupported schema versions.
    pub fn restore_persistence_snapshot(&self, snapshot: &LedgerPersistenceSnapshot) {
        if snapshot.version != 1 {
            return;
        }
        let mut inner = self.inner.lock();
        inner.scopes.clear();
        inner.outstanding.clear();
        for row in &snapshot.scopes {
            inner.scopes.insert(
                row.scope.clone(),
                ScopeState {
                    budget: row.budget_micro_usd,
                    reserved: 0,
                    spent: if row.scope.is_billed() { row.spent_micro_usd } else { 0 },
                    input_tokens: row.input_tokens,
                    output_tokens: row.output_tokens,
                    cached_input_tokens: row.cached_input_tokens,
                    tasks: row.tasks,
                },
            );
        }
    }

    /// Construct a fresh [`UsageLedger`] hydrated from a [`LedgerPersistenceSnapshot`].
    #[must_use]
    pub fn from_persistence_snapshot(snapshot: &LedgerPersistenceSnapshot) -> Self {
        let ledger = Self::new();
        ledger.restore_persistence_snapshot(snapshot);
        ledger
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn usage(cost: u64) -> Usage {
        Usage { input_tokens: 100, output_tokens: 50, cached_input_tokens: 10, cost_micro_usd: cost }
    }

    fn snap(l: &UsageLedger, scope: &BudgetScope) -> ScopeSnapshot {
        l.snapshot().into_iter().find(|s| &s.scope == scope).unwrap()
    }

    #[test]
    fn enforces_budget_and_reports_remaining() {
        let l = UsageLedger::new();
        let s = BudgetScope::new("t1", PayerMode::ManagedApi);
        l.set_budget(s.clone(), 1_000);
        let r1 = l.reserve(&s, 600).unwrap();
        assert_eq!(l.remaining(&s), Some(400));
        match l.reserve(&s, 500) {
            Err(SwarmError::BudgetExceeded { requested_micro_usd, remaining_micro_usd }) => {
                assert_eq!((requested_micro_usd, remaining_micro_usd), (500, 400));
            }
            other => panic!("unexpected {other:?}"),
        }
        l.commit(r1, &usage(250));
        assert_eq!(l.remaining(&s), Some(750));
        let snap1 = snap(&l, &s);
        assert_eq!(snap1.spent_micro_usd, 250);
        assert_eq!(snap1.reserved_micro_usd, 0);
        assert_eq!(snap1.tasks, 1);
        assert_eq!(snap1.input_tokens, 100);
        assert_eq!(snap1.output_tokens, 50);
        assert_eq!(snap1.cached_input_tokens, 10);
        let r2 = l.reserve(&s, 750).unwrap();
        l.release(r2);
        assert_eq!(l.remaining(&s), Some(750));
        assert_eq!(snap(&l, &s).tasks, 1);
    }

    #[test]
    fn settling_twice_is_noop() {
        let l = UsageLedger::new();
        let s = BudgetScope::new("t", PayerMode::ByokApi);
        l.set_budget(s.clone(), 100);
        let r = l.reserve(&s, 100).unwrap();
        l.commit(r.clone(), &usage(40));
        l.commit(r.clone(), &usage(40));
        l.release(r);
        let sn = snap(&l, &s);
        assert_eq!(sn.spent_micro_usd, 40);
        assert_eq!(sn.tasks, 1);
        assert_eq!(sn.reserved_micro_usd, 0);
    }

    #[test]
    fn cost_overrun_saturates_remaining() {
        let l = UsageLedger::new();
        let s = BudgetScope::new("t", PayerMode::ManagedApi);
        l.set_budget(s.clone(), 100);
        let r = l.reserve(&s, 10).unwrap();
        l.commit(r, &usage(500));
        assert_eq!(l.remaining(&s), Some(0));
        assert!(l.reserve(&s, 1).is_err());
        assert!(l.reserve(&s, 0).is_ok());
    }

    #[test]
    fn unbudgeted_billed_scope_is_unlimited_but_tracked() {
        let l = UsageLedger::new();
        let s = BudgetScope::new("t", PayerMode::ManagedApi);
        let r = l.reserve(&s, u64::MAX).unwrap();
        assert_eq!(r.amount_micro_usd, u64::MAX);
        assert_eq!(l.remaining(&s), None);
        l.commit(r, &usage(7));
        assert_eq!(snap(&l, &s).spent_micro_usd, 7);
        l.set_budget(s.clone(), 10);
        assert_eq!(l.remaining(&s), Some(3));
        l.clear_budget(&s);
        assert!(l.reserve(&s, 1_000).is_ok());
    }

    #[test]
    fn payer_modes_are_separated() {
        let l = UsageLedger::new();
        let managed = BudgetScope::new("t", PayerMode::ManagedApi);
        let byok = BudgetScope::new("t", PayerMode::ByokApi);
        let native = BudgetScope::new("t", PayerMode::NativeSubscription);
        let local = BudgetScope::new("t", PayerMode::Local);
        l.set_budget(managed.clone(), 100);
        l.set_budget(byok.clone(), 5);
        l.set_budget(native.clone(), 1);
        l.set_budget(local.clone(), 0);

        let r = l.reserve(&managed, 100).unwrap();
        assert!(l.reserve(&byok, 5).is_ok());
        assert!(l.reserve(&byok, 1).is_err());
        for _ in 0..3 {
            let n = l.reserve(&native, 1_000_000).unwrap();
            assert_eq!(n.amount_micro_usd, 0);
            l.commit(n, &usage(999));
            let lo = l.reserve(&local, 1_000_000).unwrap();
            assert_eq!(lo.amount_micro_usd, 0);
            l.commit(lo, &usage(999));
        }
        l.commit(r, &usage(60));
        let ns = snap(&l, &native);
        assert_eq!(ns.spent_micro_usd, 0);
        assert_eq!(ns.reserved_micro_usd, 0);
        assert_eq!(ns.tasks, 3);
        assert_eq!(ns.input_tokens, 300);
        assert_eq!(ns.remaining_micro_usd, None);
        assert_eq!(l.remaining(&native), None);
        assert_eq!(snap(&l, &managed).spent_micro_usd, 60);
        assert_eq!(snap(&l, &byok).reserved_micro_usd, 5);
        // other tenants are independent
        let other = BudgetScope::new("t2", PayerMode::ManagedApi);
        assert!(l.reserve(&other, 1_000).is_ok());
    }

    #[test]
    fn concurrent_reservations_never_overspend() {
        let l = Arc::new(UsageLedger::new());
        let s = BudgetScope::new("t", PayerMode::ManagedApi);
        l.set_budget(s.clone(), 10_000);
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let l = l.clone();
                let s = s.clone();
                std::thread::spawn(move || {
                    let mut won = 0_u64;
                    for _ in 0..200 {
                        if let Ok(r) = l.reserve(&s, 7) {
                            won += 1;
                            l.commit(r, &Usage { cost_micro_usd: 7, ..Usage::default() });
                        }
                    }
                    won
                })
            })
            .collect();
        let won: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        let sn = snap(&l, &s);
        assert!(sn.spent_micro_usd <= 10_000);
        assert_eq!(won, 10_000 / 7);
        assert_eq!(sn.spent_micro_usd, won * 7);
        assert_eq!(sn.reserved_micro_usd, 0);
        assert_eq!(sn.tasks, won);
    }

    #[test]
    fn concurrent_holds_never_exceed_budget() {
        let l = Arc::new(UsageLedger::new());
        let s = BudgetScope::new("t", PayerMode::ByokApi);
        l.set_budget(s.clone(), 1_000);
        let handles: Vec<_> = (0..32)
            .map(|_| {
                let l = l.clone();
                let s = s.clone();
                std::thread::spawn(move || l.reserve(&s, 100).ok())
            })
            .collect();
        let held: Vec<Reservation> = handles.into_iter().filter_map(|h| h.join().unwrap()).collect();
        assert_eq!(held.len(), 10);
        assert_eq!(snap(&l, &s).reserved_micro_usd, 1_000);
        let ids: std::collections::HashSet<u64> = held.iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), 10);
    }

    #[test]
    fn rate_card_uses_exact_ceiling_micro_usd_without_double_billing_cache() {
        // $3/M input, $15/M output, $0.30/M cached input
        let card = RateCard {
            revision: "2026-01".into(),
            input_micros_per_million: 3_000_000,
            output_micros_per_million: 15_000_000,
            cached_input_micros_per_million: 300_000,
        };
        // 1_000_000 total input of which 800_000 are cached -> 200_000 uncached ($0.60) + 800_000 cached ($0.24) + 100_000 output ($1.50) = $2.34
        let cost =
            card.cost(&TokenCounts { input_tokens: 1_000_000, output_tokens: 100_000, cached_input_tokens: 800_000 });
        assert_eq!(cost, 2_340_000);
        // Exact integer micro-USD: 1 uncached input token at $3/M = 3 micro-USD.
        assert_eq!(card.cost(&TokenCounts { input_tokens: 1, output_tokens: 0, cached_input_tokens: 0 }), 3);
        // Sub-micro-USD usage (1 cached token at $0.30/M = 0.3 micro-USD) rounds up to 1 micro-USD.
        assert_eq!(card.cost(&TokenCounts { input_tokens: 1, output_tokens: 0, cached_input_tokens: 1 }), 1);
        // Zero tokens cost zero micro-USD.
        assert_eq!(card.cost(&TokenCounts { input_tokens: 0, output_tokens: 0, cached_input_tokens: 0 }), 0);
        // Cached exceeding input clamps cleanly without underflow.
        assert_eq!(card.cost(&TokenCounts { input_tokens: 100, output_tokens: 0, cached_input_tokens: 500 }), 30);
    }

    #[test]
    fn persistence_snapshot_round_trips_committed_state_and_drops_crashed_holds() {
        let ledger = UsageLedger::new();
        let s = BudgetScope::new("tenant-persist", PayerMode::ManagedApi);
        ledger.set_budget(s.clone(), 5_000);
        let r1 = ledger.reserve(&s, 1_200).unwrap();
        ledger.commit(r1, &usage(900));
        // Uncommitted in-flight hold simulating a crash before settlement.
        let _leaked = ledger.reserve(&s, 2_000).unwrap();

        let snap = ledger.export_persistence_snapshot();
        let json = serde_json::to_string(&snap).unwrap();
        let decoded: LedgerPersistenceSnapshot = serde_json::from_str(&json).unwrap();

        let restored = UsageLedger::from_persistence_snapshot(&decoded);
        assert_eq!(restored.remaining(&s), Some(4_100));
        let row = snap_row(&restored, &s);
        assert_eq!(row.spent_micro_usd, 900);
        assert_eq!(row.reserved_micro_usd, 0);
        assert_eq!(row.tasks, 1);
        assert_eq!(row.input_tokens, 100);
    }

    fn snap_row(l: &UsageLedger, scope: &BudgetScope) -> ScopeSnapshot {
        l.snapshot().into_iter().find(|s| &s.scope == scope).unwrap()
    }
}
