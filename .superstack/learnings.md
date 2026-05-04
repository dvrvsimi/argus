# Project Learnings

> Managed by `/learn`. Append-only — latest entry wins on conflicts.

## Patterns

### argus-cross-domain-usable-balance-mismatch
- **Insight:** Prior manual hunts show that high-signal DeFi bugs often come from treating an accounting balance as usable funds across domains. Argus should aggressively distinguish total/free/held balances, spot/perp/supplied classes, escrow/claimable balances, and pending/finalized bridge state before accepting solvency or redemption claims.
- **Confidence:** 9/10
- **Source:** manual-run
- **Files:** manual-run/monetrix-comprehensive-attack-ledger.md, manual-run/monetrix-candidate-validation-matrix.md
- **Date:** 2026-05-03

### argus-quote-execution-context-drift
- **Insight:** Quote/execution paths are suspect whenever they read rates, oracle values, balances, caller context, hook state, or block-sensitive data in different contexts. Argus should test caller-sensitive, block-sensitive, and state-mutating quote drift rather than assuming factory-deployed or quote-compatible components are economically sane.
- **Confidence:** 9/10
- **Source:** manual-run
- **Files:** manual-run/revert-stableswap-hooks-caller-sensitive-oracle-candidate.md, manual-run/revert-stableswap-hooks-c4-lineage.md
- **Date:** 2026-05-03

### argus-async-debit-before-finality
- **Insight:** Any protocol that decrements local liabilities before an external bridge, queue, precompile, keeper, or asynchronous delivery is finalized should be treated as a liveness/accounting candidate. Local simulator support is not enough when the disputed behavior belongs to the external runtime; Argus should produce a live-runtime probe and keep the candidate below submit-ready until validated.
- **Confidence:** 9/10
- **Source:** manual-run
- **Files:** manual-run/monetrix-comprehensive-attack-ledger.md, test/vulnerable-repos/monetrix/manual-run/hypercore-bridge-validation.md
- **Date:** 2026-05-03

### argus-factory-provenance-is-not-economic-sanity
- **Insight:** Factory provenance only proves how a component was deployed, not that its parameters, oracle behavior, token choices, fee model, or hook callbacks are economically safe. Argus should model factory-valid but hostile instances and then explicitly classify toxic-configuration or scope risk instead of silently discarding the path.
- **Confidence:** 8/10
- **Source:** manual-run
- **Files:** manual-run/revert-stableswap-hooks-c4-lineage.md, manual-run/revert-stableswap-hooks-attack-notes.md
- **Date:** 2026-05-03

## Pitfalls

### ethena-stakedusdev2-cooldown-reset-intended
- **Insight:** Ethena triage confirmed that `StakedUSDeV2` single-slot cooldown reset is intentional design, so reports claiming cooldown extension itself as a low-severity failure-to-deliver-returns issue should be treated as invalid for this target unless a stronger attacker-driven impact is proven.
- **Confidence:** 10/10
- **Source:** learn
- **Files:** test/vulnerable-repos/ethena/contracts/contracts/StakedUSDeV2.sol
- **Date:** 2026-04-27

### argus-existing-tests-are-not-validation
- **Insight:** Replaying existing tests or adding fixed-amount happy-path probes does not prove a surface safe. Argus should require adversarial mutations: exact revert selectors, before/after balance assertions, boundary fuzzing, multi-user interleavings, and invariant handlers with ghost state for shared accounting claims.
- **Confidence:** 10/10
- **Source:** manual-run
- **Files:** manual-run/revert-stableswap-hooks-c4-lineage.md, manual-run/monetrix-manual-aggressive-fuzz.md
- **Date:** 2026-05-03

### argus-disjunctive-success-or-revert-assertions-are-weak
- **Insight:** Tests that accept either successful execution or a broad slippage/revert branch can hide griefing and liveness impact. Argus should decide which branch is expected for a secure protocol, count how often each branch appears under fuzz, and inspect whether the revert path can be attacker-forced.
- **Confidence:** 8/10
- **Source:** manual-run
- **Files:** manual-run/revert-stableswap-hooks-c4-lineage.md
- **Date:** 2026-05-03

### argus-severity-needs-principal-and-normal-path-impact
- **Insight:** A technically real bug is not necessarily rewarded. Argus should separate principal freeze from yield underdelivery, correct operator sequence failure from operator inaction, and normal-path failure from admin/emergency-only repair. Known-report overlap and toxic configuration must be tracked before escalating severity.
- **Confidence:** 9/10
- **Source:** manual-run
- **Files:** manual-run/monetrix-comprehensive-attack-ledger.md, manual-run/revert-stableswap-hooks-c4-lineage.md
- **Date:** 2026-05-03

## Preferences

## Architecture

## Tools
