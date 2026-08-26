# Argus Arc audit implementation handoff V3

Date: 2026-08-24  
Scope: protocol-context routing, prompt admission, terminal coverage accounting, and SynArc/Arcorapay profile enrichment.

## 1. Continuation boundary

Read the repository `AGENTS.md` before any inspection. This handoff contains engineering state and local references only. It does not authorize a provider audit, a network read, a target-derived subprocess, or production interaction.

Do not read generated audit reports, runtime stores, execution records, or memory/history stores to reconstruct this work. The acquired targets remain untrusted inputs. The exact target and harness identities authorized for the completed enrichment review were:

- Arc platform checkout: `test/vulnerable-repos/Arc/arc-node` at `90d71dcb6e38c485b7f057fc42f45bff7bbc248f`
- SynArc checkout: `test/vulnerable-repos/Arc/synarc` at `ce84d14c7fe763ac8eccdff61b33094d1d2af876`
- SynArc harness: `test/vulnerable-repos/Arc/ecosystem-research-2026-08-22/harnesses/synarc-binding`
- Arcorapay checkout: `test/vulnerable-repos/Arc/arcorapay` at `9cc6abc2c6b5a78a3b380a61f5f6835a0f9ca4ed`
- Arcorapay harness: `test/vulnerable-repos/Arc/ecosystem-research-2026-08-22/harnesses/arcorapay-binding`

Hard exclusions remained `.git`, dependency/vendor trees, generated build/cache/coverage/output trees, deployment/execution records, reports, runtime stores, and memory/history stores.

## 2. Implemented routing architecture

The implementation now has an audit-scoped, typed profile-context catalog and projection layer:

- `src/context/protocol-context-router.ts`
  - normalizes a matched profile into stable content-addressed units;
  - classifies provider, deterministic, and manual consumers;
  - routes stable protocol core, hunter assignments, surface/file/function context, candidate-matched claims, and phase-specific context;
  - confines broad historical, post-mortem, regression, and research material to meta/adversarial and validator lanes;
  - uses the canonical-claim path/function normalization policy;
  - excludes terminal candidates such as falsified/rejected candidates from rounds 2-3 re-matching;
  - emits content-free per-call manifests with catalog/profile/projection hashes, stable and variable prefix hashes, reason codes, byte counts, and prompt-budget decisions; and
  - aggregates every catalog unit into one terminal disposition.

Stable prompt layout is protocol core, hunter assignment, surface context, profile claim context, then variable round/candidate/prior state. Candidate- or round-varying profile material does not enter the stable prefix. Tests assert equal cacheable prefixes and equal stable hashes across rounds for the same lane and batch.

For Kimi pattern lanes, excluding historical exploits, post-mortem playbooks, and other broad adversarial narrative is also the structural content-filter mitigation; prompt-size reduction is secondary. The content-free routing manifest is intentionally compatible with a future supervised provider boundary, but it remains the canonical routing schema and must not be forked into a divergent watchman-only contract.

The terminal dispositions are:

- `delivered`
- `failed-delivery-only`
- `never-routed`
- `deterministic-consumer`
- `manual-only`

A transport-interrupted or filtered call counts as delivered only if Argus consumed at least one valid artifact from that call. Otherwise selected units are failed-delivery-only. A completed valid empty output still counts as delivery; it is not reinterpreted as evidence that omitted units were irrelevant.

## 3. Prompt admission and replay

`src/context/prompt-budget.ts` implements a 100,000-token logical ceiling with an 80,000-token admission target. Initial estimates are conservative by content class. Direct physical-request usage can only tighten the estimator.

Calibration observations from concurrent calls are queued and applied in deterministic call-name order at phase/round boundaries. This prevents provider latency from changing admission inside a round. The recorded sample chain includes provider, model, lane, component byte counts, estimated and actual input tokens, cache tokens, and hash-chain identities.

The semantic source batcher now accepts an audit-scoped character limit derived from the current estimator. Underestimation can split a later round more finely; calibration never causes optimistic merging. Recorded calibration sequences replay to identical admission and split decisions.

All direct hunter, meta-hunter, targeted-discovery, and falsifier prompts use the admission gate. Terminal report coverage retains both the calibration sequence and each projection's decision.

## 4. Pipeline integration

Projected profile context is integrated into:

- `src/agents/coordinator-prompts.ts`
- `src/agents/coordinator.ts`
- `src/verify/falsifier.ts`
- `src/phases/falsification-prep.ts`
- `src/phases/post-hunt.ts`
- `src/orchestrator-v2.ts`

The audit-scoped mode is exposed as:

```text
--protocol-context-mode legacy-full|projected
```

`legacy-full` remains the default. This is deliberate: projected routing must not become the activation default until the controlled Arc recall comparison passes. No shadow-only mechanism or live provider call was added.

The profile enrichment comparison was model-assisted within this bounded coding session: only allowlisted local first-party documentation/source excerpts and typed profile structures were supplied to the coding agent. It did not invoke Argus providers or start an audit run. The resulting profile claims remain human-reviewed context, not executable evidence.

## 5. Coverage/report behavior

`src/report/schema-v3.ts` now serializes protocol routing coverage and adds blocking gaps for:

- a provider-eligible profile unit never routed;
- a unit routed only into failed deliveries; and
- projected routing expected without a terminal aggregation.

Never-routed units are a standing profile-hygiene triage obligation. They block `coverageStatus: complete` until metadata is corrected or the unit is explicitly assigned to a deterministic/manual consumer. They are never evidence of irrelevance.

The Markdown coverage summary reports delivered, failed-delivery-only, never-routed, deterministic, manual-only, and routing-metadata counts. Every projected audit carries an operator-visible legacy-full spot-check notice: even a future passing Arc parity gate would not establish selector quality for sparse profiles.

## 6. SynArc enrichment

`src/knowledge/protocols/synarc.json` now includes:

- seven pinned SynArc references plus three pinned Arc platform references;
- four provenance-labelled documentation/source or activation-status claims;
- five regression-check groups;
- three architecture-specific adversarial analogues;
- two exact harness probe contracts;
- expanded trust and operational actor boundaries; and
- additional documentation/runtime and cross-chain invariants.

The enrichment distinguishes custom governance source from familiar Governor/Timelock prose, owner/governor/agent authority, current versus planned features, source presence versus deployment activation, and external Circle/registry/scheduler responsibilities. It also covers Arc native-versus-token units, sub-second/shared-timestamp risk, finality-versus-idempotency, precompile activation, and source/deployment/genesis/runtime identity separation. These are contradiction checks and audit inputs, not promoted findings.

Local harness probes:

- `test/vulnerable-repos/Arc/ecosystem-research-2026-08-22/harnesses/synarc-binding/test/SynArcProfileProbe.t.sol`

The acquisition root is ignored by the root Git repository, so this probe remains local research material and is not part of the root diff.

## 7. Arcorapay enrichment

`src/knowledge/protocols/arcorapay.json` now includes:

- seven pinned Arcorapay references plus three pinned Arc platform references;
- seven provenance-labelled known limitation/remediation/contradiction claims;
- six regression-check groups;
- four architecture-specific adversarial analogues;
- two exact harness probe contracts;
- four additional end-to-end flows;
- first-party relayer, Vault, indexer, webhook, SSRF, checkout, and compliance routing units; and
- expanded custody, Permit2, refund completion, reconciliation, compliance, and feature-activation invariants.

The platform layer adds explicit denomination, timestamp/idempotency, precompile-activation, and genesis/runtime-binding checks without inheriting Arc bounty eligibility or treating Arc documentation as downstream impact evidence.

The prior-audit corpus is now `not-publicly-released`: no external audit was performed, while first-party documents describe private internal passes whose artifacts were not acquired. Their clean-audit assertions are unverified context and cannot suppress independent review.

Function routing identifiers for the new off-chain units were checked against declaration-only views of the pinned source. Current, feature-flagged, mainnet-gated, retired, and source-divergent boundaries remain separate.

Local harness probes:

- `test/vulnerable-repos/Arc/ecosystem-research-2026-08-22/harnesses/arcorapay-binding/test/ArcorapayProfileProbe.t.sol`

This file is also ignored by the root Git repository and remains local research material.

## 8. Verification completed

Completed after the final implementation edits:

- `npm run typecheck` — passed
- `npm run lint` — passed
- focused routing/profile/report/orchestration/provider-prompt tests — 67 passed
- `npm test -- --reporter=dot --silent=passed-only` — 103 files passed; 1,310 tests passed; 8 skipped
- `npm run build` — passed
- `node --import tsx src/cli.ts audit --help` — passed; both modes are visible and `legacy-full` is the default
- `git diff --check` — passed

Normal tests remained offline. Provider behavior used synthetic fixtures; routing tests also loaded the tracked Arc, SynArc, and Arcorapay profiles. No provider audit, network read, live RPC action, target transaction, or external mutation occurred.

## 9. Checks intentionally not run

The two local Solidity probe suites were not executed from the coding process. Target-derived subprocesses require Argus's injected native sandbox and an operator-authored sealed execution manifest; there is no direct-shell fallback.

The Arc recall gate was not run. It requires a separately authorized controlled provider comparison:

1. run legacy-full and projected modes against the same pinned Arc corpus and audit configuration;
2. compare seeded candidate recall before validation, not only final findings;
3. require routed recall parity for all five registered candidates;
4. verify per-lane stable prefix hashes across rounds 1-3;
5. inspect terminal never-routed and failed-delivery units; and
6. retain legacy-full for non-Arc sparse-profile spot checks after activation.

Do not change the default to `projected` until this gate passes.

## 10. Containment record

Two path-only harness inventory commands used exclusion globs whose rooting did not behave as intended. They emitted vendor paths and one response truncated. No vendor file content was opened, and none of those paths or output was used as research evidence. Inspection stopped, the outputs were discarded, and all subsequent discovery used explicit first-party `src/`, `test/`, documentation, or named production-file roots.

One initial full-suite run produced an oversized assertion dump from a stale static wiring test. That output was discarded; the exact test was inspected and corrected to distinguish legacy-full injection from projected catalog routing, then the focused test and a silent bounded full suite both passed.

## 11. Important non-claims

- Projected routing is implemented but not activated by default.
- Arc recall parity has not been established.
- The local profile probes have not been executed in the native sandbox.
- First-party documentation and internal-review statements are not executable evidence.
- Current checkout behavior is not deployment impact without the existing exact binding boundary.
- The supervisor/watchman architecture was not repurposed as a profile-quality gate.
