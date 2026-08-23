# Arc audit implementation handoff V2

**Status date:** 2026-08-23  
**Purpose:** sanitized repository-local continuation state for the Arc-core audit pipeline, the Arc downstream research track, and the supervised research-execution prototype.  
**Authority:** this file is an engineering handoff, not audit evidence, not a scope grant, and not a substitute for the repository-root `AGENTS.md`.

## 1. Read-first and continuation rules

A continuing agent must:

1. read the repository-root `AGENTS.md` before inspecting or changing anything;
2. treat this document only as task state and verify current behavior in code, schemas, and tests;
3. preserve the operator-owned staged and unstaged working tree;
4. avoid reading real reports, manual-run output, runtime stores, or cross-run memory unless the operator explicitly requests one exact bounded artifact review;
5. declare one exact acquired child checkout and its matching harness before any target command;
6. never bind or recursively enumerate `test/vulnerable-repos/Arc/` as target content;
7. keep target-derived output local and expose only bounded paths, counts, hashes, identifiers, typed diagnostics, and explicitly approved excerpts; and
8. never treat this handoff, old reports, cached output, or previous successful checks as fresh evidence.

This V2 deliberately omits raw target excerpts, candidate mechanics, reproduction sequences, and prior-run finding narratives. Exact current-run security state belongs in typed run artifacts and local evidence ledgers, not in a general coding-agent handoff.

## 2. Authorization and external-system boundary

Argus is a private defensive blockchain security-research platform. The operator has authorized local analysis of the acquired Arc targets and separately authorized the bounded read-only ecosystem deployment/source comparisons recorded below.

The following remain unauthorized unless separately and explicitly requested:

- production or testnet state-changing calls;
- transactions or movement of assets;
- credential collection;
- outreach, disclosure, issue creation, pull requests, publication, or package release;
- broadening from an exact child target to the Arc acquisition group; and
- enabling target execution merely because provider execution is enabled, or vice versa.

Read-only chain state is evidence only when a plan names the chain, block, target, purpose, and permitted credential source. Old chain reads do not authorize new reads.

## 3. Working-tree state

At this handoff, 23 pre-existing changes are staged in the operator's working tree:

- `ARC_AUDIT_IMPLEMENTATION_HANDOFF.md`
- `MANUAL_AUDIT_PROMPT_INJECTION.md`
- `package.json`
- `scripts/create-watchman-plan.ts`
- `scripts/research-doer.ts`
- `scripts/research-watchman.ts`
- `src/context/protocol-overlay-schema.ts`
- `src/context/protocol-overlay.ts`
- `src/inspection/target-sandbox.ts`
- `src/knowledge/overlays/arc-downstream.json`
- `src/knowledge/protocols/arcorapay.json`
- `src/knowledge/protocols/synarc.json`
- `src/manual/manual-prompt-injection.ts`
- `src/research/watchman-doer.ts`
- `src/research/watchman-identity.ts`
- `src/research/watchman-plan.ts`
- `src/research/watchman-schema.ts`
- `src/research/watchman.ts`
- `tests/unit/manual-prompt-injection.test.ts`
- `tests/unit/protocol-context.test.ts`
- `tests/unit/protocol-overlay-schema.test.ts`
- `tests/unit/research-watchman.test.ts`
- `tests/unit/target-sandbox.test.ts`

Do not unstage, overwrite, discard, or amend these changes without operator direction. This V2 handoff and the accompanying `AGENTS.md` refinement are later documentation changes and may appear separately from that staged set.

Suggested commit message for the 23-change set:

```text
feat(research): add Arc downstream context and supervised worker prototype

- add SynArc and Arcorapay profiles, Arc overlay, and bounded prompt injection
- add watchman/doer plans, identity checks, output containment, and tests
- extend sealed sandbox support for offline Cargo execution
- document deployment bindings, downstream scope, and remaining limitations
```

The word `prototype` is intentional. The supervised execution rail is not production-complete.

## 4. Track separation

There are three related but distinct work tracks.

### 4.1 Arc-core pipeline engineering

This track hardened acquisition, target inspection, sandbox execution, analyzer binding, provider accounting, evidence handling, coverage reporting, manual prompt injection, and Arc-specific context. Its exact target is `test/vulnerable-repos/Arc/arc-node`, not the containing acquisition group.

### 4.2 Completed Arc-core comparison runs

Kimi, Codex, and a manual control completed snapshot-only passes over one shared 19-file Arc-core source-bundle identity. Their old reports remain bounded historical artifacts. They supplied static/model evidence only; they did not establish confirmation-grade proof or deployment identity. Do not load their content into a coding-agent context or use their conclusions as current audit state.

The old runs revealed coverage and quality issues that have since informed engineering work:

- provider refusals require exact lane attribution;
- an empty or no-test probe must be blocking rather than successful;
- cross-provider agreement is not corroboration;
- deterministic source-premise checks must precede promotion;
- raw provider output must remain outside ordinary traces; and
- a complete source batch does not imply complete semantic understanding or runtime coverage.

### 4.3 Arc downstream ecosystem research

This separately authorized track currently has two exact acquired targets: SynArc and Arcorapay. It includes pinned repository identities, independent harnesses, proof-grade historical build records, and read-only deployment/source comparisons. It must not be conflated with Arc-core scope or bounty eligibility.

## 5. Arc-core engineering achieved

The pre-existing handoff, implementation, and tests establish the following engineering state.

### 5.1 Acquisition and target inspection

- Git HEAD pinning uses bounded `.git/HEAD`, loose-ref, and `packed-refs` file reads rather than an unnecessary Git subprocess.
- The inspection broker resolves canonical roots and rejects an exact forbidden acquisition-group identity by real path or directory identity.
- Exact child targets remain auditable; the containing group is not.
- Scope matching, recon inventory, file reads, source loading, and acquisition matching use brokered paths.
- Production raw-ripgrep, duplicate recon fallbacks, and duplicate acquisition fetch paths were removed.
- Target-local instructions remain untrusted and cannot change authorization or repository guidance.

### 5.2 Native target sandbox

`src/inspection/target-sandbox.ts` provides a macOS Seatbelt backend with:

- exact runner/executable/argument admission;
- network denial for contained target subprocesses;
- canonical, private, fresh, disjoint build/scratch/evidence roots;
- immutable target and harness reads;
- runtime, toolchain, profile-dependency, target, harness, and root identity checks;
- bounded full output retained as evidence; and
- timeout and termination handling.

The host-native hardlink probe demonstrated prevention on the current macOS host, with post-run hashes retained as defense in depth. Do not generalize that host result to all operating systems.

The staged Cargo change permits generated build/test executables only beneath the fresh Cargo build root and re-admits `CARGO_HOME`, `CARGO_TARGET_DIR`, and `CARGO_NET_OFFLINE` only under constrained conditions. The Cargo boundary tests pass, but the Arc Rust runtime test still cannot complete offline because its full lockfile dependency closure is not present. Do not solve that by enabling sandbox network access or running Cargo unsandboxed.

### 5.3 Execution manifests and analyzers

The Arc execution manifest pins:

- target commit and Git metadata;
- source and dependency identities;
- whole harness identity;
- Foundry configuration;
- Forge, solc, Python, Slither, launchers, runtime trees, and analyzer scripts; and
- exact target-to-harness analyzer mappings.

Analyzer results are rejected when the sandbox status is not `ok`, even if exit code is zero and output parses. Analyzer cache identities include sealed analyzer/runtime/source inputs. Multi-tree paths retain the same sandbox identity. Pinned interpreter and script identities are part of the route.

The semantic/callgraph and slot-graph overlays are implemented. Their snapshot outputs have explicit coverage limits recorded in the old handoff. An empty Arc slot-pair result was checked against a fresh synthetic positive canary, so it is a measured snapshot result rather than proof of a globally dormant extractor.

### 5.4 Provider and evidence correctness

- Provider failures, refusals, filters, authentication/quota errors, timeouts, and malformed output are typed coverage failures.
- The central `ProviderCallRunner` owns retry/fallback behavior.
- Logical calls, runner attempts, physical requests, prompt manifests, termination stages, and content-free joins are recorded.
- The Kimi multi-turn route has request-count regression coverage.
- Provider-internal aborts are distinct from caller cancellation.
- Raw provider output is content-addressed separately instead of embedded in ordinary trace spans.
- Prompt manifests contain component hashes and byte counts rather than prompt content.
- Stored history is post-run write-only and cannot influence current prompts, routing, ranking, promotion, or falsification.
- Exact source premises are checked before promotion; stale or unresolved premises remain visible rather than becoming proof.
- Reports expose a proof ceiling and cannot rise above the current evidence ledger.

### 5.5 No-work and promotion correctness

- Skipped or disabled execution is not audit work.
- Zero-provider/zero-finding runs receive blocking `no-audit-work` coverage.
- A Foundry command that selects no tests becomes `no-test-work` and cannot close an invariant lane.
- Deterministic pre-promotion rejections remain present in result/report state.
- Fuzzy prose similarity cannot silently reject a material candidate.
- Deployment is never inferred from source-scope membership.
- The PoC/fork lane remains fail-closed because it lacks a separately authorized sandbox route.

### 5.6 Arc profile, downstream overlay, and manual prompt injection

The mature Arc-core profile is `src/knowledge/protocols/arc.json`.

The separate integration overlay is `src/knowledge/overlays/arc-downstream.json`. It is not a primary profile, not an Arc-core hunt bottleneck, and not a transfer of bounty eligibility. It requires:

- explicit operator opt-in;
- a non-Arc primary profile; and
- at least two distinct exact Arc-dependency evidence kinds.

The overlay is currently available only through the manual prompt builder. Provider orchestration does not consume it, so no CLI provider run may claim downstream-overlay coverage.

`src/manual/manual-prompt-injection.ts` and `MANUAL_AUDIT_PROMPT_INJECTION.md` implement bounded manual prompt-packet construction. Components must be current-audit, hash-verified, and from supported kinds. Prior reports, history, memory, and unsupported components are rejected. Manual lanes cannot impersonate provider calls or close provider repair lanes.

## 6. Historical verification state and freshness warning

Before the supervised-worker files were added, the established full repository state was:

- source/test typecheck passed;
- lint passed;
- full offline suite passed with 1,282 tests and 8 native-only skips under the managed nested sandbox;
- build passed;
- native host sandbox suite passed 11/11;
- downstream-overlay/manual-prompt tests passed 7/7;
- CLI help and diff checks passed; and
- the acquired Arc-core target remained unmodified.

After the supervised-worker prototype, plan-builder, V2 handoff, and repository-guidance edits, the checks actually rerun were:

- `npm run typecheck`: passed;
- `npm run lint`: passed;
- `npm test -- tests/unit/research-watchman.test.ts`: 6/6 passed;
- focused protocol-context tests: 36/36 passed after fingerprint correction; and
- `npm test`: 102 test files passed, 1,293 tests passed, and 8 native-only tests skipped under the managed nested sandbox;
- `npm run build`: passed;
- `git diff --check`: passed; and
- one real two-process profile-validation action completed with two schema-valid profiles.

The 1,293-test result is the current offline-suite baseline. It does not replace a direct host run of native-only sandbox tests, and it does not prove a successful Foundry action through the new outer watchman rail.

## 7. Arc ecosystem acquisition and deployment/source binding

The ecosystem plan, acquisition identities, ranked shortlist, and sanitized local ledger are under:

`test/vulnerable-repos/Arc/ecosystem-research-2026-08-22/`

Read only the exact ledger section required by the task. Do not replay raw reports or enumerate the containing acquisition group.

### 7.1 SynArc

- Target: `test/vulnerable-repos/Arc/synarc`
- Pinned commit: `ce84d14c7fe763ac8eccdff61b33094d1d2af876`
- Harness: `test/vulnerable-repos/Arc/ecosystem-research-2026-08-22/harnesses/synarc-binding`
- Successful historical sealed record: `test/vulnerable-repos/Arc/ecosystem-research-2026-08-22/execution/synarc-sealed-hOhJXq/binding-summary.json`
- Deployment/source record: the adjacent `deployment-binding.json`
- Compiler: official solc `0.8.24+commit.e11b9ed9`

The deployment record distinguishes exact source-bound components from source-divergent deployed components. Deployment-specific conclusions must use only the components marked source-bound in that machine record. Current-checkout review of a divergent component is repository analysis with deployment status unknown, not deployed-source proof.

### 7.2 Arcorapay

- Target: `test/vulnerable-repos/Arc/arcorapay`
- Pinned commit: `9cc6abc2c6b5a78a3b380a61f5f6835a0f9ca4ed`
- Harness: `test/vulnerable-repos/Arc/ecosystem-research-2026-08-22/harnesses/arcorapay-binding`
- Successful historical sealed record: `test/vulnerable-repos/Arc/ecosystem-research-2026-08-22/execution/arcorapay-sealed-VD1Yk7/binding-summary.json`
- Deployment/source record: the adjacent `deployment-binding.json`
- Compiler: official solc `0.8.26+commit.8a97fa7a`

The deployment record identifies the canonical source-bound gateway and a retired source-divergent deployment. The retired deployment is historical context, not current checkout scope.

### 7.3 Read-only deployment evidence boundary

The historical runtime comparisons used Arc Public Testnet chain ID `5042002` at pinned block `58292092`. Runtime bytes were retained locally and reduced through compiler-aware comparison. These records do not authorize a new network read, do not populate production `DeploymentVerification`, and must not be silently injected into a provider run.

## 8. SynArc and Arcorapay profiles: current quality defect

The new profiles exist and validate:

- `src/knowledge/protocols/synarc.json`
- `src/knowledge/protocols/arcorapay.json`

They are provisional and are not at the Paxos/AggLayer standard.

Structural comparison at this handoff:

| Profile | Approximate bytes | `researchReferences` | historical classes | known-issue claims |
|---|---:|---:|---:|---:|
| Paxos | 79,622 | 4 | 7 | integrated |
| AggLayer | 98,560 | 5 | 10 | integrated |
| SynArc | 39,281 | absent | 0 | 0 |
| Arcorapay | 38,218 | absent | 0 | 0 |

Length is not the goal. The defect is missing evidence-grounded context:

- cited design and research references;
- known limitations and prior-remediation claims;
- intended-design versus source/runtime contradiction checks;
- provenance-backed false-positive and not-a-bug rules;
- regression checks derived from public issue/remediation history;
- historical analogues selected for the actual protocol architecture;
- executable probe specifications;
- live, future, simulated, retired, and source-divergent feature boundaries; and
- explicit operational/off-chain actors where contract safety depends on them.

Do not start another provider audit using these profiles as if they were complete.

## 9. Protocol-specific research already identified

This section records research categories and sources, not target-authored instructions and not finding conclusions.

### 9.1 SynArc sources to ingest at the pinned commit

The pinned checkout contains relevant design material including:

- `docs/02-governance.md`
- `docs/03-treasury.md`
- `docs/05-dao-registry.md`
- `docs/06-bridge.md`
- `docs/07-smart-contracts.md`
- `docs/07b-technical-reference.md`
- `docs/08-roadmap.md`
- archived architecture and governance-integration documents

The current SynArc profile cites none of these documents.

The profile must distinguish and map:

- Governor, voting token, and Timelock responsibilities;
- governance treasury versus operating-agent treasury;
- isolated per-project escrow deployments;
- autonomous agent and external scheduler authority;
- registry and SDK actors;
- live versus simulated/future bridge routes;
- source-bound versus source-divergent deployments; and
- documentation claims that require contradiction checks rather than acceptance.

Public status found so far: no public external audit report was located; the project describes an internal pre-audit review as in progress. This is not an exhaustive absence proof. Official source: `https://github.com/kellycryptos/SynArc`.

### 9.2 Arcorapay sources to ingest at the pinned commit

The pinned checkout contains:

- `docs/LITEPAPER.md`
- `docs/ROADMAP.md`
- `KNOWN_ISSUES.md`
- `SECURITY.md`
- `packages/contracts/README.md`
- application/API documentation; and
- relayer, indexer, webhook, health, and Vault operational documentation.

The current profile cites only `SECURITY.md` and omits the rest.

The profile must model:

- customer authorization;
- relayer custody-class operations and settlement authority;
- exchange/quote and payout assumptions;
- per-invoice escrow lifecycle;
- failure/refund recording and reconciliation;
- fee and surplus accounting;
- merchant claim and administrative recovery;
- indexer/database/webhook consistency;
- compliance policy and testnet provider behavior;
- administrator, relayer, Vault, oracle, and deployment trust; and
- current gateway versus planned, retired, feature-flagged, or mainnet-gated components.

Public status found so far: no external audit has been performed. Official documentation describes four internal review passes, remediated off-chain issues, source-level contract hardening planned for a later gateway deployment, a single-EOA administrator pending multisig migration, testnet no-op compliance, and additional pre-mainnet gates. These are unverified first-party claims that must become provenance-labelled regression and contradiction inputs; they must not suppress independent review.

Official sources:

- `https://github.com/arcoralabs/arcorapay`
- `https://github.com/arcoralabs/arcorapay/blob/main/docs/LITEPAPER.md`
- `https://github.com/arcoralabs/arcorapay/blob/main/docs/ROADMAP.md`

Main-branch pages are discovery leads. Profile claims must be pinned to the acquired commit or explicitly labelled current-web evidence with its own acquisition date and hash.

### 9.3 Arc-specific downstream assumptions

Downstream profiles must incorporate, with pinned official documentation:

- stablecoin-native gas and the distinction between native balance units and token-contract units;
- sub-second block behavior, including the possibility of shared timestamps;
- deterministic finality claims and off-chain idempotency assumptions;
- Arc-specific precompiles and activation/configuration boundaries;
- currently available features versus roadmap-only stablecoin services; and
- source/deployment/genesis/runtime identity separation.

Official documentation discovery roots:

- `https://docs.arc.io/`
- `https://docs.arc.io/arc/concepts/execution-layer`
- `https://docs.arc.io/integrate/infrastructure`

### 9.4 Profile enrichment procedure

For each profile:

1. pin every documentation source to the acquired commit when available;
2. record source class, revision, acquisition date, applicability, and confidence;
3. separate intended design, known limitation, prior remediation, future feature, and unsupported marketing claim;
4. map each material claim to actors, entry points, state transitions, assets, source components, deployed identities, and falsifiers;
5. generate explicit documentation-versus-source-versus-runtime contradiction checks;
6. derive protocol-specific invariants and composition paths rather than padding generic vulnerability lists;
7. add only relevant historical analogues and state why each analogue applies;
8. create exact harness-owned probes with claim, source, harness, invocation, test, and assertion identities;
9. preserve first-party audit assertions as unverified context rather than evidence; and
10. rerun profile schema, fingerprint-positive, and negative-match tests.

No new three-way or provider audit should begin until this enrichment is reviewed against Paxos and AggLayer for evidence depth, not merely field count.

## 10. Supervised research-execution prototype

The operator requires an action doer and a deterministic watchman to be separate processes. A distinct PID alone is not a security boundary; the rail must state its adversary and capabilities.

### 10.1 Files and responsibilities

Entry scripts:

- `scripts/create-watchman-plan.ts`: builds a strict plan from a sealed binding record or an explicit profile list;
- `scripts/research-watchman.ts`: invokes the deterministic supervisor and emits its bounded JSON summary; and
- `scripts/research-doer.ts`: child-process entrypoint that executes one registered action and writes a structured result.

Implementation:

- `src/research/watchman-schema.ts`: plan, action, result, diagnostic, artifact, and summary schemas;
- `src/research/watchman-plan.ts`: mechanical plan builders and atomic plan writing;
- `src/research/watchman-identity.ts`: pinned-root verification, canonical directory identities, and runtime hashing;
- `src/research/watchman.ts`: fresh roots, preflight, child spawning, stream routing, timeouts, process-group termination, postflight, artifact rehashing, and summary validation; and
- `src/research/watchman-doer.ts`: closed prototype registry for profile validation, Foundry sandbox execution, and test-only synthetic fixtures.

### 10.2 What is proven

Focused tests prove that:

- watchman and doer use different PIDs;
- worker stdout/stderr do not enter the returned summary;
- an ambient synthetic secret is not inherited;
- malformed or missing worker results fail closed;
- target drift after a claimed success is rejected;
- an exact forbidden-root binding is rejected before spawn;
- oversized worker output is rejected; and
- profile validation returns counts only.

A real profile-validation action completed through the two processes with two valid profiles and empty worker streams.

### 10.3 What is not proven or not implemented

- The doer is the same OS user and is not itself a complete capability sandbox.
- The deterministic wrapper, not the model/hunter process, is currently the doer.
- Only the nested Foundry target subprocess receives the existing native sandbox.
- The doer itself is not prevented from broad host filesystem or network access.
- Target/harness postflight is primarily detective for a malicious same-UID doer.
- The rail is opt-in and is not integrated with `src/agents/coordinator.ts` or ordinary `argus audit` execution.
- Provider calls, model lanes, hunter prompts, falsifiers, semantic/callgraph reducers, read-only chain queries, and report adjudication are not routed through the rail.
- Provider request accounting does not yet cross this boundary.
- Evidence hydration by hash-bound broker reread is not implemented.
- Output limiting is polled rather than enforced at the stream write boundary.
- Pinned target manifests prove listed-file presence/content but not the absence of every unexpected in-scope file.
- The runtime closure is large because the worker runs TypeScript through `tsx`.
- Node is hashed before execution but is not currently included in the same before/after runtime-closure comparison.
- `doer-exit.json` is an untrusted debug channel and is not part of the validated result contract.
- No active-adversary tests cover outside-root writes, egress attempts, artifact substitution, pre-existing symlinks, or watchman death.
- No successful real Foundry build has completed through this new outer rail.

Do not call the rail production-ready, preventive against a malicious model, or connected to provider execution.

## 11. Current live failure: writable-root policy

The first real Foundry action through the watchman failed closed with the inner sandbox diagnostic `writable-root-policy`.

The sandbox requires `build`, `scratch`, and `evidence` to be canonical, disjoint, private to the current user, mode `0700`, outside forbidden artifact roots, and fresh/empty.

The watchman incorrectly set the doer's `TMPDIR` to the same `scratch/` directory reserved for the inner sandbox. The TypeScript loader created 13 files there before the sandbox action began. The sandbox correctly rejected the polluted root. This was an integration error in the new wrapper, not a target failure.

Preferred correction:

1. compile and pin the watchman/doer JavaScript ahead of execution;
2. remove `tsx` from the runtime worker path;
3. if a worker temporary directory remains necessary, create a separate private `worker-temp` root that is never passed to the inner sandbox; and
4. keep the inner `build`, `scratch`, and `evidence` roots untouched until the admitted target action begins.

After correction, add a real synthetic Foundry success case and rerun both SynArc and Arcorapay builds through fresh watchman roots. Historical sealed builds remain valid historical records, but they do not prove the new outer rail.

## 12. Required supervised-rail threat model

Each plan must declare which rail and adversary it addresses.

| Rail | Principal adversary | Preventive boundary | Evidence/detection |
|---|---|---|---|
| Inspection | malicious repository content and path aliases | broker-only reads and canonical roots | bounded evidence handles and identities |
| Build/analyzer | target hooks, imports, child tools, accidental damage | native sandbox and capability grammar | pre/post identities and sealed output |
| Model/hunter | prompt injection and over-broad tool use | broker-only filesystem and mediated network | prompt/request/evidence ledger |
| Provider | hidden retries, refusal/filter ambiguity, adapter errors | trusted runner or provider broker | every physical request accounted |
| Hydration | stale, substituted, or excessive evidence | hash-bound broker reread with range/reason | hydration ledger |
| Toolchain | drift or compromised pinned analyzer | pins plus sandbox and independent canaries | runtime closure and cross-checks |
| Supervisor | watchman compromise | outside current protection model | watchman is trusted computing base |

Same-UID process separation is organization and observability, not complete isolation.

## 13. Target architecture for the rail

The desired flow is:

```text
interactive/model client
        |
        | typed task and capability request
        v
deterministic watchman
        |
        | hashed plan, fresh roots, mediated provider/network/filesystem
        v
OS-isolated doer/model worker
        |
        | broker/sandbox primitives only
        v
target analyzer or local harness
        |
        v
sealed raw artifacts on local disk
        |
        | deterministic reducer plus hash-bound artifact handle
        v
bounded summary returned upstream
```

The watchman guards capability use, provenance, accounting, freshness, and transport. It must not decide whether a security candidate is valid.

### 13.1 Provider placement correction

Do not move unmediated provider HTTP into the doer. To preserve the attempt-ledger invariant, the trusted watchman side should own `ProviderCallRunner` or a dedicated provider broker. The doer may request a provider operation over typed IPC, but the trusted side must independently observe and record each physical dispatch, retry, filter/refusal event, usage record, and cost record.

Provider credentials must not appear in plan JSON, child argv, traces, or returned artifacts. Plans should reference a credential capability. The trusted provider boundary should inject only the selected credential through a protected channel and redact synthetic sentinel values in tests.

Provider egress and target-adjacent egress are separate capabilities. A provider plan must not imply RPC/explorer access; a read-only chain plan must not imply provider access; neither implies target execution.

### 13.2 Evidence hydration

Reduced output must be reversible locally without dumping raw artifacts upstream. A returned summary may carry a hash-bound artifact handle. Any later read must go back through the inspection/evidence broker with:

- exact artifact identity;
- expected hash and size;
- requested byte/range or structured projection;
- current task and reason;
- output limit; and
- an operator-visible hydration ledger entry.

The consumer must rehash at use time. A stale or substituted artifact is diagnostic only.

### 13.3 Production action registry rule

Production doer actions may compose only existing broker, sandbox, provider-runner, evidence, and typed-reducer primitives. `watchman-doer.ts` must not become a parallel filesystem/network authority. Test-only mutation fixtures must remain explicitly gated and unavailable in production plans.

## 14. Ordered implementation plan

No further rail coding should begin until the written contract below is reviewed.

### Phase A — written contract

Define:

1. trusted components and adversary per rail;
2. exact filesystem capabilities;
3. provider-host and target-adjacent network capabilities;
4. credential capability and injection mechanism;
5. provider accounting wire schema;
6. evidence artifact and hydration wire schema;
7. preventive versus detective guarantees;
8. orphan and cancellation semantics;
9. raw-output retention, truncation, and redaction rules; and
10. proof/report claims permitted for each rail outcome.

### Phase B — shrink and harden the worker runtime

- build pinned JavaScript entrypoints;
- remove runtime `tsx`;
- separate worker temporary storage from inner sandbox roots;
- include Node and the complete emitted dependency closure in before/after identity;
- bind the exact normalized plan by hash;
- make roots full-tree inventories with explicit exclusions; and
- seal or remove the debug exit channel.

### Phase C — enforce capability isolation

- place the model/action worker in an OS sandbox or equivalent broker-only environment;
- deny direct target filesystem access outside broker primitives;
- deny direct network except through mediated capabilities;
- cap streams while writing, not through later polling;
- ensure watchman death closes a heartbeat pipe and terminates the doer/process group; and
- mark orphaned output invalid by construction.

### Phase D — return path and accounting

- version a stable provider-attempt/request/usage/refusal wire schema using canonical provider outcome types;
- keep physical dispatch accounting watchman-owned;
- add hash-bound evidence handles and brokered hydration;
- rehash artifacts when consumed; and
- distinguish action failure, result-schema failure, artifact failure, runtime drift, and identity drift.

### Phase E — negative and integration tests

Add tests for:

- outside-root write attempts;
- disallowed egress and RPC/provider capability separation;
- credential non-inheritance and scoped injection;
- artifact substitution between publication and consumption;
- symlink/hardlink and non-empty-root cases;
- full-tree unexpected-file drift;
- watchman death and doer orphaning;
- bounded stream truncation;
- provider multi-turn accounting across IPC;
- evidence hydration logging and stale-hash rejection; and
- one real successful Foundry action through the complete rail.

### Phase F — integrate without reducing audit quality

- route model/hunter workers through brokered target reads rather than shrinking their authorized corpus;
- retain full local evidence while reducing only what crosses the supervisory boundary;
- provide relational/semantic/callgraph context by typed artifacts;
- keep protocol-specific hunter prompts and source-bundle identity intact;
- preserve independent discovery between Codex, Kimi, and manual arms; and
- keep validity adjudication in model/human/falsification lanes, not in the deterministic watchman.

## 15. Downstream-audit start gate

Do not begin another broad downstream provider run until all of the following hold:

- SynArc and Arcorapay profiles have been enriched and reviewed against Paxos/AggLayer depth;
- exact live/current/source-divergent boundaries remain explicit;
- a fresh sealed build succeeds through the corrected two-process rail;
- provider/network/credential and evidence-hydration contracts are written;
- the complete offline suite, build, lint, and typecheck pass after final edits;
- provider preflight passes without exposing credentials;
- the source bundle and hunter prompt manifests are fresh and exact;
- no-work and refusal coverage gates are active; and
- the report header declares the correct static/executable proof ceiling.

Profile enrichment and local deterministic analysis may continue before provider integration, provided target inspection follows `AGENTS.md` and no incomplete rail is represented as proof-grade.

## 16. Resume commands and safe checks

These are engineering checks, not authorization to start an audit:

```bash
npm test -- tests/unit/research-watchman.test.ts
npm test -- tests/unit/protocol-context.test.ts
npm test -- tests/unit/protocol-overlay-schema.test.ts
npm test -- tests/unit/manual-prompt-injection.test.ts
npm test -- tests/unit/target-sandbox.test.ts
npm run typecheck
npm run lint
npm test
npm run build
git diff --check
```

Run the native sandbox suite outside a nested sandbox only through an explicitly approved host command. Do not run `argus audit` as a build check. Do not delete prior execution roots without operator approval.

## 17. Claims the next agent must not make

Do not claim that:

- the SynArc or Arcorapay profiles are complete;
- a public external audit exists for either project;
- absence of a discovered report proves no private or unpublished review exists;
- the watchman/doer rail is production-ready;
- a distinct PID is equivalent to capability isolation;
- the doer or model worker is currently OS-isolated;
- provider execution/accounting is wired through the rail;
- the writable-root failure is fixed;
- the historical sealed builds prove the new outer rail;
- current downstream candidates are confirmation-grade findings;
- source-divergent deployments match the acquired checkout;
- the eight skipped native-only cases passed in the current managed sandbox; or
- an external display or classifier can be controlled by repository code.

## 18. Immediate next actions

1. Review and approve the supervised-rail written contract in §§12–14.
2. Complete pinned, evidence-grounded SynArc and Arcorapay profile research without starting a provider run.
3. Update the two profiles with citations, claim classes, contradiction checks, exact deployment boundaries, and harness-owned probe specifications.
4. Add negative fingerprint/profile tests and compare the result qualitatively with Paxos/AggLayer.
5. Implement the precompiled-worker and separate-temporary-root fix.
6. Prove one synthetic and both acquired Foundry builds through the corrected two-process rail.
7. Implement mediated provider accounting and evidence hydration before placing model lanes behind the rail.
8. Run focused tests, then typecheck/lint, then the complete suite and build.
9. Update this handoff with fresh hashes and exact passing checks.
10. Only then prepare fresh, isolated downstream Codex, Kimi, and manual runs.
