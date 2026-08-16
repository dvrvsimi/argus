# Argus Remaining-Work Implementation Roadmap

## Purpose

This document converts the outstanding work identified in `areas-to-improve.txt` and the current working-tree review into a dependency-ordered implementation plan. It distinguishes changes already present from partially integrated or unimplemented work and defines the APIs, state transitions, migration order, and verification gates needed to finish the pipeline safely.

The intended end-to-end pipeline is:

```text
Acquisition
    -> resolved scope and repository-access policy
    -> deterministic extraction and relational graph
    -> canonical discovery claims
    -> hunters and meta-hunters with typed provider outcomes
    -> candidate promotion
    -> falsification, invariant probes, and PoC generation
    -> immutable positive/negative/inconclusive evidence artifacts
    -> one proof-state reducer
    -> technical, deployment, and reportability status
    -> report with coverage and provider-health accounting
```

## Current state

The following improvements are already present and should be retained:

- Explicit `--scope-file` positive and negative globs are expanded.
- Empty, exclusion-only, fully negated, and unmatched explicit scope files fail closed.
- Scope-file exclusions flow into persistent `excludedPaths`.
- Protocol profile injection no longer widens an explicit primary scope.
- Related interfaces under explicit scope are evidence-only.
- PoC generation, compiler, harness, timeout, and ordinary execution failures no longer demote confirmed findings.
- Refusal recognition covers structured status, nested diagnostics, and known service banners.
- Codex output salvage is disabled after a recognized refusal.
- Target subprocess environments start from an allowlist.
- Native Codex no longer receives ambient API keys, access tokens, or parent thread IDs.
- Native Codex repository inspection is opt-in and suppresses target project instructions.
- Verdict-store corruption fails closed instead of silently replacing history.
- Candidate promotion has range-overlap and semantic duplicate checks.
- Historical/public rediscovery and authoritative `notABug` matches cannot auto-promote.
- Arithmetic discovery covers native division, `/=`, qualified `mulDiv`, comment/string masking, and limited helper reachability.
- Findings contribute to discovery-family accounting.
- Audit-effort defaults are returned as defensive copies.
- Node's declared minimum is `20.19.0`.
- Notebook checkpoints are ignored.

The most serious disconnected implementation is in `src/poc/poc-generator.ts`: `PoCExecutionProof`, `sourceBindsConfiguredFork()`, and `findExecutedClaimInteraction()` exist, but successful generation does not populate execution proof and promotion does not require it.

---

## Phase 1: Make scope an enforceable access boundary

### 1.1 Unify scope declaration and resolution

Replace the separate behavior for caller globs, caller files, automatic text/Markdown files, `contest.json`, acquisition manifests, and Immunefi with adapters feeding one resolver.

```ts
type ScopeSourceKind =
  | 'caller-globs'
  | 'caller-file'
  | 'auto-text'
  | 'auto-markdown'
  | 'contest-json'
  | 'acquisition-manifest'
  | 'immunefi';

interface ScopeDeclaration {
  source: string;
  kind: ScopeSourceKind;
  platform: ScopePlatform;
  includes: string[];
  excludes: string[];
  authoritative: boolean;
}

interface ScopePatternDiagnostic {
  pattern: string;
  polarity: 'include' | 'exclude';
  matches: string[];
  status: 'matched' | 'unmatched' | 'unsafe' | 'ambiguous' | 'non-primary';
  reason?: string;
}

interface ResolvedScope {
  primaryFiles: string[];
  evidenceFiles: string[];
  excludedFiles: string[];
  declaration: ScopeDeclaration;
  diagnostics: ScopePatternDiagnostic[];
}
```

One `resolveScopeDeclaration()` should perform containment validation, normalized POSIX paths, positive/negative glob expansion, subtraction, primary-file classification, and diagnostics.

An authoritative declaration that resolves to zero auditable primary files must throw `ScopeResolutionError`. `detectScope()` should return `null` only when no recognized declaration exists. A recognized but unreadable, malformed, unsafe, ambiguous, or zero-primary declaration must stop before recon.

### 1.2 Close automatic-scope gaps

Required fixes:

- Expand and subtract `contest.json.outOfScope` exactly like other exclusions.
- Do not catch malformed/unreadable authoritative scope files and continue to whole-repository selection.
- Do not use a lower-priority scope source after a higher-priority authoritative file was found but invalid.
- Reject scopes containing only documentation/configuration before any model call.
- Do not silently re-anchor missing automatic exact paths across multiple monorepo subtrees.
- Preserve Markdown in-scope/out-of-scope section provenance rather than accepting every code block equally.

### 1.3 Enforce scope in model filesystem tools

Scope currently limits the primary source prompt, but Anthropic built-in `Read`, `Grep`, and `Glob` and opt-in native Codex can still see the full checkout.

Introduce:

```ts
interface RepositoryAccessPolicy {
  root: string;
  primary: ReadonlySet<string>;
  evidence: ReadonlySet<string>;
  excluded: ReadonlySet<string>;
}

interface ScopedReadResult {
  path: string;
  purpose: 'primary-analysis' | 'supporting-evidence';
  content: string;
  sha256: string;
}
```

Disable unrestricted built-in repository tools for embedded audit calls and expose Argus-owned scoped `Read`, `Grep`, and `Glob` implementations. Scoped search constrains traversal itself (explicit allowed-file targets for Grep, in-process matching for Glob) so excluded/undeclared files are never opened or enumerated. For Codex, whenever a scoped policy exists and the call would receive the repository as `-C` at all, create an Argus-owned staged mirror containing only primary and approved evidence files and use that mirror as `-C` (not just in native-inspection mode); tool-protocol calls that only emit JSON `tool_calls` receive no checkout root. The access policy is process-global for one audit at a time, rebuilt once the evidence corpus is final, and cleared in the orchestrator's `finally`.

Every candidate/finding must carry source provenance:

```ts
interface SourceProvenance {
  path: string;
  corpusRole: 'primary' | 'evidence';
  contentHash: string;
  scopeSource: string;
}
```

Promotion requires `corpusRole === 'primary'`. Evidence may strengthen or disprove a primary claim, but cannot originate a reportable primary finding.

### Phase 1 acceptance criteria

- Every scope format uses identical inclusion/exclusion semantics.
- A malformed authoritative scope stops before recon.
- `contest.json` exclusions are expanded and persistent.
- Traversal, absolute paths, symlink escape, stale paths, and docs-only scopes fail closed.
- Models cannot read excluded or undeclared files.
- Evidence-only files cannot become primary findings.
- Relational extraction, slot graph, candidate promotion, and reporting consume the same resolved policy.

---

## Phase 2: Normalize provider calls and policy refusals

### 2.1 Introduce a typed provider outcome

Replace loose `stopReason` strings and arbitrary thrown errors with a normalized envelope produced inside each provider adapter.

```ts
type ProviderFailureKind =
  | 'policy_refusal'
  | 'authentication'
  | 'provider_unavailable'
  | 'rate_limit'
  | 'overloaded'
  | 'transport'
  | 'startup_timeout'
  | 'deadline_exceeded'
  | 'cancelled'
  | 'invalid_request'
  | 'capability_mismatch'
  | 'schema_contract'
  | 'output_parse'
  | 'tool_execution'
  | 'nonzero_exit'
  | 'provider_internal';

interface ProviderFailure {
  kind: ProviderFailureKind;
  provider: Exclude<ProviderName, 'auto'>;
  model: string;
  message: string;
  retryableSameProvider: boolean;
  fallbackEligible: boolean;
  rawStopReason?: string | null;
  rawProviderStatus?: string | null;
  diagnostics?: RedactedProviderDiagnostics;
}

type ProviderCallOutcome =
  | { kind: 'completed'; result: ModelCallResult; attempts: ProviderAttempt[] }
  | { kind: 'refused'; failure: ProviderFailure & { kind: 'policy_refusal' }; attempts: ProviderAttempt[] }
  | { kind: 'failed'; failure: ProviderFailure; attempts: ProviderAttempt[] };
```

Text matching in `src/providers/refusal.ts` remains a compatibility fallback, not the primary state model.

### 2.2 Record logical calls and physical attempts

```ts
interface ProviderAttempt {
  attemptId: string;
  provider: Exclude<ProviderName, 'auto'>;
  model: string;
  startedAt: string;
  durationMs: number;
  outcome: 'completed' | 'refused' | 'failed' | 'cancelled';
  routeReason: string;
  failure?: ProviderFailure;
  usage?: ModelCallResult['usage'];
  toolEffectsCommitted: boolean;
}
```

The logical state machine is:

```text
created
  -> route-selected
  -> attempting
       -> completed
       -> refused
       -> retry-scheduled -> attempting
       -> fallback-selected -> attempting
       -> failed-terminal
       -> cancelled
```

Every logical call must have exactly one terminal outcome and retain every attempt.

### 2.3 Redesign routing around explicit intent

```ts
interface CallIntent {
  role: ProviderRole;
  providerMode: 'strict' | 'auto';
  requestedProvider?: Exclude<ProviderName, 'auto'>;
  requestedModel?: string;
  modelSource: 'explicit' | 'role-default';
  requirements: {
    structuredOutput?: boolean;
    customTools?: boolean;
    nativeFileInspection?: boolean;
    effort?: EffortLevel;
  };
  sideEffectClass: 'none' | 'idempotent' | 'non-idempotent';
}
```

Rules:

- Explicit provider selection is strict unless fallback was explicitly enabled.
- Auto mode checks credentials, binary availability, model support, tools, schemas, and effort.
- Select the provider before choosing its role-default model.
- Preserve explicitly requested models or fail clearly.
- Never fallback after non-idempotent tool effects.
- Policy refusal is terminal by default.
- If refusal fallback is explicitly configured, forward the same bounded task once, preserve the original refusal, and expose the route in the report.

### 2.4 Correct phase accounting

- Recon refusal: typed terminal failure plus crash summary.
- Protocol synthesis refusal: deterministic fallback plus `contextDegraded: true`.
- Hunter refusal: preserve provider/model/duration/cost/attempt metadata.
- Falsifier refusal: `unassessed/provider-refusal`, never `disproved`.
- PoC refusal: `inconclusive/provider-refusal`, never `reasoning`.
- Validator parse/runtime failure: `unassessed`, not negative evidence.
- Report-generation refusal: preserve completed audit state and record report degradation.

Remove aggregate logic equivalent to `disproved = total - survived`; errors and unassessed findings are not disproved.

### 2.5 Provider-health reporting

Add to JSON/trace/metrics:

```json
{
  "providerExecution": {
    "calls": 42,
    "completed": 37,
    "refused": 2,
    "failed": 3,
    "retried": 6,
    "fallbackSucceeded": 2,
    "byProvider": {},
    "byPhase": {},
    "failuresByKind": {}
  }
}
```

Any failed/refused phase must produce a visible Markdown coverage section. A run with incomplete hunter or falsifier coverage must never resemble a clean zero-finding audit.

---

## Phase 3: Finish process and credential isolation

### 3.1 Create one execution context per audit

The current temporary home is predictable and shared per UID. Replace it with an audit-scoped context created using `mkdtemp`, mode `0700`, and cleaned in the orchestrator `finally` path.

```ts
interface TargetExecutionContext extends AsyncDisposable {
  homeDir: string;
  tempDir: string;
  envFor(
    runner: 'foundry' | 'slither' | 'cargo' | 'npm' | 'anchor',
    options?: { rpcUrl?: SecretValue; compilerVersion?: string },
  ): NodeJS.ProcessEnv;
}
```

### 3.2 Use runner-specific environments

Do not inherit credential-bearing configuration roots such as `CARGO_HOME`, npm/yarn configuration, cloud profiles, wallets, Git credential helpers, proxies, or SSH agents. Point writable tool homes and caches into the audit context.

Reject overrides for `HOME`, `PATH`, configuration roots, auth variables, loader variables, and unrelated RPC/provider variables. A selected RPC URL should reach only the exact fork subprocess and must be redacted afterward.

### 3.3 Harden subprocess lifetime and output

- Resolve trusted executables to absolute paths.
- Use `execFile`/`spawn` argument arrays, never shell interpolation.
- Add nonzero startup and hard deadlines.
- Bound stdout/stderr memory and retain rolling safe tails plus byte counts.
- Kill the entire process group on deadline/cancellation.
- Clean temporary schemas and output files for every terminal path.
- Pass all diagnostics through one secret redactor.

---

## Phase 4: Canonicalize discovery claims

Introduce one fingerprint and comparison implementation used before recall, lead generation, invariant targeting, and promotion.

```ts
interface ClaimFingerprint {
  family: string;
  normalizedType: string;
  file: string;
  function?: string;
  span?: { start: number; end: number };
  invariantId?: string;
  sinkKey?: string;
  rootCauseKey?: string;
  actorKey?: string;
  assetKey?: string;
  semanticTokens: Set<string>;
}

interface CanonicalDiscoveryClaim {
  candidate: CandidateV2;
  mergedCandidateIds: string[];
  contributingHunters: string[];
  sourceEvidence: CandidateSourceEvidence;
}
```

Comparison rules:

1. Normalize type, path, function, range, actor, asset, root cause, and sink.
2. Non-overlapping concrete ranges remain distinct.
3. Overlapping ranges collapse only when sink/root cause/asset are compatible.
4. Missing-range semantic collapse requires the same file/function/type/family, a minimum meaningful shared-token floor, a sufficient weighted similarity score, and no conflicting sink/actor/asset.
5. Preserve every contributing ID, hunter, and evidence record.

Resolve candidate source status before promotion:

```ts
type SourceEvidenceStatus =
  | 'loaded'
  | 'resolved-primary'
  | 'resolved-evidence'
  | 'out-of-scope'
  | 'missing'
  | 'unsafe';
```

Primary sources may promote. Evidence remains context-only. Out-of-scope claims remain visible as scope risk. Missing/unsafe claims become `needs-context` rather than disappearing.

Split discovery metrics into emitted artifacts and canonical claims:

```ts
interface DiscoveryRecallSummaryV2 {
  artifactFamilies: Record<string, number>;
  uniqueClaimFamilies: Record<string, number>;
  duplicatesCollapsed: number;
  unresolvedSourceCandidates: number;
  totalEntries: number;
  displayedEntries: number;
}
```

---

## Phase 5: Replace mutable proof labels with an evidence ledger

### 5.1 Discriminated proof attempts

```ts
type AttemptDisposition = 'proved' | 'refuted' | 'inconclusive';

type AttemptStage =
  | 'eligibility'
  | 'generation'
  | 'structure'
  | 'compile'
  | 'fork-preflight'
  | 'execution'
  | 'observation-validation'
  | 'counterexample-validation';

type ProofAttemptResult =
  | { disposition: 'proved'; binding: ClaimBinding; artifact: PositiveProofArtifact }
  | { disposition: 'refuted'; binding: ClaimBinding; artifact: CounterexampleArtifact }
  | {
      disposition: 'inconclusive';
      stage: AttemptStage;
      code: InconclusiveCode;
      reason: string;
      diagnostics?: ArtifactRef[];
    };
```

Provider refusal, compilation error, timeout, setup failure, missing tool, or unparseable trace can never be represented as `refuted`.

### 5.2 Bind evidence to a canonical claim

```ts
interface ClaimBinding {
  findingId: string;
  claimHash: string;
  sourceHash: string;
  harnessHash: string;
  invariantTargetId?: string;
}
```

`claimHash` should cover the finding ID/type, source path/range/function, entry point, sink, broken invariant, actor, affected asset, and exploit path. Stale artifacts cannot prove a mutated claim.

### 5.3 Derive state through one reducer

```ts
function reduceFindingEvidence(
  finding: FindingV2,
  attempts: ProofAttemptRecord[],
): DerivedFindingState {
  const positive = strongestVerifiedPositive(attempts, finding);
  const negative = strongestVerifiedNegative(attempts, finding);

  if (positive && negative) return contestedState(positive, negative);
  if (positive) return confirmedState(positive);
  if (negative) return disprovedState(negative);
  return pendingState(attempts);
}
```

Separate:

- technical status (`candidate`, `confirmed`, `disproved`, `contested`, `unassessed`);
- proof level;
- deployment status;
- reportability status (`reportable`, known/public, out-of-scope, pre-deployment, needs-context, provider-degraded).

No code outside the reducer should independently mutate duplicate finding/falsification status fields.

### 5.4 Make proof strength monotonic

```ts
const PROOF_RANK: Record<ProofLevel, number> = {
  none: 0,
  'path-hint': 1,
  static: 2,
  executable: 3,
  fork: 4,
  invariant: 5,
  deterministic: 6,
};
```

A new executable artifact cannot downgrade an existing fork, invariant, or deterministic proof.

---

## Phase 6: Complete fork PoC proof

### 6.1 Use one fork mechanism

Use Forge CLI arguments for the fork and block:

```text
forge test
  --root <workDir>
  --match-path <test>
  --fork-url <secret>
  --fork-block-number <block>
  -vvvv
```

Do not embed the RPC URL in generated Solidity. Forbid generated code from creating/selecting a second fork. Keep `-vvvv`, because passing-test traces are required. Synchronize the stale test that still expects `-vvv`.

### 6.2 Preflight chain/block/code identity

```ts
interface ForkIdentity {
  chainId: number;
  blockNumber: number;
  blockHash: Hex;
  rpcFingerprint: string;
  targets: Array<{
    role: 'primary-target' | 'proxy' | 'implementation' | 'asset';
    address: HexAddress;
    codeHash: Hex;
    implementation?: HexAddress;
  }>;
}
```

Query `eth_chainId`, `eth_getBlockByNumber`, and `eth_getCode` at the configured block. Resolve proxy implementation where applicable. Wrong chain/block, missing code, unexpected hash, unresolved proxy, or a configured address unrelated to the finding is inconclusive.

### 6.3 Populate and require execution proof

```ts
interface PoCExecutionProof {
  fork: ForkIdentity;
  findingId: string;
  claimHash: string;
  sourceHash: string;
  harnessHash: string;
  executedTest: string;
  executedTestCount: number;
  targetCalls: Array<{
    address: HexAddress;
    selector: Hex;
    method?: string;
    traceOffset: number;
  }>;
  observations: RuntimeObservation[];
  traceHash: string;
}
```

The successful generation path must preserve the full trace internally, verify the configured target call, build runtime observations, hash the trace, populate `executionProof`, and require it during promotion. Parse before truncating/redacting output.

### 6.4 Generate immutable observation instrumentation

```ts
interface ObservationSpec {
  id: string;
  subjectRole: 'attacker' | 'victim' | 'protocol' | 'target';
  subjectAddress?: HexAddress;
  assetAddress?: HexAddress;
  metric:
    | 'erc20-balance'
    | 'native-balance'
    | 'storage-getter'
    | 'total-assets'
    | 'total-liabilities'
    | 'nonce'
    | 'reentry-count'
    | 'return-value'
    | 'revert-selector'
    | 'event'
    | 'authorization-result';
  relation:
    | 'increase'
    | 'decrease'
    | 'changed'
    | 'equals'
    | 'not-equals'
    | 'unexpected-success'
    | 'panic-selector'
    | 'invariant-deficit';
  minimumMagnitude?: bigint;
  claimComponent: 'sink' | 'affected-asset' | 'broken-invariant';
}
```

Argus should inject fork setup, observations, assertion IDs, and structured events. The model fills only target-specific setup and action sequence. Repair rounds must not alter the immutable harness sections.

Support non-balance proof shapes: authorization bypass, replay, native balance, return values, events, revert/DoS, low-level calls, callback/reentrancy, and liability deficits. Remove approximate-equality assertions from strict-change evidence and reject zero-delta equality forms.

### 6.5 Add true counterexamples

A failed test is not a counterexample. A negative artifact must invalidate a necessary claim premise or exhaustively cover the stated domain.

```ts
interface CounterexampleArtifact {
  kind: 'necessary-premise-blocked' | 'bounded-domain-exhausted';
  binding: ClaimBinding;
  fork?: ForkIdentity;
  reachedEntryPoint: boolean;
  blocker: {
    targetAddress: HexAddress;
    selector?: Hex;
    revertSelector?: Hex;
    sourceLocation?: string;
    guardId?: string;
  };
  invalidatedPremise: string;
  coverage: {
    mode: 'necessary-premise' | 'exhaustive';
    alternativesChecked: string[];
    residualPaths: string[];
  };
}
```

Conflicting valid positive and negative evidence produces `contested`, never silent demotion.

---

## Phase 7: Repair invariant-probe semantics

Add explicit proof polarity and binding:

```ts
type ProofPolarity =
  | 'passing-demonstrates-violation'
  | 'failing-demonstrates-violation'
  | 'passing-demonstrates-blocker';

interface ProbeBinding {
  findingIds: string[];
  invariantTargetId: string;
  assertionIds: string[];
  expectedTests: string[];
  source: 'generated' | 'profile-explicit' | 'annotation';
}
```

Required changes:

- Remove the fallback that assigns unrelated first targets when lexical overlap is absent.
- Lexical overlap may select contextual probes but cannot bind proof.
- Require expected nonzero test identities and assertion identities.
- Separate compile/setup/dependency/timeout failures from semantic violation.
- Do not let an unrelated failing test in the same file confirm a finding.
- A passed blocker probe can refute only with explicit negative binding and polarity.

Make blueprints structurally non-executable:

- write `.sol.in`, `.ts.in`, or `.rs.in`;
- avoid `test*`, `invariant*`, `#[test]`, and active `it()` declarations;
- add `artifactKind: 'blueprint' | 'executable-harness'`;
- make the executor reject blueprints regardless of filename.

---

## Phase 8: Tiered deterministic arithmetic analysis

The deterministic layer must not become a suppressive, protocol-specific bottleneck. Use three tiers:

```text
Tier 0: cheap repository-wide lexical recall
        creates leads; never suppresses hunters

Tier 1: AST/relational validation for shortlisted sites
        resolves expressions, origins, calls, guards, and reachability

Tier 2: executable validation for fully bound high-priority leads
```

Emit structured facts:

```ts
interface ArithmeticBoundaryFact {
  id: string;
  operation: 'division' | 'division-assignment' | 'mulDiv';
  denominator: ExpressionRef;
  capacityOrigins: ExpressionRef[];
  originTrace: ValueOriginStep[];
  readOnlyEntrypoints: string[];
  callPath: string[];
  guards: GuardFact[];
  status: 'unguarded' | 'guarded' | 'unknown';
  confidence: 'ast' | 'relational' | 'heuristic';
  proofObligations: DiscoveryProofObligation[];
}
```

### Required analysis

- Parse complete `/`, `/=`, and `mulDiv` expressions with precedence.
- Track member/indexed values, casts, aliases, helper returns, branch joins, and overwrites.
- Use contract-qualified identities for overloads, inheritance, libraries, and cross-file helpers.
- Seed deterministic read-only roots from actual public/external `view` or `pure` mutability.
- Retain name heuristics only as `confidence: 'heuristic'`.
- Compute CFG dominance: a guard is valid only if every path to the operation crosses it and no denominator dependency is redefined afterward.
- Prove the complete compound denominator, not one root identifier.
- Preserve exact call, origin, guard, and source-location provenance.

Executable bounded-view probes require a complete target binding:

```ts
interface BoundedViewProbeBinding {
  targetAddress: HexAddress;
  entrypoint: HexSelector;
  fixtureFactory: string;
  capacityDependency: string;
  configureZeroCapacity: string;
  positiveInput: bigint;
  expectedPolicy: 'bounded-return' | 'domain-error';
  pairedStateChangingEntrypoint?: HexSelector;
}
```

Without this binding, output remains a non-executable blueprint and coverage warning. With it, the test must reject `Panic(0x12)`, validate bounded return or an allowlisted domain error, and optionally compare preview with the paired state-changing operation.

---

## Phase 9: Finish verdict-store durability

### 9.1 Validate incoming data

Validate every incoming verdict before locking or mutation, preferably using the existing Zod dependency. Invalid incoming values must leave the store byte-for-byte unchanged.

### 9.2 Make reads coherent across instances

Remove permanent in-memory caching or cache `{mtimeMs, size, verdicts}` and re-stat on every read so independent writers become visible.

### 9.3 Make atomic writes durable

Use same-directory temp files with mode `0600`, write completely, call `FileHandle.sync()`, close, rename, and sync the parent directory where supported.

### 9.4 Use a lease-aware lock

```ts
interface LockRecord {
  version: 1;
  token: string;
  pid: number;
  createdAt: string;
  heartbeatAt: string;
}
```

Add configurable timeouts, a heartbeat during mutation, owner-liveness checks where supported, rename-based stale recovery, and token verification before unlink. Inject filesystem, clock, and timer dependencies for deterministic failure tests.

Do not auto-quarantine corruption during writes. Provide an explicit repair/quarantine command requiring operator intent. Longer term, migrate to SQLite transactions/WAL if verdict concurrency or volume grows beyond the JSON store's natural limit.

---

## Phase 10: Report schema and coverage

Version the report schema:

```ts
interface AuditReportV3 {
  schemaVersion: 3;
  scopeResolution: ResolvedScopeSummary;
  providerExecution: ProviderExecutionSummary;
  discoveryRecall: DiscoveryRecallSummaryV2;
  proofLedger: Record<string, FindingProofLedger>;
  findings: FindingV3[];
  coverage: AuditCoverageSummary;
}
```

Add an overall coverage status:

```ts
type AuditCoverageStatus =
  | 'complete'
  | 'complete-with-recovered-provider-failures'
  | 'degraded'
  | 'failed-before-analysis';
```

- A refused hunter without fallback is `degraded`.
- A refused hunter recovered through configured fallback is `complete-with-recovered-provider-failures`.
- Recon refusal before usable context is `failed-before-analysis`.
- Zero findings with all expected phases completed is `complete`.

---

## Pull-request sequence

### PR 1: Scope and repository-access policy

- Unified scope types/resolver and diagnostics.
- Automatic/contest fail-closed semantics.
- Primary/evidence/excluded corpus roles.
- Scoped model tools and staged native inspection.

Exit condition: no phase can read or emit a primary finding outside resolved scope.

### PR 2: Typed provider outcomes

- Provider failure taxonomy and attempt ledger.
- Adapter normalization.
- Logical-call state machine.
- Phase-wide refusal accounting.
- Provider health reporting and corrected disproval metrics.

Exit condition: no refusal/provider failure can become clean, empty, reasoning-failed, or disproved.

### PR 3: Execution isolation

- Audit-scoped execution context.
- Per-runner environment policies.
- Secret redaction.
- Binary resolution, output bounds, deadlines, process-group cancellation, cleanup.

Exit condition: target-controlled processes receive only required runner inputs and explicitly selected secrets.

### PR 4: Canonical discovery claims

- Source resolution/provenance.
- One fingerprint/comparison algorithm.
- One canonical candidate set for all consumers.
- Unique-vs-artifact recall metrics.

Exit condition: recall, leads, probes, promotion, and reporting share claim identity.

### PR 5: Evidence ledger and reducer

- Typed proof attempts/artifacts.
- Claim hashes.
- Reducer-derived technical/deployment/reportability state.
- Monotonic proof levels.
- Compatibility adapters for current result schemas.

Exit condition: strong proof labels cannot exist without verified artifacts.

### PR 6: Fork PoC completion

- RPC preflight and fork identity.
- CLI-only fork selection.
- Execution proof population/validation.
- Immutable runtime observations.
- Economic and non-economic proof oracles.
- Counterexample and contested state.

Exit condition: wrong fork/target/asset, local mocks, unrelated assertions, or untraced wrappers cannot confirm findings.

### PR 7: Invariant-probe semantics

- Explicit binding, polarity, expected tests, and assertion IDs.
- Removal of heuristic proof binding.
- Zero-test protection.
- Structurally non-executable blueprints.

Exit condition: only finding-bound semantic outcomes alter proof state.

### PR 8: Arithmetic semantic analysis

- Structured fact API.
- Expression parser.
- Def-use and CFG dominance.
- Relational interprocedural resolution.
- Confidence-aware fallback.
- Target-bound executable probe synthesis.

Exit condition: deterministic analysis improves prioritization without suppressing unresolved coverage or becoming a repository-wide semantic bottleneck.

### PR 9: Persistence and schema migration

- Incoming verdict validation.
- Fresh/stat-validated reads.
- Durable writes and lease locking.
- Explicit repair tooling.
- Report/proof schema versioning and migrations.

---

## Verification strategy

During implementation, verify in this order:

1. Pure unit tests for normalization, reducers, comparison, routing, and policy decisions.
2. Filesystem fault-injection tests for scope, atomic writes, and locks.
3. Provider contract tests using synthetic/recorded events rather than live billing calls.
4. Foundry fixtures for proof instrumentation and trace parsing.
5. Structural regressions for zero tests, wrong fork, wrong target, unrelated assertions, and blueprint execution.
6. A controlled end-to-end fixture from acquisition through reporting.
7. Focused typecheck/tests before the full suite.

No tests, builds, typechecks, or project execution were performed while producing this roadmap.

## Release-blocking invariants

- An authoritative scope can never fail open.
- Excluded/evidence-only files can never become reportable primary findings.
- A provider refusal can never become empty success, reasoning failure, or disproval.
- A lifecycle failure can never demote a confirmed finding.
- A proof label can never exist without a verified artifact.
- A weaker proof can never overwrite a stronger proof.
- Fork proof must bind chain, block, deployed code, target call, claim, and runtime observation.
- A blueprint can never execute as validation.
- Deterministic heuristics may prioritize uncertainty but cannot silently erase it.
- A degraded audit can never present itself as complete.
