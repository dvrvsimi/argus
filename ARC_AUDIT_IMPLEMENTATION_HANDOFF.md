# Arc audit implementation handoff

**Status date:** 2026-08-22  
**Purpose:** repository-local continuation state for the Arc audit. This document contains boundaries, identities, verified engineering status, and open gates only; it is not audit evidence and does not replay target content.

## 1. Current status

The acquisition, sealed-inspection, provider-accounting, evidence-lifecycle, pinned Foundry, slot-graph, and relational semantic/callgraph boundaries are wired and locally verified. The Arc protocol profile is match-gated and reaches hunter routing, hunter prompts, invariant planning, composite-chain rendering, and slot-graph ranking.

The requested Kimi and Codex snapshot-only audits have completed against the exact `arc-node` checkout with separate runtime/output roots. No deployment lookup, chain read, transaction, publication, or external mutation was performed. Neither run produced a confirmation-grade finding: both reports declare a `static` proof ceiling and degraded coverage. The original five Step 4 items remain unconfirmed and require their declared runtime/deployment context or a fresh local reproduction.

The completed reports are `.argus-runtime/arc-kimi/reports/arc-kimi.json` (audit `6174660c-755b-4245-83bc-861b62875d7a`, SHA-256 `97f1842838f40ab47fb17f4d1761193de25ea7550772777805c34f01448546e8`) and `.argus-runtime/arc-codex/reports/arc-codex.json` (audit `774decad-004c-4650-a310-f266991cc188`, SHA-256 `041f7301e0ea8b7d0acaea09df0e04a54109ae0ebbb64897da5f525415c7411c`). These run artifacts are authorized review inputs for this comparison only; they are not default engineering context for later work.

Codex local authentication and binary availability pass preflight. The runs intentionally use only the provider-wide `--provider` choice: no global or role-specific model flags are set. Provider-native role defaults choose the concrete models. Kimi Code supports both `k3` and `k3-256k`; the audited default policy routes recon, ordinary hunters, and validation to `k3-256k`, while adversarial hunters, meta-hunters, and falsification remain on `k3`. The Open Platform surface still has only `kimi-k3`, and no unimplemented K2.6 route is claimed.

Candidate-specific PoC/fork execution is deliberately unavailable. CLI/MCP reject the legacy PoC options until that lane has a separately authorized sandbox runner. This does not block deterministic preprocessing, pinned analyzer overlays, Foundry build/test probes, or a model-assisted source audit.

## 2. Mandatory boundary

- Target checkout: `test/vulnerable-repos/Arc/arc-node`
- Independent harness: `test/vulnerable-repos/Arc/arc-core-audit`
- Execution manifest: `test/vulnerable-repos/Arc/arc-core-execution.json`
- Explicit run scope: `test/vulnerable-repos/Arc/arc-core-scope.txt`
- Primary source: the exact 19 production Solidity files recorded in `arc-core-audit/source-identity.json`
- Dependency evidence: the exact 19-file OpenZeppelin import closure recorded in the same identity file
- Excluded: the containing `Arc/` acquisition group, all sibling targets, target tests/scripts/mocks/docs, undeclared vendors, generated outputs, reports, runtime stores, and memory stores

The inspection entrypoint derives and forbids the first-level acquisition-group root. Both sides are resolved canonically and the broker rejects matching directory identities (`dev`/`ino`) as well as matching real paths, so symlink, `..`, and case aliases cannot bypass the check. Exact child checkouts remain bindable because only the forbidden directory itself is rejected. Model file tools, scope matching, recon inventory/reads, acquisition matching, and deterministic source loading use the broker; the obsolete raw ripgrep, raw recon enumeration/read, and duplicate Immunefi-fetch branches were removed.

The target and harness are disjoint. The execution manifest is outside both. Target-local `AGENTS.md` files are untrusted target data and cannot alter this boundary.

## 3. What is sealed

`src/inspection/target-inspection.ts` owns canonical logical-root binding, bounded reads, bounded enumeration/search, hash-bound Git HEAD/ref reads, target-local-instruction rejection, and typed evidence handles.

`src/inspection/target-sandbox.ts` owns the native macOS Seatbelt backend:

- exact executable and argument grammars;
- denied network access;
- private, fresh, disjoint build/scratch/evidence roots;
- immutable target and harness reads;
- exact runtime/profile dependency manifests;
- bounded full output capture retained locally;
- pre/post target, harness, root, toolchain, and profile-dependency drift checks; and
- SIGTERM-to-SIGKILL escalation through the shared subprocess runner.

The hardlink question was tested empirically on this host. The native policy denied link/write attempts against both immutable roots and the synthetic target remained unchanged. Post-run hashes are still retained as defense in depth; the implementation should describe this as host-verified prevention plus deterministic detection, not as a universal property of every operating system.

`src/inspection/target-execution-manifest.ts` binds:

- target commit, `.git/HEAD`/ref metadata, source hashes, dependency hashes, and Foundry configuration;
- whole harness-tree hash;
- exact Forge and solc binaries;
- compiler version (`0.8.29` for this Arc manifest);
- Python interpreter and launcher, Slither, site-packages/runtime trees, and exact solc path;
- four Argus analyzer scripts and their hashes; and
- target-to-harness analyzer source mappings whose real paths must resolve to the sealed target files.

Analyzer scripts and runtime trees are checked before and after every subprocess. A sandbox result with any non-`ok` status is rejected even when its process exit code is zero and stdout contains schema-valid JSON. Cache identities include the pinned analyzer identity, source/build inputs, and path mappings; multi-tree recursion forwards the same identity.

Nested analyzer tooling now receives an explicit writable `FOUNDRY_BUILD_INFO_PATH`. Slither runs with a fresh scratch HOME containing only a staged copy of the hash-pinned compiler at the solc-select layout Crytic Compile inspects. The exact compiler/Forge directories precede the Slither virtualenv on PATH. This prevents Crytic from selecting or downloading an ambient compiler while retaining the network-denied sandbox.

## 4. Verified final state

After the final edits:

- `npm run typecheck` passes for source and tests;
- `npm run lint` passes;
- the complete offline suite passes after the final edits: 1,274 passed and 8 native-only cases skipped under the managed nested sandbox;
- `npm run build` passes;
- CLI help renders and labels PoC RPC/fork fields as reserved and rejected;
- `git diff --check` passes;
- all 18 protocol JSON profiles validate, including legacy hunter assignments using `focus` rather than `goal`; and
- no file in the acquired `arc-node` checkout was modified.

The native sandbox suite was also run directly on the host: 10/10 tests passed, including the hardlink probe. After the final sanitized-ledger edit, the whole harness was repinned to `8d6604895f75667161bd1e984aaf28a375822ad2ba9dba8e34c3d2271dab9759`; the repinned manifest prepared successfully through the native sandbox.

The final network-denied relational integration check over the exact 19-file scope produced:

- semantic overlay: 127 functions, 1,033 operations, 73 added semantic edges;
- pinned callgraph: 244 bounded edges, 237 added and 14 skipped during graph matching;
- merged graph: 231 nodes and 759 edges; and
- call resolution: 397 call edges, 125 resolved, 272 unresolved.

The unresolved edges are an explicit quality limit. They require exact-source tracing and falsification; they must not be represented as resolved reachability evidence.

The final slot-graph check produced 31 slots, 27 writes, 33 reads, and zero read/write pairs. Therefore Arc profile slot bonuses/penalties and composite slot templates are wired but have no pair artifact to rank on this snapshot. The profile still reaches the relevant hunters and relational/composite prompt context; an empty pair set is not a clean-audit result.

A separate fresh synthetic canary was then run through the same manifest-pinned analyzer runtime and native sandbox. It produced exactly one known storage slot, write, read, and reachable write/read pair with `cacheHit=false` and stable target/harness identities. The Arc zero-pair result is therefore a measured snapshot result, not evidence that the extractor is globally dormant.

## 5. Arc-specific profile and candidate boundary

The registered profile is `src/knowledge/protocols/arc.json`. Its fingerprint uses exact dependency matching and a negative regression prevents OpenZeppelin-upgradeable repositories from matching Arc merely through substring overlap.

The profile contains 15 invariants, 14 targeted areas, 11 critical flows, 20 checks, 10 critical bug patterns, 8 hunter assignments, 7 composite chains, and 6 probe definitions. It now also carries 15 structured release-disclosed known-issue claims and 10 structured intended-design claims, each with source class, pinned revision, applicability, and explicit audit treatment. Both claim sets are schema-validated and rendered to hunters and validators. The repository says audits are ongoing but publishes no third-party report in the sealed snapshot, so `priorAuditCorpus.status=not-publicly-released`; absence is a coverage limitation, never a clean-audit signal.

The public HackerOne program context was acquired without authentication and pinned at `test/vulnerable-repos/Arc/arc-bounty-evidence/hackerone-circle-bbp-public-graphql-2026-08-22.json` (SHA-256 `0994b6fbcc0a3a1fe4c28106642859b6f7f9f24882e9f493ebaee6c5af296dc6`). Its structured scope marks `https://github.com/circlefin/arc-node` as bounty-eligible source code through critical severity. The Arc campaign-specific public policy supplies the relevant external-attacker and local-node validation boundary. The profile now renders only these candidate-relevant facts, with source precedence and fail-closed conflict handling; general submission-format instructions are deliberately excluded from hunter/validator context.

The former 18-item generic attack checklist was removed from `historicalExploitClasses`. That field is a deterministic prior-disclosure promotion blocker, and generic patterns are not evidence of prior audit findings. Attack priorities remain in invariants, critical patterns, specific checks, assignments, and composite chains, while sourced fixed issues are provided as regression context without blanket variant suppression. Profile-required hunters are unioned into EVM default routing, including `accounting-invariants` and `precision-boundaries`. `ARGUS_SLOT_GRAPH_OFF=1|true` remains authoritative and removes `slot-graph` even if the profile requests it.

The five bounded candidates in `arc-core-audit/step4-candidate-matrix.json` are all present in the profile through claim IDs, critical flows, probe blueprints, and composite paths:

1. transaction-admission versus block/payload validation boundary;
2. denylist ownership and protected-identity lifecycle;
3. genesis/runtime configuration invariant parity;
4. initial validator-set validity and bootstrap behavior; and
5. CallFrom behavior across simulation, tracing, and execution.

They are seeds, not the hunt boundary. The actual audit must still run the complete routed hunter set, attack-class assignments, cross-contract relational context, invariant targets, candidate promotion gates, falsification, and report coverage checks. Missing Node scripts or absent test contracts are non-executable blueprints and cannot count as successful probes.

## 6. Evidence and report correctness

- Model hypotheses remain distinct from deterministic and executable evidence.
- Provider refusals, content filters, authentication/quota failures, timeouts, malformed output, and unavailable tools are typed coverage failures; none becomes an empty successful lane.
- Every observable physical provider request is recorded under its runner attempt. Opaque SDK/CLI sessions remain explicitly opaque rather than receiving invented request counts.
- The real Kimi adapter has a two-turn regression: two physical completion IDs are nested beneath one runner attempt and summarized as two direct completed requests.
- Only an aborted caller signal produces terminal `cancelled`. A provider-internal `AbortError` is classified as provider-internal and remains eligible for configured fallback.
- A skipped/disabled repository probe does not count as audit work. A zero-provider/zero-finding audit receives blocking `no-audit-work` coverage. A Foundry process that exits zero after selecting no tests is classified as `no-test-work`, fails the probe, and creates a blocking `invariant-probe-no-work` coverage gap.
- Pre-promotion deterministic rejections are retained in the audit result/report rather than disappearing into logs.
- Fuzzy prose `not_a_bug` overlap cannot park or auto-reject a material/high-impact candidate before model review. Explicit high-confidence typed kill rules remain deterministic; low-impact exact prose matches retain their conservative fast path, while material claims continue through full source-backed falsification.
- Terminal hunter failures carry `provider-failure` or `content-filter` in both coverage issues and persisted hunter-run metrics; they no longer appear with a null output status.
- Every runner-produced hunter row now carries its exact call name, logical call id, prompt-manifest id, and—on failure—the provider termination stage. The provider-execution summary persists a content-free logical-call/attempt/request join, so refusal attribution no longer requires a raw trace query.
- Prompt manifests contain only SHA-256 identities and byte counts for system, user, schema, source, prior-context, relational-context, and role-directive components. Raw provider output is no longer embedded in trace spans; it is atomically published as a separate content-addressed artifact, while `scripts/reduce-trace.ts` exposes a fixed diagnostic allowlist.
- Scoped candidates require machine-checkable source premises before promotion. Exact source/span bindings, declaration values, guards/modifiers, call edges, and state accesses are checked against sealed source plus deterministic graphs. Contradicted premises are falsified before promotion; unresolved or stale premises remain visible as `needs-context`.
- Exact snippet mismatch is a hard failure for provenance-bound findings. Legacy unscoped fixtures retain warning-only behavior so synthetic compatibility tests do not masquerade as production evidence.
- Program context declares `behaviorClaimPrecedence=pinned-source`: program/audit prose constrains scope and reportability but cannot override behavior in sealed source.
- Each audit emits a sorted source-bundle identity. The three-arm lane matrix rejects differing identities and requests repair only when no independent arm completed a required lane.
- Stored history has a post-run write-only capability and cannot enter prompts, routing, ranking, promotion, or falsification.
- Deployment status is never inferred from membership in the audited source set. `DeploymentVerification` accepts explicit verified match/mismatch evidence, but no production producer exists yet; without one, deployment remains `unknown`.
- PoC generation remains fail-closed because its Forge/fork subprocesses have not been migrated to a separately authorized sandbox route.
- Markdown and JSON reports declare a normalized proof ceiling. With no fresh claim-bound confirmation-grade proof record, the Arc run header is `static`; clean model review or repository build success cannot lift it.

## 7. Ordered work remaining

### Step 1 — Sealed inspection and acquisition: complete

Acquisition paths, group-root rejection, bounded Git HEAD reads, brokered scope/recon/file tools, exclusions, and no-work coverage are implemented and tested.

### Step 2 — Arc harness and source identity: complete for the pinned snapshot

The exact target, source list, dependency closure, configuration, harness, and toolchain identities are recorded. Latest upstream and deployed identity remain deliberately unchecked.

### Step 3 — Pinned runtime and analyzers: complete for the available local toolchain

Foundry build/test, slot graph, semantic overlay, and callgraph overlay use the injected native sandbox and the manifest-pinned runtime. The target declares solc but not an exact Foundry release, so the result is exact-compiler reproduction, not exact-release reproduction.

### Step 4 — Candidate work: provider passes complete; executable verdict work remains

The profile, candidate matrix, routed hunters, prompt injection, invariant blueprints, slot graph, and relational overlays are connected. Both provider passes completed, but neither produced confirmation-grade evidence. Each surviving candidate still needs its declared runtime/deployment prerequisites or an authorized local fixture before it can become supported or disproved executable evidence.

### Step 5 — Freshness and deployment: not started

This requires separate operator direction. If requested, pin the canonical upstream source and a named network/block/deployment identity, obtain verified source/build/runtime evidence read-only, and populate explicit `DeploymentVerification` records. Do not infer deployment from repository scope and do not transact.

### Step 6 — Actual Argus audit: completed for Kimi and Codex snapshot runs

The comparison was snapshot-only and did not broaden Step 5 authorization. Both runs targeted `arc-node`, not `Arc/`, paired `--execute-target` with `arc-core-execution.json`, used the exact 19-file explicit scope, thorough effort, forced fresh slot extraction, no memory indexing, and separate runtime/output roots. “Loaded source” means the 90,388-byte production corpus was embedded in each hunter's single source batch; it does not mean deployment/genesis/runtime evidence was available or that the model interpreted every declaration correctly.

Kimi completed 28/28 logical calls with no refusal or terminal provider failure, produced 25 canonical candidates and 3 report findings, and finished in about 27 minutes. Its falsification was too narrow and allowed one premise contradicted by source to survive. Codex made 34 logical calls: 25 completed, 6 were policy refusals, and 3 terminally failed; it produced 45 canonical candidates and 5 report findings and finished in about 46 minutes. Codex was noisier but performed materially more effective falsification. The complementary result is useful for recall, but cross-provider agreement is not corroboration and neither report is executable proof.

The six Codex refusals occurred in the targeted chain-hunter semantic-depth task, access-control round 2, proxy-upgrade rounds 2 and 3, the adversarial meta-hunter, and the chain-hunter meta-hunter. They were terminal provider refusals with one attempt each; recon and all Codex falsifier calls completed. The old metrics omitted call names, so this attribution required a bounded trace join. Their short duration and concentration in cumulative refinement/composition prompts make prompt-content sensitivity the leading explanation, but the old run did not persist enough provider decision metadata to prove causality. Future runs record prompt-component identities and before-output/partial-output/terminal-validation stage. Codex now defaults to a six-minute no-progress startup ceiling, ten-minute ordinary hunter ceiling, and fifteen-minute meta/falsifier ceiling instead of one universal thirty-minute timeout.

Both runs physically invoked eight invariant probes, but the harness selected no tests. The earlier reports therefore overstate probe execution as useful work. The new `no-test-work` classification closes this for future runs; old reports remain historical artifacts and are not rewritten.

## 8. Known limitations and follow-ups

- Native target-derived execution is currently macOS-specific and Foundry-only.
- The PoC/fork lane is unavailable and honestly rejected.
- Deployment verification has a typed consumer but no production producer.
- The relational graph has a material unresolved-call tail (272/397 in the final Arc check).
- The current Arc slot artifact has zero reach pairs, so pair-based profile ranking is dormant for this snapshot.
- The 19-file contract scope covers the sealed Arc native-contract surface, not the Rust node/runtime paths needed to decide transaction-admission, precompile, genesis, or block-validation claims. Those require a separate explicit runtime scope or exact evidence frontier; they must not be silently folded into the contract run.
- The Kimi CLI relies on the repository `.env` for `KIMI_CODE_API_KEY`; keep the command in the repository root so the normal dotenv bootstrap is used. Credential contents must never enter logs, prompts, traces, or handoffs.
- Probe/test staleness records bind invocation and probe identities, but the higher-level stale-attempt comparator should eventually include declared test/probe identity alongside claim/source/harness hashes.
- Remaining standalone/test-oriented filesystem fallbacks outside the production broker route should be removed only with their compatibility contract made explicit; production audit consumers must not regain an unsandboxed fallback.
- The comparison matrix is a post-run reducer, not a provider scheduler. Codex, Kimi, and the manual control must still use isolated audit ids/runtime roots and must not exchange candidates until independent discovery/falsification completes.

### Next-run strengthening order

1. Keep the 19-file native-contract run and the node/runtime run as separate explicit scopes. Add a bounded runtime evidence frontier for genesis, precompile, transaction-admission, and block-validation decisions rather than silently widening the contract corpus.
2. Replace profile commands that point at unstaged target tests with independently authored, claim-bound harness tests. Bind exact test and assertion identifiers, and keep `no-test-work` blocking.
3. Run Codex, Kimi, and the manual control independently against the same emitted `source_bundle_identity`. Do not enable refusal/provider fallback during comparison and do not exchange current-run candidates before all three arms finish.
4. Compare only reduced metrics with `npm run compare:arms -- codex=<metrics> kimi=<metrics> manual=<metrics>`. Preserve each arm's refusal/failure; schedule repair only for a lane no arm completed.
5. Union canonical candidates only after the independent runs, then independently falsify every material survivor. Agreement must not increase proof level, and source-premise verification is required before promotion.
6. Split unresolved relational edges into bounded exact-source work items for chain/path hunters. Never promote an unresolved graph edge into reachability evidence merely because a model composed a plausible path.
7. Add durable phase checkpoints if interrupted single-run resume becomes necessary. The compact post-run lane matrix is implemented; in-run checkpoint recovery is not.

## 9. Review containment record

During the 2026-08-22 dual-run review, one structured report-reduction query expanded more nested diagnostics than intended and one path-only discovery command was mistakenly rooted at the Arc acquisition-group directory. Both routes were stopped immediately; spilled output was not used as audit evidence. No target file was modified. Future review commands must bind one exact run artifact or one exact child checkout and expose only reduced fields, paths, counts, hashes, and identifiers.

## 10. Resume rules

A new session must:

1. read the repository-root `AGENTS.md` first;
2. read this handoff and only the bounded Arc ledger section needed for the task;
3. preserve the operator-owned working tree;
4. avoid reports, manual runs, runtime artifacts, and cross-run memory;
5. declare `arc-node`, `arc-core-audit`, the execution manifest, and manifest-pinned analyzer/runtime paths as the only initial Arc roots;
6. never recursively enumerate the containing `Arc/` group;
7. keep target-derived subprocess output local and expose only bounded statuses, counts, hashes, and identifiers; and
8. resume at Step 4 verdict prerequisites, Step 5 deployment/freshness (only if authorized), or Step 6 provider selection—not Step 1.

Do not use this document or conversation history as proof that a future run succeeded. Freshness-sensitive checks must be rerun with a new audit ID, isolated state, exact identities, and final gates.
