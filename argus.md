# Argus

## An architecture and capability overview of a hybrid, multi-agent smart-contract security auditor

Argus is an experimental security-auditing system for smart-contract codebases. It combines deterministic repository analysis, protocol-specific knowledge, graph-based program analysis, multiple specialist language-model agents, execution-based probes, structured falsification, persistent memory, and human feedback into one audit pipeline.

The goal is not to ask a language model, “Do you see a bug?” and turn its answer into a report. Argus treats vulnerability discovery as a staged evidence problem:

1. Establish exactly what code is in scope.
2. Build a structural model of the code without relying on an LLM.
3. Generate hypotheses from several independent views of the system.
4. Preserve uncertain but promising attack paths instead of discarding them.
5. Challenge every proposed finding with source checks, graph checks, protocol rules, executable probes, and a dedicated falsification pass.
6. Separate proven findings from triage items, missing-context questions, PoC work, pre-deployment regressions, and disproved claims.
7. Feed reports and human verdicts back into future audits.

Argus is best understood as an audit workbench and research system. It attempts to increase the breadth, repeatability, and traceability of security review, but it does not eliminate the need for an experienced human auditor.

---

## The problem Argus is trying to solve

Smart-contract auditing is difficult for reasons that do not reduce cleanly to pattern matching:

- A vulnerability may cross several contracts, roles, callbacks, or accounting domains.
- The dangerous operation may be safe in one entry point and under-protected in another.
- A local arithmetic expression may only become exploitable when combined with token behavior, settlement timing, or a separate state transition.
- The repository may not correspond exactly to deployed bytecode.
- A bounty scope may contain proxies, multiple implementation trees, ABI-only artifacts, or missing dependencies.
- Many apparent bugs are documented design decisions, known issues, historical rediscoveries, test-only behavior, or assumptions that do not hold in production.
- A single model pass tends to be sensitive to prompt wording, context ordering, token limits, and the model’s chosen line of reasoning.
- A superficially persuasive finding can still lack an attacker-controlled path, an economic impact, or a reproducible proof.

Traditional static analyzers are excellent at precise, local facts but often struggle with protocol intent and economic composition. LLM-only systems can reason more broadly but may hallucinate code paths, overstate impact, or stop at an attractive hypothesis. Argus is designed around the idea that these approaches are more useful together than separately.

---

## The high-level pipeline

```text
Repository, explicit scope, bounty page, or acquired verified source
                              |
                              v
                    Scope and corpus construction
                              |
                              v
             Reconnaissance and protocol identification
                              |
                              v
      Deterministic context, relational graph, and slot graph
                              |
                              v
       Semantic hypotheses, structural leads, and invariants
                              |
                              v
       Targeted micro-audits and specialist hunter rounds
                              |
                              v
          Findings + candidates + rejected hypotheses
                              |
                              v
        Candidate promotion and durable lead/probe planning
                              |
                              v
     Preflight, execution probes, and layered falsification
                              |
                              v
                 Optional generated Foundry PoCs
                              |
                              v
       Proof/deployment/exclusion status partitioning
                              |
                              v
      Markdown + JSON + trace + metrics + persistent memory
```

Each layer is intended to reduce a different failure mode. Scope construction limits irrelevant context. Static analysis grounds later reasoning. Diverse hunters improve discovery recall. Candidate preservation prevents uncertain but valuable work from disappearing. Falsification reduces unsupported findings. Tracing and feedback make the system inspectable over time.

---

## 1. Scope is treated as a security boundary

Argus begins by deciding what code it is actually allowed and expected to audit. This is more important than it may sound: a sophisticated audit over the wrong corpus is still the wrong audit.

Argus can construct scope from several sources:

- Explicit include and exclude globs
- A local scope file
- A bug-bounty scope, including Immunefi-style assets
- An acquisition manifest mapping deployed addresses to source entry files
- Repository metadata and automatic scope detection
- A fallback scan of contract source files

Explicit caller intent takes precedence. If an explicit include pattern matches nothing, Argus attempts a safe depth-anchored recovery for monorepos and nested source trees. If it still matches nothing, it fails instead of silently expanding to the entire repository.

The primary audit corpus is deliberately distinguished from the evidence corpus. In-scope implementations and entry files are primary hunt targets. Imported libraries, interfaces, tests, documentation, ABIs, configuration, audit history, and vendored dependencies can still be supplied as evidence without being treated as equally likely bug locations.

Build artifacts and common dependency trees are demoted from the primary corpus. This prevents generated output, duplicate verified source, OpenZeppelin copies, Forge libraries, or test fixtures from consuming most of the model context and producing out-of-scope findings.

### Remote and hybrid source acquisition

When a bounty scope names contracts that are absent locally, Argus can build an audit corpus from verified explorer source. It attempts local resolution first, then remote retrieval through explorer APIs and HTML fallbacks. Proxy-backed assets are recursively resolved toward their implementations, and proxy-boilerplate-only results are rejected.

The acquisition mode is intentionally fail-closed for genuine smart-contract assets: if an in-scope asset cannot be resolved to usable source, the system should not present a partial corpus as a complete audit.

### Why this is a strength

Many audit failures begin before analysis: stale scope lists, wrong paths, build directories, or missing proxy implementations. Argus makes these decisions visible and deterministic rather than delegating them entirely to an LLM.

### Remaining limitation

Source scope is not the same thing as deployed-bytecode identity. Unless a separate bytecode comparison has been performed, “present in the scoped source corpus” should be interpreted as evidence of intended deployment scope, not cryptographic proof that the exact code is live.

---

## 2. Reconnaissance classifies the system but does not control reality

Once a file corpus exists, Argus performs an LLM-assisted reconnaissance pass. Recon identifies:

- The chain, language, and framework
- Programs, contracts, and important entry points
- Likely value-bearing components
- Access-control and upgrade patterns
- Candidate invariants
- External integrations
- Recommended specialist hunters
- Surface and evidence classifications
- Priority files within the already-known corpus

Recon is advisory. Every path it returns is checked against the filesystem. Hallucinated files are ignored and logged. Recon can narrow an overly broad corpus, but only within minimum-survivor and floor-ratio guardrails. Files removed from the primary hunt set can remain in the evidence set.

This separation is deliberate: the model can help prioritize code, but it cannot invent the repository or silently replace explicit scope.

---

## 3. Protocol context supplies intent, history, and skeptical checks

Argus maintains protocol profiles that describe more than a project name. A profile can contain:

- A trust model
- Core invariants
- Critical flows and value surfaces
- Historically exploited classes
- Known non-bugs and documented design choices
- Aggressive search areas
- Fix-regression checks
- Research references
- Attack playbooks
- Hunter assignments
- Composite attack hints
- Deployment or eligible-frontier notes

Protocol matching first prefers authoritative identifiers such as a bounty slug. Otherwise, it uses deterministic fingerprints including dependencies, symbols, directories, and test names. If no strong match exists, it falls back to a generic protocol family or an unknown profile.

For low-confidence matches, Argus can synthesize a draft profile from repository metadata and source context. Synthesized context is treated as enrichment, not authoritative truth.

Protocol context serves two opposite purposes:

1. It helps discover vulnerabilities by telling hunters which assumptions and historical failure modes matter.
2. It suppresses noise by identifying documented behavior, previously disclosed exploit classes, and protocol-specific non-bugs.

This is one of Argus’s most useful ideas: historical knowledge is not only a pattern library for finding more issues; it is also evidence for rejecting rediscoveries and invalid claims.

---

## 4. Deterministic context is built before agentic reasoning

Argus extracts a structural fingerprint without an LLM. Depending on the repository, this includes:

- Dependency manifests and framework configuration
- Source symbols and function boundaries
- Entry points and call relationships
- Imports and inheritance
- State reads and writes
- Guards and modifiers
- Tests and build settings
- README and documentation snippets
- Protocol hints
- Arithmetic and semantic markers

This layer is intentionally cheap and recall-oriented. Some of it is regex-based and therefore not equivalent to a compiler-grade semantic analysis. Its role is to provide grounding, cross-check model output, and decide where deeper extraction is worthwhile.

Argus also models state dependencies: which functions write state that other functions read, which calls leave the known scope, and which unresolved dependencies may represent attacker or external-system influence.

### Limitation

The context-expansion subsystem can identify additional related files, but the present pipeline primarily consumes its dependency metadata rather than automatically loading every discovered file into the primary corpus. This means its conceptual multi-ring expansion is stronger as a relationship model than as literal source-set expansion.

---

## 5. The relational graph models cross-contract structure

The relational graph is the main deterministic substrate for composition reasoning. It represents entities such as:

- Contracts and interfaces
- Functions and modifiers
- Storage variables
- Events
- Roles
- State machines

Edges and metadata can describe:

- Internal, external, library, delegate, static, and creation calls
- Inheritance
- Storage reads and writes
- Modifier and role gates
- State transitions
- Bounded reachability
- Attacker-control facts
- Value movement
- Ordered operations inside a function
- Slither/SlithIR-derived semantic operations

Argus attempts a Slither-backed semantic extraction when available and falls back to a Solidity parser when it is not. Partial results can be merged. Call resolution uses contract types, inheritance, interfaces, getter return types, library bindings, and function signatures to resolve more edges than a simple name match.

The graph is augmented with inferred role relationships, standard token methods, state-machine records, and bounded reachability from attacker-accessible entry points.

### Personalized ranking

Argus uses a weighted personalized PageRank-like process to rank graph nodes for each hunter. An access-control hunter and an accounting hunter do not receive the same graph slice. The chain-composition hunter is biased toward externally reachable functions, state writers, value flows, delegate calls, and cross-contract connections.

Historical memory can influence ranking. Locations associated with previously confirmed findings receive a boost, while repeatedly disproved or known-safe locations can be suppressed. The final graph slice is rendered under a per-hunter token budget.

### Graceful degradation

Graph extraction failure does not abort the audit. Hunters receive an explicit “relational context unavailable” instruction and must fall back to direct source reasoning. This is preferable to silently presenting an empty graph as complete ground truth.

---

## 6. The slot graph focuses on storage-mediated attack composition

Argus has a second, more specialized static-analysis pipeline for EVM storage behavior. The slot graph models:

- Storage and transient-storage slots
- Read and write sites
- Function visibility and privilege
- Reentrant and callback relationships
- Attacker-controlled dispatch targets
- Tainted writes
- Cross-function write-to-read pairs
- Cross-tree relationships in multi-project corpora

The underlying idea is that many high-impact vulnerabilities are not recognizable from one line. An attacker writes or influences state in one place, then another function reads that state under different timing, guard, or callback assumptions.

Candidate pairs are ranked using features such as reentrancy, callbacks, external writes, transient storage, delegate calls, attacker-controlled targets, privilege, constructors, and protocol-specific slot hints. Only the highest-ranked hypotheses are sent to the slot-graph hunter, which judges them in a constrained format.

The loader is defensive about its environment. It checks Slither compatibility, compiler availability, exact file scope, cache identity, and framework subtrees. Failures are returned as structured unavailability rather than crashing the entire audit.

---

## 7. Deterministic detectors produce leads, not verdicts

Several static detectors operate on the relational or slot graph. Examples include:

### Guard asymmetry

If two attacker-reachable paths reach the same sensitive sink, but one has a strict subset of the other’s guards, the weaker path becomes a lead. The guarded sibling is evidence that the missing guard may matter.

### Value-movement guard asymmetry

This applies similar reasoning to transfers, minting, burning, deposits, withdrawals, redemptions, native sends, and other value movement.

### Liability omission

A valuation function that combines asset-like state but omits a correlated liability-like state variable can become an accounting lead.

### State-machine transition asymmetry

Argus looks for inconsistent protection around transitions of shared state-machine variables.

### Signature replay

Signature-verification and nonce/domain relationships are examined for missing replay boundaries.

### Oracle and settlement coupling

Oracle-reading functions are related to settlement or value-changing paths to identify potentially unsafe price-to-action sequences.

### Callback/value temporal composition

Functions that write state, call externally, and then perform further state or value operations are surfaced for callback and ordering review.

### Approval drain

Public functions that dispatch to attacker-controlled parameter targets without an adequate privilege gate are examined as possible approval- or custody-drain surfaces.

These detectors intentionally emit leads with proof obligations. Their output says “this relationship deserves focused review,” not “this is definitely exploitable.”

---

## 8. Invariants connect discovery to executable verification

Argus normalizes several sources of security intent into invariant targets:

- Protocol-profile invariants
- Generic protocol-family invariants
- Recon-derived invariants
- Semantic hypotheses
- Historical fix-regression checks
- High-value deterministic or hunter-generated leads

An invariant target can include:

- The property that should always hold
- Relevant assets and accounting variables
- Entry points
- Signals that would demonstrate a break
- The expected probe type
- A generic predicate recipe
- Concrete proof obligations

Candidates are linked to invariants using location and text overlap. This allows uncertain discovery output to become explicit verification work rather than remaining as prose.

The probe planner looks for existing Foundry, Hardhat, Anchor, Cargo, or other test harnesses. If an appropriate executable test already exists, it can be run. Otherwise, Argus produces non-executable test recipes or generated blueprints that explain what setup and assertions are still required.

This creates an important bridge between “the model suspects an issue” and “here is the exact property and experiment needed to resolve it.”

---

## 9. Multi-agent hunting is progressive rather than one-shot

Argus uses specialist hunters rather than a single general prompt. Depending on chain and surface, these can cover areas such as:

- Access control
- Reentrancy
- Accounting invariants
- Precision and boundary behavior
- Token integration behavior
- Flash-loan-assisted attacks
- Oracle manipulation
- Proxy and upgrade safety
- Solana account and CPI security
- Soroban authentication, storage, and unsafe operations
- Adversarial profit-first composition
- Cross-contract chain construction
- Slot-graph hypothesis review

Files are selected per hunter and grouped by call/state connectivity before batching. This helps related contracts stay together while keeping prompts under practical context limits.

### Targeted discovery comes first

Deterministic leads are converted into bounded micro-audits. Each task includes small source slices, the exact hypothesis, proof obligations, related files, and explicit conditions that would kill the hypothesis. This focuses model effort on concrete structural questions before broad hunting begins.

### Progressive rounds

Pattern hunters run in sequential rounds, with calls inside a round executed concurrently:

- Round 1 performs a fresh sweep.
- Round 2 receives accumulated findings, candidates, and rejections and is instructed to deepen or refute them.
- Round 3 runs with higher effort and stronger composition instructions.

Empty successful batches can be skipped later, while failed or malformed calls are not mistaken for clean results.

### Meta-hunter waves

After pattern hunting, the slot-graph hunter runs first. Its surviving candidates become composition seeds for chain and adversarial hunters. Meta-hunters may run even when pattern hunters found nothing, provided a nonempty relational graph exists; the graph itself is considered useful evidence.

### Structured output handling

Hunter responses are expected as structured JSON containing findings and candidates. Output is repaired, normalized, and schema-validated. Truncation, refusals, malformed records, and parse failures are recorded as output issues rather than silently interpreted as “no vulnerabilities.”

---

## 10. Findings, candidates, and leads are different things

Argus does not force every useful observation into a binary bug/no-bug result.

### Finding

A finding is a claim strong enough to enter falsification. It includes a concrete location, description, broken assumption, exploit scenario, prerequisites, remediation, provenance, and—when available—a structured attacker path and economic model.

### Candidate

A candidate is a durable but unconfirmed attack hypothesis. It can record:

- Lifecycle state such as unproven, needs context, needs PoC, or falsified
- Severity guess and rationale
- Root cause and invariant
- Actor and controlled variables
- Impacted asset
- Evidence and blocker
- Falsification condition
- Next probe
- Runtime dependency
- Duplicate risk
- Hunter, round, and batch provenance

### Lead

A lead is a normalized discovery work item built from candidates and deterministic detectors. Leads are scored for severity, proof shape, impact, path quality, novelty, and probe readiness. High-value leads can become invariant targets even if they never become findings.

This three-level model is a major strength. Security research often produces valuable uncertainty: a plausible cross-contract path may depend on live token behavior, an unobserved keeper, or a fork test that has not yet been built. Argus retains that work rather than either exaggerating it into a finding or losing it.

### Candidate promotion

A candidate can be promoted into the finding lane when it has a real implementation location, meaningful severity, an invariant signal, a sufficiently concrete attack shape, usable source evidence, and a substantial next probe. Known risks, authoritative non-bugs, mock-only behavior, and source-not-read admissions are blocked from promotion.

---

## 11. Falsification is the center of reportability

Every finding passes through a layered falsification pipeline. The order matters:

1. Determine where the cited code appears to live relative to scope.
2. Check basic static evidence quality.
3. Validate graph citations made by graph-driven hunters.
4. Read the cited source and test claim-specific safe conditions.
5. Apply categorical bounty exclusions.
6. Check historical exploit rediscovery.
7. Apply typed and prose non-bug rules.
8. Consider deployment-specific disproof conditions.
9. Ask a dedicated validator to attack the claim.
10. Enforce proof-level requirements.
11. Map the result into deployment and reportability status.

### Static evidence gates

These reject or warn on issues such as:

- Nonexistent files
- Invalid line ranges
- Missing or trivial snippets
- Placeholder or hedged claims
- Medium-or-higher findings with no plausible path
- Invented graph-node citations
- Claims that admit the source was not read
- Claims contradicted by guards in the cited source window

### Protocol and bounty gates

Historical exploit classes are preserved as rediscoveries rather than reported as novel bugs. Strong typed non-bug rules can terminally exclude a claim. Fuzzy prose matches are generally treated as annotations or reasons for more context, because phrase similarity alone should not hide a real vulnerability.

### Validator outcomes

The validator can classify a finding as confirmed, triage, needs context, needs PoC, false positive, design decision, inconclusive, or malformed. Provider errors and parse errors remain separate states so infrastructure failure is not confused with security evidence.

### Proof levels

Argus distinguishes:

- No proof
- Path hint
- Static support
- Executable proof
- Fork proof
- Invariant proof
- Deterministic proof

A language model’s “confirmed” verdict begins as static support. Confirmation is supposed to require a stronger proof class. Findings that survive reasoning but lack that proof remain in triage, needs-context, or needs-PoC states.

---

## 12. Deployment status is orthogonal to proof status

A real bug may exist only in local unreleased code. Conversely, a weak claim may cite a deployed source file. Argus therefore tracks deployment status separately from falsification status:

- `deployed`: the file is in the loaded deployment-oriented scope
- `local-only`: the file exists locally but outside the loaded scope
- `both`: evidence exists in both categories
- `unknown`: the relationship could not be established

Local-only surviving findings can become pre-deployment regressions rather than being discarded.

This distinction is valuable, but its current implementation is only a source-corpus proxy. It should not be read as proof of byte-for-byte equivalence with live contracts.

---

## 13. Optional PoC generation

For supported EVM findings, Argus can scaffold a Foundry project, ask a model to construct a test, sanitize the output, compile it, repair compilation errors, execute it, and retry once using execution-trace feedback.

PoC results are appended to the finding’s falsification history. Failures attributed to reasoning or an invariant can demote a finding, while infrastructure failures such as missing Foundry, syntax problems, timeouts, or harness setup are treated differently.

### Current weakness

PoC generation is one of the least mature trust boundaries:

- It currently starts from already-confirmed findings, so it does not naturally promote `needs-poc` findings into confirmation.
- A generic generated test can exit successfully without containing a sufficiently strong assertion of exploit impact.
- Incomplete synthesized paths may produce skipped or reasoning-classified results whose meaning is ambiguous.

PoC output should therefore be inspected as code and evidence, not trusted solely because the test command returned success.

---

## 14. Human feedback, circuit breaking, and memory

After an audit, findings can receive human verdicts such as:

- True positive
- True but known
- False positive
- Not applicable
- Submitted
- Accepted
- Rejected
- Pending

Verdicts are used to calculate false-positive and acceptance statistics. They also feed two learning mechanisms.

### Circuit breaker

If a finding type accumulates enough reviewed examples and demonstrates a persistently high false-positive rate, Argus can demote that class. The thresholds are deliberately conservative and require a meaningful sample size. A bounty rejection is not automatically treated as a technical false positive.

### Audit memory

Historical reports are normalized into reusable lessons, finding records, hunter statistics, attack patterns, probe recipes, runtime assumptions, and unresolved smells.

Future audits retrieve relevant memory by protocol identity, protocol family, surfaces, attack class, keywords, severity, and verdict quality. Memory can influence prompts, hunter routing, severity caps, meta-hunter usage, and graph ranking.

This is not model fine-tuning. It is explicit retrieval and policy adjustment, which makes the influence of historical experience easier to inspect and reverse.

---

## 15. Providers and execution modes


Argus has a provider abstraction capable of supporting several model transports:

- Claude Agent SDK/OAuth
- Direct Anthropic Messages API
- OpenAI Responses, with controlled Chat fallback
- Local Codex execution

Provider selection can vary by role, allowing recon, hunters, validators, and PoC generation to use different models or transports.

The providers do not behave identically:

- Agent SDK mode can expose native repository tools and streaming progress.
- Direct Anthropic mode runs a client-managed tool loop and supports explicit prompt caching.
- OpenAI mode prefers structured Responses output and refuses unsafe schema-less recovery.
- Codex mode can use native read-only repository inspection or schema-constrained subprocess output.

Timeouts, retries, thinking effort, tool semantics, prompt caching, and structured-output behavior vary by provider. This abstraction increases flexibility, but it also increases the number of operational paths that need testing.

### Current routing weakness

The CLI’s default `auto` setting does not currently exercise the full provider router as its name suggests; it falls back to the legacy Anthropic-oriented path unless routing is explicitly enabled. Explicit provider selections work more predictably than the default auto mode.

---

## 16. Reports, traces, and metrics

An audit can produce:

- A human-readable Markdown report
- A complete JSON report
- A structured trace
- Metrics
- Invariant-probe coverage
- PoC results
- A candidate and lead ledger
- A registered artifact record
- Updated memory and target blackboard state

The report does not present every surviving item as equivalent. It separates confirmed findings, triage items, needs-context items, needs-PoC items, pre-deployment regressions, validator failures, disproved claims, excluded findings, audit rediscoveries, and candidates.

Trace spans capture the audit hierarchy, model calls, token and cost usage, hunter output, findings, and falsification work. Raw model output is preserved for diagnosis, subject to configurable truncation.

This observability is a substantial advantage over opaque agent loops. It allows an operator to ask:

- Which hunter generated this claim?
- What source and graph context did it receive?
- Was the model output malformed or truncated?
- Which gate changed the status?
- What did the validator say?
- Was an invariant probe actually executed?
- How much did the call cost?

### Current observability gaps

Preflight execution and PoC generation are not represented as richly in the trace as hunter and falsifier activity. Some aggregate metric names also combine categories that deserve separate labels.

---

## Argus’s strongest qualities

### 1. It does not make the LLM the source of filesystem truth

Scope, path existence, source loading, artifact exclusion, and many structural facts are determined outside the model.

### 2. It treats uncertainty as durable work

The candidate and lead lanes preserve incomplete attack paths, blockers, runtime dependencies, and next probes without pretending they are findings.

### 3. It combines local and compositional analysis

Specialist prompts inspect concrete source, while relational and slot graphs expose cross-function and cross-contract relationships.

### 4. It uses diversity and progressive re-reading

Multiple hunters, escalating rounds, targeted microtasks, and meta-hunters reduce dependence on one prompt or one initial line of reasoning.

### 5. It has an explicit falsification philosophy

Findings are challenged by deterministic gates, protocol rules, historical context, source reading, a skeptical validator, and proof-level requirements.

### 6. It distinguishes proof from deployment and policy

A claim can be technically plausible but unproven, real but local-only, known, out of bounty scope, or blocked by missing runtime context. Those are represented separately.

### 7. It degrades gracefully

Missing Slither, incomplete graphs, unavailable harnesses, provider errors, and malformed output generally produce typed limitations rather than fabricated certainty.

### 8. It is inspectable

Structured output, traces, cost data, candidates, attempts, proof obligations, and human verdicts make the audit process easier to review.

### 9. It can improve without opaque retraining

Reports and verdicts influence retrieval, policies, graph ranking, and circuit breaking through explicit data flows.

### 10. It is designed around real audit failure modes

The architecture directly addresses monorepo scope explosion, generated artifacts, proxy source acquisition, output truncation, hallucinated paths, duplicated findings, historical rediscovery, and unexecuted proof obligations.

---

## Argus’s main weaknesses and open problems

### 1. The system is complex

Argus has many layers, status transitions, environment controls, model transports, and fallback paths. Complexity can improve coverage, but it also creates wiring risk and makes end-to-end behavior harder to reason about than individual modules.

### 2. Some architecture documentation has drifted from implementation

Earlier descriptions emphasize MCP-based finding submission and separate perspective modules. The live pipeline uses typed hunter configurations, direct structured JSON, targeted discovery, two graph systems, lead queues, and report-backed memory.

### 3. Some implemented analysis is not wired into production

A substantial deterministic post-filter exists but is not currently invoked by the main audit pipeline. Code presence should not be confused with active runtime behavior.

### 4. Context expansion is incomplete as corpus expansion

Related files can be discovered without being incorporated into the primary loaded set. Hunters may still receive relationship metadata, but not necessarily every useful source body.

### 5. Static detectors remain heuristic

Regex extraction, graph inference, lexical ledger classification, and token-overlap relevance are useful for recall but can be path-insensitive or semantically coarse.

### 6. Confirmation is currently narrow

The proof-first design correctly refuses to equate model confidence with exploit proof, but executable/fork/deterministic proof is not yet produced broadly. Confirmation can depend heavily on available failing invariant probes.

### 7. Probe relevance needs stronger semantic binding

A loosely related failing probe can be over-associated with a finding if the overlap is primarily lexical. Generic failures should not confirm a specific exploit without stronger location, invariant, and path linkage.

### 8. PoC success is not automatically exploit success

Generated tests require human inspection. Compilation and a zero exit status do not prove meaningful value extraction or invariant violation unless the test asserts them.

### 9. Deployment labels can overstate certainty

Loaded scoped source is a deployment proxy, not bytecode equivalence. Report language should preserve that distinction.

### 10. Promoted candidates can remain duplicated in the candidate lane

The system can represent a promoted hypothesis both as a finding and as an “unconfirmed” candidate unless the lifecycle is reconciled.

### 11. Persistence is not fully transactional

Reports, JSON, traces, metrics, registries, and verdict stores are written through several operations. Concurrent runs, malformed state, or a late write failure can leave partial output or lost registry updates.

### 12. Provider behavior is not perfectly uniform

Tool loops, caching, schema handling, timeouts, retries, cost reporting, and native repository inspection vary across transports. A feature working under one provider does not guarantee identical behavior under another.

### 13. Memory can amplify mistakes

Historical retrieval and policy are valuable only if verdicts and reports are trustworthy. Incorrect verdicts, protocol misidentification, or stale findings can bias prompts and graph ranking. Conservative thresholds reduce but do not eliminate this risk.

### 14. It still cannot supply missing real-world facts

Live governance state, token blacklists, oracle configuration, keeper behavior, bridge relayers, deployed implementations, privileged-role holders, and off-chain assumptions may be necessary to resolve a finding. Argus can identify these dependencies, but it cannot infer them reliably from absent evidence.

---

## How to interpret an Argus audit responsibly

An Argus result should not be reduced to the number at the top of the report.

A responsible reviewer should ask:

1. Was the intended scope completely acquired?
2. Does scoped source correspond to deployed code?
3. Which static extractors succeeded or degraded?
4. Did important hunters complete, truncate, refuse, or error?
5. Is a finding backed by static support, executable proof, fork proof, or only a model verdict?
6. Were probes relevant to the exact finding or merely to the same broad topic?
7. Does the PoC contain a meaningful exploit assertion?
8. Is the issue novel, known, out of scope, or a pre-deployment regression?
9. What runtime assumptions remain unresolved?
10. Which candidates are concrete enough to deserve a human follow-up even though they are not reportable?

The candidate and lead sections may be as useful to an auditor as the confirmed section. They represent the pipeline’s unresolved research frontier.

---

## What Argus is not

Argus is not:

- A formal verifier
- A guarantee that a contract is safe
- A replacement for manual protocol modeling
- A guarantee of deployed-bytecode equivalence
- A fully autonomous bounty-submission system
- A source of authoritative business or governance assumptions
- Proof that a generated PoC is meaningful merely because it compiles
- A deterministic scanner whose result is identical across every model and provider

It is a system for organizing, broadening, challenging, and preserving machine-assisted security reasoning.

---

## Where Argus is most useful

Argus is especially well suited to:

- Large smart-contract repositories where scope and context management are difficult
- Protocols whose vulnerabilities emerge across contracts or accounting domains
- Repeated audits where historical verdicts and regression checks are valuable
- Early-stage review where pre-deployment regressions matter
- Bug-bounty research where known issues and submission scope must be tracked separately
- Audit teams that want machine-readable candidates, proof obligations, traces, and metrics
- Experiments comparing models, hunters, prompts, and verification gates

It is less effective when:

- Only bytecode is available and source reconstruction is poor
- The exploit depends primarily on unavailable off-chain behavior
- The protocol cannot be built and no meaningful static relationship can be extracted
- The scope is ambiguous or incomplete
- The operator treats model output as proof without reviewing evidence

---

## Current maturity

Argus should be viewed as an ambitious, actively evolving audit platform rather than a finished security oracle. Its architecture contains several strong ideas: deterministic scope control, dual graph analysis, progressive specialist hunting, durable uncertainty, proof-oriented falsification, human feedback, and explicit observability.

Its largest challenges are now less about adding another vulnerability prompt and more about tightening the connections between discovery and proof:

- Load the full context expansion safely.
- Bind probes to findings semantically, not only lexically.
- Let executable PoCs promote unresolved findings.
- Require meaningful exploit assertions in generated tests.
- Verify scoped source against deployed bytecode.
- Reconcile promoted-candidate lifecycle state.
- Make persistence transactional and concurrent-safe.
- Align provider auto-routing and behavior.
- Remove or wire dormant analysis paths.
- Keep architecture documentation synchronized with runtime truth.

Those are healthy problems for this kind of system to have. They indicate that the central question is no longer merely whether an LLM can generate plausible security findings, but whether a complete pipeline can manage evidence, uncertainty, provenance, and proof with enough discipline to support real auditors.

---

## Summary

Argus is a hybrid smart-contract audit pipeline that combines deterministic analysis and agentic reasoning while trying to preserve a strict distinction between suspicion and proof.

Its core strengths are breadth, compositional analysis, scope discipline, progressive specialist review, durable candidate tracking, falsification, observability, and memory. Its core weaknesses are system complexity, incomplete proof automation, heuristic relationship binding, uneven provider behavior, PoC trust limitations, deployment ambiguity, and several wiring and persistence gaps.

The right way to use Argus is as a tireless research partner: let it map the system, enumerate attack surfaces, connect distant state transitions, challenge its own hypotheses, construct proof work, and remember prior audits—but require human judgment at the points where protocol intent, live state, exploitability, and reportability become decisive.
