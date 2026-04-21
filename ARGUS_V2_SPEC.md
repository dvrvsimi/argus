# Argus V2 Architecture Specification

## Build Order & Rationale

Each phase is measurable against the one before it. Nothing ships without a way to tell if it's better.

```
Phase 1: Tracing    → Can see what's happening
Phase 2: Feedback   → Can measure what's working
Phase 3: Verify     → Execution-based falsification (measurable via Phase 2)
Phase 4: Reasoning  → Hypothesis chains on findings (measurable via Phase 2)
Phase 5: Diversity  → Multi-agent coordinator (measurable via Phase 2 baseline)
Phase 6: Breaker    → Demote failing rules (requires Phase 2 verdict data)
Phase 7: Memory     → Extract patterns from ground truth (requires Phase 2 accumulation)
```

## Engine: Claude Agent SDK

Authentication: OAuth via `claude login` (Max subscription). No API key required.

Each audit phase becomes a `query()` call:

```typescript
import { query } from '@anthropic-ai/claude-agent-sdk';

for await (const message of query({
  prompt: phasePrompt,
  options: {
    model: 'claude-sonnet-4-20250514',
    systemPrompt: hunterSystemPrompt,
    tools: [],                          // no built-in tools
    mcpServers: { argus: findingServer }, // custom tools via MCP
    allowedTools: ['mcp__argus__report_finding'],
    permissionMode: 'bypassPermissions',
    allowDangerouslySkipPermissions: true,
    maxTurns: 1,                        // single response, no autonomous loop
    persistSession: false,
  }
})) {
  // extract response
}
```

### What the SDK gives us

- Max subscription auth (no API credits needed)
- Built-in rate limiting and retry handling (replaces all 3 `withRetry()` implementations)
- MCP tool framework (replaces raw JSON Schema tool definitions)
- Model selection per call
- Cost tracking per query (`total_cost_usd` on ResultMessage)

### What the SDK does NOT give us (product infrastructure we build ourselves)

- Finding storage + verdict database
- Evaluation harness with OOD splits
- Metrics pipeline (FP rate, recall, precision over time)
- Hypothesis traceability
- Bug bounty platform integration

---

## V1 → V2 Migration Strategy

### Kept as-is (moved to src/v1/ for reference, not imported)

| Module | Reason |
|--------|--------|
| `semantic-graph.ts` (101K) | Static rules trap — 3 hardcoded semantics with regex. BenchVul: 0.703 ID → 0.493 OOD. |
| `post-filter.ts` (24K) | ~20 static safe_when rules. Same benchmaxxing risk. |
| `scope-filter.ts` (4.8K) | Proc-macro/test exclusion — useful but chain-specific, rewrite for generality. |

### Kept and adapted (imported into v2)

| Module | Adaptation |
|--------|------------|
| `types/index.ts` | Extend `Finding` with verdict, reasoning, trace_id fields |
| `knowledge/exploits/` | Keep exploit DB (688+ incidents). Passive reference, not detection rules |
| `knowledge/protocols/` | Keep as optional context, not required. Must work without profiles |
| `prompts/` | Rewrite for falsification framing (Round 3 adversarial validation) |
| `poc/poc-generator.ts` | Keep compiler-in-the-loop. Add execution requirement from verification agent pattern |
| `poc/sanitizer.ts` | Keep as-is |
| `poc/templates.ts` | Keep as-is |
| `context/deterministic.ts` | Keep — grep-based, no API calls, structural fingerprinting |
| `context/protocol-context.ts` | Keep — optional enrichment, not dependency |
| `context/context-expander.ts` | Keep — state dependency resolution |
| `context/hunter-preamble.ts` | Rewrite preamble builders for v2 phase structure |

### New modules (v2)

| Module | Phase | Purpose |
|--------|-------|---------|
| `src/trace/tracer.ts` | 1 | Structured JSON span logging |
| `src/trace/spans.ts` | 1 | Span type definitions and hierarchy |
| `src/feedback/verdicts.ts` | 2 | Verdict collection and storage |
| `src/feedback/store.ts` | 2 | JSON-file verdict database |
| `src/verify/falsifier.ts` | 3 | Execution-based finding falsification |
| `src/reasoning/chains.ts` | 4 | Hypothesis generation/rejection logging |
| `src/agents/coordinator.ts` | 5 | Multi-agent orchestration with diverse perspectives |
| `src/agents/perspectives.ts` | 5 | Hunter perspective definitions |
| `src/breaker/rules.ts` | 6 | Circuit breaker on finding types |
| `src/memory/extractor.ts` | 7 | Ground-truth pattern extraction |
| `src/engine/sdk-client.ts` | — | Agent SDK wrapper for query() calls |
| `src/engine/tools.ts` | — | MCP tool definitions (report_finding via Zod) |
| `src/metrics/tracker.ts` | — | Per-audit metrics collection |

---

## Phase 1: Tracing Infrastructure

**Research backing:** [OpenTelemetry AI Agent Observability (2025)](https://opentelemetry.io/blog/2025/ai-agent-observability/) — GenAI semantic conventions for LLM calls, tool invocations, reasoning steps. [Red Hat agentic tracing (2026)](https://developers.redhat.com/articles/2026/04/06/distributed-tracing-agentic-workflows-opentelemetry) — "each tool call, LLM invocation, and retrieval step becomes a child span."

**Why first:** hrkrshnn: "if your team cannot explain why a bug was found or why it wasn't found, you're not going to make it." Without tracing, every subsequent phase is a black box.

### Implementation

Lightweight structured JSON logs, not full OTel. Same data model (spans with parent-child), no external backend dependency.

```typescript
// src/trace/spans.ts
export type SpanType =
  | 'audit'           // root span for entire audit
  | 'phase'           // recon | hunt | validate | poc
  | 'agent_call'      // single query() invocation
  | 'hypothesis'      // vulnerability hypothesis lifecycle
  | 'finding'         // reported finding lifecycle
  | 'verdict'         // human verdict (Phase 2)
  | 'falsification';  // falsification attempt (Phase 3)

export interface Span {
  id: string;           // uuid
  parent_id: string | null;
  type: SpanType;
  name: string;         // human-readable label
  start_ms: number;
  end_ms: number | null;
  attributes: Record<string, unknown>;  // type-specific data
  children: string[];   // child span IDs
}

// src/trace/tracer.ts
export class Tracer {
  private spans: Map<string, Span> = new Map();

  startSpan(type: SpanType, name: string, parentId?: string): string;
  endSpan(id: string, attributes?: Record<string, unknown>): void;
  getSpan(id: string): Span | undefined;

  // Write all spans to audit trace file
  flush(outputPath: string): Promise<void>;
}
```

Every audit produces a `.trace.json` alongside the report. Spans are nested:

```
audit (root)
├── phase:recon
│   └── agent_call:recon_query
├── phase:hunt
│   ├── agent_call:hunter_auth_perspective
│   │   ├── hypothesis:HASH-001 (generated)
│   │   └── finding:HASH-001 (reported via tool)
│   ├── agent_call:hunter_value_perspective
│   │   └── hypothesis:FL-001 (generated, rejected: no concrete values)
│   └── agent_call:hunter_adversarial_perspective
├── phase:validate
│   ├── agent_call:validator_run_1
│   │   └── finding:HASH-001 → verdict:confirmed
│   └── agent_call:validator_run_2
│       └── finding:HASH-001 → verdict:confirmed
├── phase:falsify (Phase 3)
│   └── falsification:HASH-001 → result:survived
└── phase:poc
    └── agent_call:poc_HASH-001 → result:compiled,executed,passed
```

### Acceptance criteria

- Every `query()` call produces a span with: model, token usage, cost, duration
- Every hypothesis has a span showing: source, evidence for, evidence against, outcome
- Every finding has a span linking: hypothesis → finding → validation → verdict
- Trace file is human-readable JSON, parseable for metrics extraction

---

## Phase 2: Feedback Collection (Verdict System)

**Research backing:** [Datadog SAST FP filtering](https://www.datadoghq.com/blog/using-llms-to-filter-out-false-positives/) — engineers confirm/correct classifications, feedback refines performance over time. [HITL Explainable AI for IDS (2025)](https://www.researchgate.net/publication/396737703) — human-in-the-loop reduces false positives. hrkrshnn: "have ways to give real human feedback on outputs. We would instantly know if a change in the recipe was good or bad."

**Why second:** Without verdicts, every subsequent phase is unmeasurable. The coordinator (Phase 5) would be the benchmaxxing trap — impressive architecture with no signal on whether it catches more bugs.

### Implementation

```typescript
// src/feedback/verdicts.ts
export type VerdictStatus =
  | 'true_positive'       // finding was real and exploitable
  | 'true_but_known'      // real but already known/documented
  | 'false_positive'      // not actually exploitable
  | 'not_applicable'      // valid finding but out of scope
  | 'submitted'           // submitted to bug bounty
  | 'accepted'            // bounty accepted
  | 'rejected'            // bounty rejected (with reason)
  | 'pending';            // not yet reviewed

export interface Verdict {
  finding_id: string;       // links to finding in report
  audit_id: string;         // which audit produced this
  trace_id: string;         // links to span in trace (Phase 1)
  status: VerdictStatus;
  reason?: string;          // why this verdict (free text)
  timestamp: string;        // ISO 8601
  protocol?: string;        // protocol name for cross-audit tracking
  finding_type?: string;    // vulnerability type for pattern tracking
  bounty_amount?: number;   // if accepted, how much
}

// src/feedback/store.ts
export class VerdictStore {
  private storePath: string;  // e.g., ~/.argus/verdicts.json

  addVerdict(verdict: Verdict): Promise<void>;
  getVerdicts(filter?: { audit_id?: string; status?: VerdictStatus; finding_type?: string }): Promise<Verdict[]>;
  getStats(): Promise<VerdictStats>;  // FP rate, acceptance rate, by type
  export(format: 'json' | 'csv'): Promise<string>;
}

export interface VerdictStats {
  total: number;
  by_status: Record<VerdictStatus, number>;
  by_type: Record<string, { total: number; true_positive: number; false_positive: number }>;
  fp_rate: number;          // false_positive / (true_positive + false_positive)
  acceptance_rate: number;  // accepted / submitted
}
```

### CLI integration

```bash
# After audit, review findings interactively
argus verdict reports/stargate-report.json

# Bulk mark
argus verdict reports/stargate-report.json --finding HASH-001 --status false_positive --reason "mitigated by snapshot mechanism"

# View cumulative stats
argus stats
# Output: FP rate: 34%, acceptance rate: 12%, top FP type: flash-loan-governance (78% FP)
```

### Acceptance criteria

- Every finding in every report can receive a verdict
- Verdicts persist across sessions in `~/.argus/verdicts.json`
- `argus stats` shows FP rate, acceptance rate, breakdown by vulnerability type
- Before/after comparison possible: "FP rate was 45% before Phase 3, now 28%"

---

## Phase 3: Verification Agent (Execution-Based Falsification)

**Research backing:** [GPTScan (ICSE 2024)](https://dl.acm.org/doi/10.1145/3597503.3639117) — static confirmation of LLM-proposed hypotheses eliminates 2/3 of false positives, achieving 90%+ precision. [ReX (ASE 2023)](https://arxiv.org/abs/2307.01128) — 92% exploit success with template-based harnesses. Claude Code verification agent pattern: "reading is not verification. Run it."

**Why third:** Falsification is the highest-leverage FP reduction mechanism (GPTScan: 66% reduction). Measurable against Phase 2 verdicts — if FP rate drops after enabling falsification, it's working.

### Implementation

After the validator confirms a finding, the falsifier tries to DISPROVE it:

```typescript
// src/verify/falsifier.ts
export interface FalsificationResult {
  finding_id: string;
  trace_id: string;
  survived: boolean;            // true = could not disprove, finding stands
  attempts: FalsificationAttempt[];
}

export interface FalsificationAttempt {
  method: 'poc_execution' | 'invariant_check' | 'access_control_trace' | 'value_bound_analysis';
  description: string;          // what was tried
  result: 'disproved' | 'inconclusive' | 'confirmed';
  evidence: string;             // concrete output, not LLM opinion
  execution_output?: string;    // actual command output if applicable
}
```

The falsifier is a separate `query()` call with a system prompt adapted from the Claude Code verification agent:

```
Your job is not to confirm this finding — it's to try to DISPROVE it.

You are given a finding that passed validation. Your task:
1. Search for mitigating controls (access modifiers, guards, checks)
2. Trace the actual execution path with concrete values
3. If PoC exists, verify it actually demonstrates the claimed impact
4. Look for reasons this is NOT exploitable

CRITICAL: You must run at least one concrete check. Do not write
"this looks correct." If you catch yourself writing an explanation
instead of citing code evidence, stop. Cite the code.

A finding SURVIVES falsification only if you cannot find evidence
against it after exhausting these checks.
```

### Key difference from v1 validator

V1 validator asks: "Is this finding valid?" (confirmation bias)
V2 falsifier asks: "Can I prove this is NOT exploitable?" (falsification)

The framing change is the mechanism GPTScan validated — same underlying capability, structurally different prompt that reduces FP by ~66%.

### Acceptance criteria

- Every confirmed finding goes through falsification before final report
- Each falsification attempt produces concrete evidence (code references, execution output)
- FP rate (measured via Phase 2 verdicts) decreases after enabling falsification
- Trace (Phase 1) shows full falsification chain: finding → attempt → evidence → outcome

---

## Phase 4: Reasoning Chains

**Research backing:** [VulAgent (2025)](https://arxiv.org/abs/2509.11523) — "vulnerability hypotheses structured with explicit triggering conditions and execution paths" improved accuracy 6.6%, reduced FP 36%. Classifier reasoning pattern from Claude Code: `{ decision, reason }`.

**Why fourth:** Findings with reasoning chains are debuggable. When a verdict comes back "false_positive," the reasoning chain tells you WHY the hunter was fooled — which informs future prompt improvements.

### Implementation

Extend the `Finding` type:

```typescript
// Added to types/index.ts
export interface ReasoningChain {
  hypothesis: {
    source: 'semantic_graph' | 'hunter_discovery' | 'cross_reference' | 'protocol_context';
    trigger: string;           // what triggered this hypothesis
    initial_confidence: string; // 'high' | 'medium' | 'low' — qualitative, not numeric
  };
  evidence_for: string[];      // concrete code references supporting the finding
  evidence_against: string[];  // concrete code references that could disprove it
  resolution: 'reported' | 'rejected_by_hunter' | 'rejected_by_falsifier';
  resolution_reason: string;   // why it was reported or rejected
}
```

No numeric confidence scores. LLMs are poorly calibrated on confidence ([Kadavath et al., 2022](https://arxiv.org/abs/2207.05221)). Qualitative labels ('high'/'medium'/'low') with explicit evidence are more useful until calibrated against ground truth.

### Acceptance criteria

- Every finding includes a reasoning chain
- Every rejected hypothesis is logged with rejection reason in the trace
- Can query: "show me all hypotheses that were rejected and later turned out to be real" (requires Phase 2 verdicts)

---

## Phase 5: Multi-Agent Coordinator (Diverse Perspectives)

**Research backing:** [MultiVer (2026)](https://arxiv.org/abs/2602.17875) — 4-agent ensemble achieves 82.7% recall, +17pp over single agent. Mathematically proves diverse agents find more bugs via submodularity of mutual information. [VulAgent (2025)](https://arxiv.org/abs/2509.11523) — hypothesis validation multi-agent reduces FP 36%. [z0r0zzz 21-scan data](https://x.com/z0r0zzz/status/2031755989968642511) — Pashov's "4 vector scanners + 1 adversarial reasoner" found 2 novel findings platforms missed.

**Why fifth (not first):** Building this before feedback (Phase 2) means you can't measure whether diverse agents actually find more bugs than a single agent. With verdict data, you can A/B test: "single hunter FP rate: 45%, diverse coordinator FP rate: 28%, novel finding rate: +3 per audit."

### Implementation

Replace v1's "3 runs of same hunter" with diverse perspectives:

```typescript
// src/agents/perspectives.ts
export interface HunterPerspective {
  name: string;
  systemPrompt: string;
  model: string;
  focus: string;           // what this perspective prioritizes
}

// Based on MultiVer's diversity principle + z0r0zzz's category structure
export const PERSPECTIVES: HunterPerspective[] = [
  {
    name: 'systematic',
    focus: 'Methodical vulnerability category sweep (access control, reentrancy, oracle, etc.)',
    model: MODELS.hunter,
    systemPrompt: '...'  // Round 1 from z0r0zzz methodology
  },
  {
    name: 'economic',
    focus: 'Economic & cross-function interaction analysis (MEV, flash loans, composability)',
    model: MODELS.hunter,
    systemPrompt: '...'  // Round 2 from z0r0zzz methodology
  },
  {
    name: 'adversarial',
    focus: 'Attacker reasoning — multi-step chains, protocol composition, edge cases',
    model: MODELS.hunter_adversarial,  // Opus
    systemPrompt: '...'  // Adversarial hunter prompt
  },
  {
    name: 'invariant',
    focus: 'Protocol invariant violations — state machine correctness, accounting, rounding',
    model: MODELS.hunter,
    systemPrompt: '...'  // Focus on mathematical properties and state transitions
  },
];
```

Coordinator runs all perspectives, deduplicates by location+type, and passes union to falsification:

```typescript
// src/agents/coordinator.ts
export async function runCoordinator(
  code: string,
  context: AuditContext,
  tracer: Tracer,
): Promise<Finding[]> {
  const allFindings: Finding[] = [];

  // Run perspectives — can be parallelized if rate limits allow
  for (const perspective of PERSPECTIVES) {
    const spanId = tracer.startSpan('agent_call', `hunter_${perspective.name}`);
    const findings = await runPerspective(perspective, code, context);
    tracer.endSpan(spanId, { findings_count: findings.length, model: perspective.model });
    allFindings.push(...findings);
  }

  // Deduplicate by location + type (same file+function+vuln type = same finding)
  const deduped = deduplicateFindings(allFindings);

  // Each finding gets falsification (Phase 3)
  const falsified = await falsifyAll(deduped, code, tracer);

  return falsified.filter(f => f.survived);
}
```

### Key difference from v1

V1: 5 hunter classes × 3 identical runs = 15 calls, same prompt repeated
V2: 4 diverse perspectives × 1 run each = 4 calls, different prompts

Fewer calls, more diverse signal. MultiVer proved the value is in perspective diversity, not repetition count.

### Acceptance criteria

- Each perspective finds different things (measurable: unique finding count per perspective)
- Union recall >= any single perspective's recall (MultiVer's submodularity guarantee)
- Compared against v1 baseline using Phase 2 verdict data

---

## Phase 6: Circuit Breaker

**Research backing:** [Circuit breaker pattern (Fowler/Nygard)](https://martinfowler.com/bliki/CircuitBreaker.html) — 83.5% reduction in cascading failures. Claude Code denial tracking: `maxConsecutiveDenials = 3`.

**Why sixth:** Requires accumulated verdict data from Phase 2. If users mark `flash-loan-governance` as false_positive 5 times across different audits, the circuit breaker demotes that finding type.

### Implementation

```typescript
// src/breaker/rules.ts
export interface BreakerState {
  finding_type: string;
  consecutive_rejections: number;
  total_rejections: number;
  total_confirmations: number;
  status: 'active' | 'demoted' | 'disabled';
}

const BREAKER_THRESHOLDS = {
  maxConsecutiveRejections: 5,   // 5 consecutive FPs → demote
  maxFPRate: 0.8,                // 80%+ FP rate over 10+ samples → demote
  minSamples: 10,                // need at least 10 verdicts before tripping
};
```

Demoted finding types still get reported but are flagged as `low_confidence` in the report and excluded from bounty submission recommendations.

### Acceptance criteria

- Breaker only trips after `minSamples` verdicts (prevents premature suppression)
- Demoted findings are still visible (transparency, not suppression)
- Breaker state is inspectable: `argus breaker status`

---

## Phase 7: Memory Extraction (Deferred)

**Research backing:** [Experience replay (NeurIPS)](https://proceedings.neurips.cc/paper/7090-hindsight-experience-replay.pdf) — reusing past experiences improves sample efficiency. [Knowledge transfer in lifelong learning (PMC 2024)](https://pmc.ncbi.nlm.nih.gov/articles/PMC11281961/).

**Why last:** Extracting patterns without ground truth is the skills trap. This phase only activates after Phase 2 has accumulated enough verdicts (suggested minimum: 50 findings with verdicts) to extract patterns from actual outcomes, not LLM introspection.

### Implementation (stub — detailed spec when Phase 2 reaches threshold)

After 50+ verdicts, extract:
- Vulnerability types with highest true positive rate → prioritize in prompts
- Vulnerability types with highest FP rate → refine or suppress
- Protocol patterns where findings were consistently real → protocol-specific heuristics grounded in data
- Common falsification evidence that disproved findings → add to falsifier prompt

---

## File Structure

```
argus/
├── src/
│   ├── v1/                          # archived v1 modules (reference only)
│   │   ├── orchestrator.ts
│   │   ├── semantic-graph.ts
│   │   ├── post-filter.ts
│   │   └── scope-filter.ts
│   ├── engine/
│   │   ├── sdk-client.ts            # Agent SDK query() wrapper
│   │   └── tools.ts                 # MCP tool definitions (report_finding in Zod)
│   ├── trace/
│   │   ├── tracer.ts                # Span-based structured logging
│   │   └── spans.ts                 # Span type definitions
│   ├── feedback/
│   │   ├── verdicts.ts              # Verdict types and collection
│   │   └── store.ts                 # Persistent verdict storage
│   ├── verify/
│   │   └── falsifier.ts             # Execution-based falsification
│   ├── reasoning/
│   │   └── chains.ts                # Hypothesis lifecycle logging
│   ├── agents/
│   │   ├── coordinator.ts           # Multi-perspective orchestration
│   │   └── perspectives.ts          # Hunter perspective definitions
│   ├── breaker/
│   │   └── rules.ts                 # Circuit breaker on finding types
│   ├── memory/
│   │   └── extractor.ts             # Ground-truth pattern extraction (Phase 7)
│   ├── metrics/
│   │   └── tracker.ts               # Per-audit metrics
│   ├── context/                     # kept from v1
│   │   ├── deterministic.ts
│   │   ├── protocol-context.ts
│   │   ├── context-expander.ts
│   │   └── hunter-preamble.ts       # rewritten for v2 perspectives
│   ├── knowledge/                   # kept from v1
│   │   ├── exploits/
│   │   ├── protocols/
│   │   └── loader.ts
│   ├── poc/                         # kept from v1
│   │   ├── poc-generator.ts
│   │   ├── sanitizer.ts
│   │   └── templates.ts
│   ├── types/
│   │   └── index.ts                 # extended with Verdict, ReasoningChain, Span
│   ├── prompts/                     # rewritten for v2
│   │   ├── recon.md
│   │   ├── falsifier.md             # new — falsification prompt
│   │   └── perspectives/            # new — per-perspective prompts
│   │       ├── systematic.md
│   │       ├── economic.md
│   │       ├── adversarial.md
│   │       └── invariant.md
│   └── orchestrator.ts              # v2 orchestrator (entry point)
├── package.json                     # @anthropic-ai/claude-agent-sdk + zod
├── .env                             # no ANTHROPIC_API_KEY needed (OAuth)
├── reports/
├── addresses/
└── ARGUS_V2_SPEC.md                 # this file
```

---

## Dependencies

```json
{
  "dependencies": {
    "@anthropic-ai/claude-agent-sdk": "^0.2.0",
    "zod": "^3.22.0",
    "chalk": "^5.3.0",
    "commander": "^12.1.0",
    "dotenv": "^16.4.0",
    "glob": "^11.0.0",
    "jsonrepair": "^3.14.0",
    "ora": "^8.1.0"
  }
}
```

Removed: `@anthropic-ai/sdk` (replaced by Agent SDK)
Added: `@anthropic-ai/claude-agent-sdk`, `zod` (MCP tool schemas)

---

## Pipeline Flow (V2)

```
Input: Blockchain code repo
  ↓
Recon (query, haiku, maxTurns:1)
  → CodebaseProfile
  → Trace: phase:recon span
  ↓
Deterministic Context (no API call)
  → Structural fingerprint
  ↓
Protocol Match (optional, no API call)
  → ProtocolEntry if matched
  ↓
Context Expansion (no API call)
  → State dependencies
  ↓
Coordinator (Phase 5)
  ├── Perspective: systematic (query, sonnet)
  ├── Perspective: economic (query, sonnet)
  ├── Perspective: adversarial (query, opus)
  └── Perspective: invariant (query, sonnet)
  → Union of findings, deduplicated
  → Trace: agent_call spans per perspective
  ↓
Falsification (Phase 3)
  For each finding:
    → Try to disprove with concrete evidence
    → Trace: falsification span with attempts
  → Survivors only
  ↓
PoC Generation (existing, with execution requirement)
  → Foundry fork tests, compiler-in-the-loop
  → Trace: poc span
  ↓
Report Generation
  → Findings with reasoning chains (Phase 4)
  → .report.json + .report.md + .trace.json
  ↓
Verdict Collection (Phase 2)
  → argus verdict <report> → updates ~/.argus/verdicts.json
  → Feeds into circuit breaker (Phase 6) and memory (Phase 7)
```

---

## What's NOT in V2

Per research-backed exclusion criteria:

| Excluded | Reason |
|----------|--------|
| Hook system | Product extensibility, not detection quality. No research backing for security tool use case. |
| Auto-memory without ground truth | Skills trap. LLM-extracted patterns without verdict data are opinions, not knowledge. |
| Numeric confidence scores | LLMs are poorly calibrated ([Kadavath et al., 2022](https://arxiv.org/abs/2207.05221)). Qualitative reasoning > quantitative confidence until calibrated against ground truth. |
| Static detection rules (SemGrep, AST-Grep) | hrkrshnn: "hit or miss and didn't generalize." [BenchVul](https://www.emergentmind.com/topics/benchvul): 0.703 ID → 0.493 OOD. |
| Bounty platform API integration | Engineering scope creep. Manual verdict entry is sufficient for Phase 2. Automate later when volume justifies it. |

---

## Success Metrics

Measured via Phase 2 verdict data over time:

| Metric | Definition | Target |
|--------|------------|--------|
| False positive rate | FP / (TP + FP) | < 30% (industry baseline ~50% per [csoonline](https://www.csoonline.com/article/4082265)) |
| Novel finding rate | Findings not in known set per audit | > 0 per OOD audit |
| Falsification effectiveness | FP rate reduction after Phase 3 | > 40% reduction (GPTScan baseline: 66%) |
| Diversity gain | Novel findings from coordinator vs single perspective | > 0 (MultiVer: +17pp recall) |
| Wild catch rate | Bounty submissions accepted / total submitted | Track, no target yet |

---

## Research Citations

| Claim | Source |
|-------|--------|
| Falsification reduces FP by 66% | [GPTScan, ICSE 2024](https://dl.acm.org/doi/10.1145/3597503.3639117) |
| Diverse agents: +17pp recall over single | [MultiVer, 2026](https://arxiv.org/abs/2602.17875) |
| Hypothesis validation reduces FP 36% | [VulAgent, 2025](https://arxiv.org/abs/2509.11523) |
| Static rules: 0.703 ID → 0.493 OOD | [BenchVul](https://www.emergentmind.com/topics/benchvul) |
| OTel for agent tracing | [OTel AI Agent Observability, 2025](https://opentelemetry.io/blog/2025/ai-agent-observability/) |
| Circuit breaker: 83.5% cascading failure reduction | [Fowler/Nygard](https://martinfowler.com/bliki/CircuitBreaker.html) |
| PoC execution: 92% success rate | [ReX, ASE 2023](https://arxiv.org/abs/2307.01128) |
| HITL feedback improves detection | [Datadog SAST](https://www.datadoghq.com/blog/using-llms-to-filter-out-false-positives/) |
| Experience replay improves sample efficiency | [NeurIPS](https://proceedings.neurips.cc/paper/7090-hindsight-experience-replay.pdf) |
| Multi-agent coordination for SC auditing | [SPEAR, 2026](https://arxiv.org/abs/2602.04418) |
| LLM confidence poorly calibrated | [Kadavath et al., 2022](https://arxiv.org/abs/2207.05221) |
| 21-scan convergence methodology | [z0r0zzz](https://x.com/z0r0zzz/status/2031755989968642511) |
| Skills/static rules don't generalize | [hrkrshnn](https://x.com/hrkrshnn/status/2045128656268530153) |
