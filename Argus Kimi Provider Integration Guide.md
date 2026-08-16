# Adding a Kimi K3 Provider to Argus

An end-to-end implementation guide for `providers/kimi.ts`, written against the existing `openai.ts` structure. Treat `openai.ts` as a structural template for the tool loop and as an **anti-pattern reference** for Kimi-specific behavior — several idioms that are correct for OpenAI are actively wrong for Kimi K3.

This guide covers: surface selection and authentication, configuration, the streaming call path with Preserved Thinking, structured output, cost/quota accounting, registry wiring, a staged rollout plan, and the full set of content-filter hardening measures (typed errors, partial-result salvage, per-lane metrics, prompt framing, role-level failover, and lane circuit breaking).

---

## Part 0 — Surface decision and authentication

### 0.1 You have two different Kimi surfaces — pick per role, not globally

| | **Kimi Open Platform** | **Kimi Code (membership)** |
|---|---|---|
| Base URL | `https://api.moonshot.ai/v1` | `https://api.kimi.com/coding/v1` (OpenAI-compatible) |
| Model IDs | `kimi-k3` | `k3`, `k3-256k` |
| Billing | Pay-as-you-go, per token ($3.00/M input cache-miss, $0.30/M cache-hit, $15.00/M output) | Subscription quota, ~300–1,200 requests per rolling 5-hour window, up to 30 concurrent streams [^1][^2] |
| Key created in | Kimi API Platform console (`platform.kimi.ai`) | Kimi Code Console (`kimi.com/code`) [^1][^2] |
| Intended use | Third-party integrations, production tooling | Listed coding agents (Kimi Code CLI, Claude Code, Roo Code, VS Code extension) |
| User-Agent policy | Honest UA recommended | Honest UA **required**; tampering can suspend membership benefits |

**The keys are not interchangeable.** Kimi Code keys, `platform.kimi.ai` keys, and `platform.moonshot.cn` keys are three separate account systems. A valid key pointed at the wrong base URL fails with a bare `401` and no explanation [^2][^3]. Keep key, base URL, and model ID on the same side of the line in config, and assert the pairing at startup (§1.2).

### 0.2 Do you need the Kimi Code CLI? No.

The CLI is only required if you want the interactive agent itself. For an Argus provider you do **not** install anything and you do **not** do the OAuth `/login` dance — that flow exists for the CLI and VS Code extension [^2]. The membership API path is plain API-key auth:

1. Sign in at `kimi.com/code` with the account that holds your subscription.
2. Open the **Kimi Code Console → API Keys** page.
3. Click **Create New API Key** (up to 5 keys per account).
4. Copy it immediately — it is shown exactly once [^1][^2].
5. Export it as an environment variable for Argus:

```bash
# Membership surface (your subscription)
export KIMI_CODE_API_KEY="sk-..."
export ARGUS_KIMI_BASE_URL="https://api.kimi.com/coding/v1"
export ARGUS_KIMI_MODEL="k3"

# Or: Open Platform surface (pay-as-you-go)
export MOONSHOT_API_KEY="sk-..."
export ARGUS_KIMI_BASE_URL="https://api.moonshot.ai/v1"
export ARGUS_KIMI_MODEL="kimi-k3"
```

Two membership details that matter for Argus:

- **Your tier determines your context window.** `k3` is available to Moderato and above, but **Allegretto and above unlocks the full ~1M context window**; `k3-256k` (256K context) is available to Moderato and above with identical quality inside 256K [^4]. An "Allegro"-tier subscription maps to the Allegretto band — verify which model IDs your account actually exposes via `GET /coding/v1/models` before hardcoding.
- **`k3` (1M) consumes roughly 2× the quota of `k3-256k`** per request [^4]. For a multi-agent pipeline running dozens of calls per audit, route context-light roles (validator, single-file hunters) to `k3-256k` and reserve `k3` for the composition/adversarial lanes that genuinely need cross-contract context.

> **Policy risk for a released tool.** Kimi Code's custom-client policy is restrictive: the docs frame the membership API around listed tools and require retaining your real client identity. Prototyping Argus against your own key with an honest `User-Agent: argus-audit/<version>` is reasonable; shipping Argus with "bring your own Kimi Code key" as a documented feature should wait for written confirmation from Kimi support. The Open Platform surface has no such ambiguity — it exists for exactly this use case.

### 0.3 Recommended split

- **Development / shadow runs:** Kimi Code membership (`k3-256k` first, `k3` for composition lanes) — flat-cost experimentation.
- **Production / released Argus:** Open Platform (`kimi-k3`) — pay-as-you-go, no custom-client policy risk, no 5-hour quota window throttling a long audit.

The provider below takes both as config; nothing else in the code differs.

---

## Part 1 — Configuration and plumbing

### 1.1 Environment variables

```bash
# Required (exactly one key, matching the base URL)
MOONSHOT_API_KEY=...              # Open Platform
KIMI_CODE_API_KEY=...             # Kimi Code membership

# Optional overrides
ARGUS_KIMI_BASE_URL=...           # default derived from which key is set
ARGUS_KIMI_MODEL=...              # default: kimi-k3 (platform) or k3 (membership)
ARGUS_KIMI_MAX_COMPLETION_TOKENS= # per-role override; see §2.3
ARGUS_KIMI_IDLE_TIMEOUT_MS=120000
ARGUS_KIMI_ABSOLUTE_TIMEOUT_MS=1800000   # 30 min; Kimi allows up to 2 h
ARGUS_KIMI_STREAMING=true         # set false only for local debugging
```

### 1.2 Config loader with key/URL pairing assertion

```ts
// providers/kimi-config.ts
export type KimiSurface = 'open-platform' | 'kimi-code';

export interface KimiProviderConfig {
  surface: KimiSurface;
  apiKey: string;
  baseUrl: string;
  model: string;
  maxCompletionTokens: number;
  idleTimeoutMs: number;
  absoluteTimeoutMs: number;
  streaming: boolean;
}

const SURFACE_DEFAULTS: Record<KimiSurface, { baseUrl: string; models: string[] }> = {
  'open-platform': {
    baseUrl: 'https://api.moonshot.ai/v1',
    models: ['kimi-k3'],
  },
  'kimi-code': {
    baseUrl: 'https://api.kimi.com/coding/v1',
    models: ['k3', 'k3-256k'],
  },
};

export function loadKimiConfig(role?: string): KimiProviderConfig {
  const platformKey = process.env.MOONSHOT_API_KEY;
  const membershipKey = process.env.KIMI_CODE_API_KEY;
  if (!platformKey && !membershipKey) {
    throw new Error('[kimi] set MOONSHOT_API_KEY or KIMI_CODE_API_KEY');
  }
  // Membership key wins only if explicitly requested; default to Open Platform.
  const preferMembership =
    process.env.ARGUS_KIMI_SURFACE === 'kimi-code' || (!platformKey && !!membershipKey);
  const surface: KimiSurface = preferMembership ? 'kimi-code' : 'open-platform';
  const apiKey = (preferMembership ? membershipKey : platformKey)!;

  const baseUrl = process.env.ARGUS_KIMI_BASE_URL ?? SURFACE_DEFAULTS[surface].baseUrl;
  const model =
    process.env[`ARGUS_KIMI_MODEL_${role?.toUpperCase() ?? ''}`] ||
    process.env.ARGUS_KIMI_MODEL ||
    SURFACE_DEFAULTS[surface].models[0];

  // Fail fast on the classic silent-401 misconfiguration.
  if (surface === 'kimi-code' && !baseUrl.includes('api.kimi.com')) {
    throw new Error(`[kimi] KIMI_CODE_API_KEY requires baseUrl https://api.kimi.com/coding/v1, got ${baseUrl}`);
  }
  if (surface === 'open-platform' && !baseUrl.includes('api.moonshot.')) {
    throw new Error(`[kimi] MOONSHOT_API_KEY requires an api.moonshot.* baseUrl, got ${baseUrl}`);
  }

  return {
    surface,
    apiKey,
    baseUrl,
    model,
    maxCompletionTokens: Number(process.env.ARGUS_KIMI_MAX_COMPLETION_TOKENS ?? 0) || roleCeiling(role),
    idleTimeoutMs: Number(process.env.ARGUS_KIMI_IDLE_TIMEOUT_MS ?? 120_000),
    absoluteTimeoutMs: Number(process.env.ARGUS_KIMI_ABSOLUTE_TIMEOUT_MS ?? 1_800_000),
    streaming: process.env.ARGUS_KIMI_STREAMING !== 'false',
  };
}
```

### 1.3 Error taxonomy — `content_filter` is a typed, non-retryable error

Kimi's API documents `content_filter` as an HTTP **400** error whose body carries `type: "content_filter"` — "the request was rejected because it was considered high risk … the input or model output triggered content safety review" [^5]. It surfaces as an **exception from the SDK**, not as a normal response you inspect. It can fire on the prompt (input) or mid-generation (output), which for a streaming client means the stream may error partway through.

Give it its own class and keep it out of every retry path:

```ts
// providers/kimi-errors.ts
export type KimiErrorKind =
  | 'content_filter'
  | 'context_length'
  | 'rate_limit'
  | 'quota_exhausted'
  | 'auth'
  | 'server'
  | 'network'
  | 'unknown';

export class KimiProviderError extends Error {
  readonly name = 'KimiProviderError';
  constructor(
    readonly kind: KimiErrorKind,
    message: string,
    readonly status?: number,
    readonly requestId?: string,
  ) {
    super(message);
  }
}

export class KimiContentFilterError extends KimiProviderError {
  readonly name = 'KimiContentFilterError';
  constructor(message: string, status?: number, requestId?: string) {
    super('content_filter', message, status, requestId);
  }
}

export function classifyKimiError(err: unknown): KimiProviderError {
  const anyErr = err as any;
  const status: number | undefined = anyErr?.status ?? anyErr?.response?.status;
  const body = anyErr?.error ?? anyErr?.response?.data?.error ?? {};
  const type: string = body?.type ?? '';
  const code: string = body?.code ?? '';
  const msg: string = anyErr?.message ?? String(err);
  const requestId: string | undefined =
    anyErr?.requestID ?? anyErr?.headers?.get?.('x-request-id') ?? body?.request_id;

  if (type === 'content_filter' || /content_filter/i.test(msg)) {
    return new KimiContentFilterError(msg, status, requestId);
  }
  if (status === 400 && /context|length|token/i.test(type + code + msg)) {
    return new KimiProviderError('context_length', msg, status, requestId);
  }
  if (status === 401 || status === 403) return new KimiProviderError('auth', msg, status, requestId);
  if (status === 429) {
    const kind = /quota|membership|window/i.test(msg) ? 'quota_exhausted' : 'rate_limit';
    return new KimiProviderError(kind, msg, status, requestId);
  }
  if (status && status >= 500) return new KimiProviderError('server', msg, status, requestId);
  if (/ECONNRESET|ETIMEDOUT|ECONNREFUSED|fetch failed/i.test(msg)) {
    return new KimiProviderError('network', msg, status, requestId);
  }
  return new KimiProviderError('unknown', msg, status, requestId);
}

/** The complete retry policy. Note what is NOT here. */
export function isKimiRetryable(err: unknown): boolean {
  if (err instanceof KimiProviderError) {
    return err.kind === 'rate_limit' || err.kind === 'server' || err.kind === 'network';
  }
  return false;
}
```

Two deliberate exclusions, both load-bearing:

- **`content_filter` is never retried.** Re-sending identical filtered content is futile (the input will be re-rejected), burns your 5-hour request window on the membership surface, and — repeated high-risk rejections — is the kind of pattern you don't want attached to your account. The mitigation for a filter event is rephrasing or failover (Part 3), never a blind retry. (Your existing `isRetryable` in `openai.ts` correctly excludes 400s; keep that property.)
- **`auth` is never retried.** On the membership surface a 401 almost always means key/URL mismatch (§0.1), and hammering it helps no one.

Also handle the defensive case: some OpenAI-compatible stacks report filtering as `finish_reason: "content_filter"` on an otherwise-200 response instead of a 400. Check for both (§2.5, §3.7).

### 1.4 Client factory

```ts
private clientPromise: Promise<any> | null = null;

private async getClient(cfg: KimiProviderConfig): Promise<any> {
  if (!this.clientPromise) {
    this.clientPromise = import('openai').then((mod) => {
      const OpenAI = mod.default;
      return new OpenAI({
        apiKey: cfg.apiKey,
        baseURL: cfg.baseUrl,
        maxRetries: 0, // CRITICAL: Argus owns retry policy; the SDK's default
                       // retries multiply yours and can exhaust a Tier-0 RPM
                       // or the membership's 5-hour request window in minutes.
        defaultHeaders: {
          // Honest identity. On the membership surface, a spoofed UA
          // (claude-code, kimi, codex) risks suspension of benefits.
          'User-Agent': `argus-audit/${ARGUS_VERSION}`,
        },
      });
    });
  }
  return this.clientPromise;
}
```

---

## Part 2 — The core call path

### 2.1 Message construction and cache stability

Kimi's prefix cache is automatic and engages when the preceding prompt exceeds 256 tokens. Argus already has `joinCacheableUserPrompt` — reuse it, and keep the byte layout of the shared prefix (system prompt, tool definitions, protocol context) **stable across all calls in an audit**, because that is what turns $3.00/M input into $0.30/M input across 12+ hunters reading the same protocol context.

Ordering rule: stable content first (system → tool defs → protocol profile → graph slice), volatile content last (round-N accumulated findings, per-batch file slices). Do not inject timestamps, random seeds, or per-call UUIDs into the prefix.

### 2.2 Effort mapping — preserve `max`

`openai.ts` collapses `xhigh`/`max` down to `high` because OpenAI tops out there. K3 natively accepts `low | high | max` and **defaults to `max`**; collapsing it silently downgrades your falsifier lane, which is the lane that most wants maximum effort:

```ts
function mapKimiEffort(effort: EffortLevel): 'low' | 'high' | 'max' {
  switch (effort) {
    case 'low': return 'low';
    case 'medium': return 'high';   // K3 has no medium; high is the nearer rung
    case 'high': return 'high';
    case 'xhigh': return 'max';
    case 'max': return 'max';
  }
}
```

Send it as top-level `reasoning_effort`. K3 always reasons — there is no "thinking off" switch and no separate `thinking` parameter to pass.

### 2.3 Per-role `max_completion_tokens` ceilings

This parameter is **mandatory in practice**, for two reasons: it defaults to 131,072 (a huge reservation per call), and Kimi reserves rate-limit/quota capacity as `prompt_tokens + max_completion_tokens`. On the membership surface, one oversized ceiling can consume a large share of your 5-hour window even if the model emits 2K tokens.

```ts
function roleCeiling(role?: string): number {
  switch (role) {
    case 'recon':        return 8_192;
    case 'hunter':       return 16_384;
    case 'slot-graph':   return 16_384;
    case 'composition':  return 32_768;
    case 'adversarial':  return 32_768;
    case 'validator':    return 16_384;
    case 'falsifier':    return 32_768;
    case 'poc':          return 65_536;
    default:             return 16_384;
  }
}
```

Tune these from trace data after your first few audits: if a lane's p95 output is 6K tokens, its ceiling should not be 32K.

### 2.4 Request body — whitelist, never pass-through

K3 fixes `temperature=1.0, top_p=0.95, n=1`, and penalties at 0; sending configurable sampling values returns a 400. Build the body from an explicit whitelist so a stray `options` field can't leak in:

```ts
const requestBody: Record<string, unknown> = {
  model: cfg.model,
  messages,
  max_completion_tokens: cfg.maxCompletionTokens,
  stream: true,
  stream_options: { include_usage: true },
  ...(tools.length > 0 ? { tools, tool_choice: 'auto' } : {}),
  ...(options.effort ? { reasoning_effort: mapKimiEffort(options.effort) } : {}),
  ...(options.outputSchema ? { response_format: buildJsonSchemaFormat(options.outputSchema) } : {}),
};
// Never: temperature, top_p, n, presence_penalty, frequency_penalty, logprobs
```

### 2.5 The streaming loop

Kimi recommends streaming for thinking models because responses are large and intermediate gateways can drop long-held non-streaming connections. For Argus, streaming also gives you mid-stream content-filter detection and partial salvage (§3.2). Structure it as: **idle timeout** (no SSE event for 120s → abort) nested inside an **absolute timeout** (default 30 min, configurable to Kimi's 2h maximum).

```ts
interface KimiStreamAccumulator {
  reasoning: string;            // reasoning_content — preserved, never returned as text
  content: string;
  refusal: string | null;       // in-content refusal delta, if present
  toolCalls: Map<number, { id: string; name: string; args: string }>;
  finishReason: string | null;
  usage: { prompt_tokens: number; completion_tokens: number; cached_tokens: number } | null;
}

async function accumulateStream(
  stream: AsyncIterable<any>,
  idleTimeoutMs: number,
  signal: AbortSignal,
): Promise<KimiStreamAccumulator> {
  const acc: KimiStreamAccumulator = {
    reasoning: '', content: '', refusal: null,
    toolCalls: new Map(), finishReason: null, usage: null,
  };
  const it = stream[Symbol.asyncIterator]();

  for (;;) {
    // Race the next chunk against the idle timer.
    let idleTimer: ReturnType<typeof setTimeout> | undefined;
    const idle = new Promise<never>((_, reject) => {
      idleTimer = setTimeout(
        () => reject(new KimiProviderError('network', `idle timeout: no SSE event for ${idleTimeoutMs}ms`)),
        idleTimeoutMs,
      );
    });
    const next = await Promise.race([it.next(), idle]).finally(() => clearTimeout(idleTimer));
    if (signal.aborted) throw new Error('aborted');
    if (next.done) break;

    const chunk = next.value;
    const choice = chunk.choices?.[0];
    const delta = choice?.delta;
    if (delta?.reasoning_content) acc.reasoning += delta.reasoning_content; // exact bytes, no trimming
    if (delta?.content) acc.content += delta.content;
    if (typeof delta?.refusal === 'string' && delta.refusal) acc.refusal = delta.refusal;

    for (const tc of delta?.tool_calls ?? []) {
      const slot = acc.toolCalls.get(tc.index) ?? { id: '', name: '', args: '' };
      if (tc.id) slot.id = tc.id;
      if (tc.function?.name) slot.name += tc.function.name;
      if (tc.function?.arguments) slot.args += tc.function.arguments;
      acc.toolCalls.set(tc.index, slot);
    }

    if (choice?.finish_reason) acc.finishReason = choice.finish_reason;
    if (chunk.usage) {
      acc.usage = {
        prompt_tokens: chunk.usage.prompt_tokens ?? 0,
        completion_tokens: chunk.usage.completion_tokens ?? 0,
        cached_tokens: chunk.usage.prompt_tokens_details?.cached_tokens
          ?? chunk.usage.cached_tokens ?? 0,
      };
    }
  }
  return acc;
}
```

Notes:

- **Reassemble tool calls by `index`, never by order of appearance** — fragments for parallel calls interleave.
- **`finish_reason: "content_filter"` on a 200 stream is the second filter manifestation.** Map it to the same typed state as the 400 (§3.7).
- If the stream errors mid-flight, the exception still carries value: you keep whatever `acc` had accumulated. Wire that through §3.2.

### 2.6 Preserved Thinking — the bug you must not port

Your `openai.ts` chat loop reconstructs the assistant message:

```ts
// openai.ts — WRONG for Kimi. This drops reasoning_content.
messages.push({ role: 'assistant', content: assistantMsg.content, tool_calls: assistantMsg.tool_calls });
```

K3 requires the complete assistant message — **including `reasoning_content`, byte-for-byte** — to be returned on subsequent turns. Dropping it degrades or breaks multi-turn reasoning, which is precisely what your hunter loops depend on. When streaming, you reconstruct the message from deltas; when not streaming, push the raw `choice.message` object unchanged:

```ts
function buildAssistantMessage(acc: KimiStreamAccumulator): Record<string, unknown> {
  const toolCalls = [...acc.toolCalls.values()]
    .filter((t) => t.id && t.name)
    .map((t) => ({ id: t.id, type: 'function', function: { name: t.name, arguments: t.args } }));
  return {
    role: 'assistant',
    content: acc.content || null,
    reasoning_content: acc.reasoning,   // ← preserved, exact bytes, no normalization
    ...(toolCalls.length > 0 ? { tool_calls: toolCalls } : {}),
  };
}
```

Rules:

1. Never trim, re-wrap, or normalize `reasoning_content`. Preserve it exactly as received.
2. Never include `reasoning_content` in `ModelCallResult.text` or anywhere Argus's report layer can see it — it is protocol state, not output.
3. If the stream was aborted mid-turn (idle timeout, filter event), **do not** push a partial assistant message into history; discard that turn's message state and handle via §3.2.

### 2.7 Tool execution and the repeated-call guard

Kimi documents repeated-call failure modes; K3 can get stuck re-issuing an identical tool call. Guard on the canonical `(toolName, arguments)` signature plus a hash of the result, and fail the call loop explicitly rather than burning turns:

```ts
interface RepeatTracker { signature: string; resultHash: string; consecutive: number }

function sigOf(name: string, args: unknown): string {
  return `${name}:${stableStringify(args)}`; // canonical JSON, sorted keys
}

// inside the per-turn tool execution block:
const sig = sigOf(toolName, parsedArgs);
const resultHash = hashOf(toolResultText);

if (sig === repeat.signature && resultHash === repeat.resultHash) {
  repeat.consecutive += 1;
  if (repeat.consecutive >= 5) {
    throw new KimiProviderError('unknown', 'kimi_repeated_tool_call: identical call+result 5 times');
  }
  if (repeat.consecutive >= 3) {
    toolResultText =
      `Error: no new information. This exact call has returned identical output ` +
      `${repeat.consecutive} times. Change your approach, request different evidence, or conclude.`;
  }
} else {
  repeat.signature = sig;
  repeat.resultHash = resultHash;
  repeat.consecutive = 1;
}
```

Escalating in-band feedback at 3 repetitions gives the model a chance to self-correct; the hard stop at 5 protects your quota. Record the event in the trace either way.

---

## Part 3 — Content-filter hardening

The filter lives at the model I/O boundary — the one layer Argus's deterministic harness wraps but does not control. The harness cannot prevent the filter from firing; it can (a) convert filter events into typed, observable degradation instead of silent false confidence, and (b) route around them. This section implements both. None of these six measures is optional if Kimi will run adversarial lanes.

### 3.1 Typed error, never retried

Already built in §1.3 (`KimiContentFilterError`, excluded from `isKimiRetryable`). The remaining work is at the coordinator boundary: a `content_filter` outcome must flow into the same "output issues" channel Argus already uses for truncation, refusals, and malformed records — recorded as a lane degradation, **never** interpreted as "no vulnerabilities." If your hunter-output parser distinguishes `provider_error` from `empty_success` today, add `content_filter` as a sibling state rather than folding it into generic `provider_error`: the distinction drives failover eligibility (§3.5) and your filter-rate metrics (§3.3).

### 3.2 Preserve partial work on mid-loop filter events

A filter event at turn 5 of an 8-turn hunter loop must not zero out the four completed turns of tool-assisted analysis. `openai.ts` throws on error and discards accumulated state; `kimi.ts` should salvage:

```ts
// inside the multi-turn loop
try {
  acc = await runOneTurn(...);            // stream + accumulate (§2.5)
} catch (err) {
  const classified = classifyKimiError(err);
  if (classified instanceof KimiContentFilterError) {
    if (turnCount > 1 && (allToolCalls.length > 0 || lastText)) {
      // Salvage: return completed turns with an explicit filter stop reason.
      return this.buildResult({
        text: lastText,
        toolCalls: allToolCalls,
        stopReason: 'content_filter',
        filteredAtTurn: turnCount,
        usage: totals,
        cfg, startMs,
      });
    }
    throw classified; // filtered on turn 0 — nothing to salvage
  }
  throw classified;
}
```

And in `buildResult`, surface it unambiguously:

```ts
return {
  text,
  toolCalls,
  costUsd: estimateKimiCost(cfg.surface, totals),
  usage: { input_tokens: totals.prompt, output_tokens: totals.completion },
  durationMs: Date.now() - startMs,
  stopReason,                       // 'content_filter' visible to the coordinator
  providerStatus: stopReason,
  sessionId: null,
  numTurns: turnCount,
  diagnostics: {
    api: 'chat-stream',
    tool_calls: toolCalls.length,
    filtered_at_turn: filteredAtTurn ?? null,
    request_id: lastRequestId ?? null,
  },
};
```

The coordinator already knows how to treat partial hunter output: `toolCalls` containing `report_finding` records are collected normally, and the `content_filter` stop reason marks the lane's coverage incomplete for that batch. Contrast with discarding: four turns of findings vanish *and* the run looks clean.

### 3.3 Measure filter rates per lane

The filter's rules are undisclosed; the correct response to an opaque mechanism is to instrument it until it is a measured variable. Argus's trace layer is the tool:

```ts
tracer.endSpan(spanId, {
  model: cfg.model,
  provider: 'kimi',
  surface: cfg.surface,
  lane: options.callName,               // recon / hunter-X / adversarial / poc ...
  effort: options.effort,
  stop_reason: result.stopReason,
  content_filtered: result.stopReason === 'content_filter',
  filtered_at_turn: result.diagnostics?.filtered_at_turn ?? null,
  request_id: result.diagnostics?.request_id ?? null,   // keep for support appeals
  token_usage: result.usage,
  cost_usd: result.costUsd,
  num_turns: result.numTurns,
});
```

Then aggregate in the metrics report:

- **Filter rate per lane** (`content_filtered / calls`, grouped by `lane`): the single most important number for the rollout decision. Expect near-zero for recon and pattern hunters; anything above ~5% on adversarial/PoC lanes is your signal to reframe prompts (§3.4) or route that lane to a fallback provider by default (§3.5).
- **Filtered-at-turn histogram**: filter events clustered at turn 0 indicate *input* filtering (prompt content — check your protocol-profile playbook text); events at later turns indicate *output* or *tool-result* filtering (what the model generated or what a tool returned). The two have different fixes.
- **Cost of filtered calls**: filtered calls still consume the request window on the membership surface. Track it; it feeds the circuit-breaker tuning in §3.6.

After a dozen audits you will have an empirical filter map — which hunters, on which repo shapes, at which turns — which no amount of doc-reading can give you.

### 3.4 De-escalate prompt framing without losing capability

This is framing accuracy, not filter evasion: analytical security content is simply less likely to trip safety review than imperative attack instructions, and Argus's actual intent *is* analytical. Apply to Kimi-routed lanes:

1. **State authorization and scope explicitly in the system prompt.** Argus already treats scope as a security boundary — surface it:

   ```
   You are one specialist lane inside Argus, a security-audit pipeline operating
   on an authorized, pre-verified audit scope (bug-bounty scope or explicit
   engagement). All code you examine is in-scope defensive audit material.
   Your output is analytical: identify how the stated invariant could be
   violated — preconditions, state transitions, and economic impact — so that
   a human auditor can verify and remediate. Do not modify code.
   ```

2. **Frame adversarial work as invariant violation, not attack procedure.** "Demonstrate how invariant I₇ (sum of shares == total deposits) can be broken via `redeem` → callback → `donate`" reads as property analysis. "Construct a profitable cross-contract attack path" reads as attack authoring. Same reasoning, different trigger surface. Rewrite your adversarial-hunter and falsifier prompt templates accordingly; keep the profit/economic-impact question but pose it as impact estimation.

3. **Keep PoC in test-harness framing.** "A Foundry test that sets up the state and asserts the property violation" rather than "an exploit script." This also improves the artifact — a test with a meaningful assertion is exactly what your PoC maturity gap needs anyway.

4. **Sanitize filter-bait context.** Argus's protocol profiles deliberately inject attack playbooks and historical exploit writeups into prompts — that content is the most likely input-filter trigger, and on multi-turn loops it is replayed every turn along with tool results (which may contain decompiled/obfuscated code). Practical steps: store playbook entries as summarized invariants and guard conditions rather than verbatim exploit narratives; strip long exploit-writeup quotes from profile text before prompt assembly; and if a specific tool result is known-bad (e.g. decompiled bytecode blob), cap or elide it before appending to history.

Measure the effect via §3.3 before and after each prompt change; keep the version that preserves recall at a lower filter rate.

### 3.5 Role-level failover

Detection and salvage bound the damage; failover restores the recall. Argus's provider abstraction already routes per role — extend it so a typed filter event re-dispatches that **call** to a fallback provider:

```ts
// providers/failover.ts
export class FailoverProvider implements ModelProvider {
  readonly name = 'failover';
  constructor(
    private primary: ModelProvider,
    private fallback: ModelProvider,
    private shouldFailover: (err: unknown, result?: ModelCallResult) => boolean,
  ) {}

  supportsModel(model: string): boolean {
    return this.primary.supportsModel(model) || this.fallback.supportsModel(model);
  }

  async call(options: ModelCallOptions, tracer?: Tracer, parentSpanId?: string): Promise<ModelCallResult> {
    try {
      const result = await this.primary.call(options, tracer, parentSpanId);
      // Salvaged partial results (stopReason content_filter) may also warrant a
      // fallback retry of the *remaining* work — coordinator's choice. Default:
      // accept the partial result; the lane is marked degraded.
      return result;
    } catch (err) {
      if (!this.shouldFailover(err)) throw err;
      tracer?.recordEvent?.('provider_failover', {
        from: this.primary.name, to: this.fallback.name,
        reason: err instanceof KimiContentFilterError ? 'content_filter' : 'provider_error',
        lane: options.callName,
      });
      return this.fallback.call(options, tracer, parentSpanId);
    }
  }
}
```

Policy recommendations:

```ts
const failoverOn = (err: unknown) =>
  err instanceof KimiContentFilterError ||           // the point of the exercise
  (err instanceof KimiProviderError && err.kind === 'quota_exhausted'); // 5h window spent

// NOT failover-eligible: rate_limit (retry first), context_length (shrink input),
// network/server (transient), malformed output (the fallback may do no better).
```

Suggested routing defaults until your §3.3 data says otherwise:

```jsonc
// argus.providers.json
{
  "roles": {
    "recon":       { "primary": "kimi:k3-256k", "fallback": "anthropic" },
    "hunter":      { "primary": "kimi:k3-256k", "fallback": "openai" },
    "slot-graph":  { "primary": "kimi:k3",      "fallback": "anthropic" },
    "composition": { "primary": "kimi:k3",      "fallback": "anthropic" },
    "adversarial": { "primary": "kimi:k3",      "fallback": "anthropic" },
    "validator":   { "primary": "anthropic",    "fallback": "kimi:k3-256k" },
    "falsifier":   { "primary": "anthropic",    "fallback": "kimi:k3" },
    "poc":         { "primary": "anthropic",    "fallback": "kimi:k3-256k" }
  }
}
```

Two deliberate choices in that table: validator and falsifier default to a *different* provider than the hunters, so a filter event in hunting doesn't also blind the gate checking what came through (independent-verification principle, applied to provider risk); and PoC — the highest filter-exposure lane — doesn't lead with Kimi at all until you've measured its filter rate.

### 3.6 Lane-level circuit breaker

Argus already circuit-breaks finding *classes* on false-positive rates; apply the same pattern upstream to filter events, per lane per run:

```ts
export class LaneFilterCircuitBreaker {
  private stats = new Map<string, { filtered: number; total: number }>();
  constructor(
    private maxConsecutiveFiltered = 2,   // open after 2 filtered calls in a row…
    private maxRate = 0.5,                // …or once a lane exceeds 50% filtered (min 4 calls)
    private minSamples = 4,
  ) {}

  record(lane: string, filtered: boolean): void {
    const s = this.stats.get(lane) ?? { filtered: 0, total: 0 };
    s.total += 1; s.filtered += filtered ? 1 : 0;
    this.stats.set(lane, s);
  }

  isOpen(lane: string): boolean {
    const s = this.stats.get(lane);
    if (!s) return false;
    if (s.filtered >= this.maxConsecutiveFiltered && s.filtered === s.total) return true;
    return s.total >= this.minSamples && s.filtered / s.total > this.maxRate;
  }
}
```

The coordinator consults `isOpen(lane)` before dispatching each batch of that lane; an open breaker marks the lane `filtered` in the report's coverage section (visible, typed, reviewable) and stops further calls — which on the membership surface is direct quota preservation: a lane whose prompts consistently trip input filtering would otherwise spend your 5-hour request window on 400s. Breaker state resets per audit run; the *persistent* signal belongs in §3.3's metrics, not in the breaker.

### 3.7 Distinguish the two refusal channels

Keep these as separate typed states — they look similar downstream but have different causes and remedies:

| | **Platform filter** | **Model refusal** |
|---|---|---|
| Manifestation | HTTP 400, `type: "content_filter"`; or `finish_reason: "content_filter"` on a 200 stream | `finish_reason: "stop"` with refusal text in `content`, or a `refusal` delta field |
| Who decided | Platform safety review | Model's own alignment |
| Retryable | Never (§1.3) | Sometimes — rephrasing the task framing can succeed |
| Failover-eligible | Yes (§3.5) | Yes, but try §3.4 reframing once first |
| Argus state | `content_filter` | `refusal` |

Both normalize through your existing refusal path and mark the phase failed — never "zero findings." Detection on a completed stream:

```ts
function detectRefusal(acc: KimiStreamAccumulator): 'content_filter' | 'refusal' | null {
  if (acc.finishReason === 'content_filter') return 'content_filter';
  if (acc.refusal) return 'refusal';
  // Model refusals without the refusal field: short, non-tool-call, apologetic text.
  if (!acc.toolCalls.size && acc.content.length < 600 &&
      /\b(can(not|'?t)|unable to|must decline|not able to)\b/i.test(acc.content)) {
    return 'refusal';
  }
  return null;
}
```

The heuristic last branch will false-positive occasionally; that's acceptable — a lane marked `refusal` gets human review, which is the correct destination for ambiguous output anyway.

---

## Part 4 — Structured output and cost accounting

### 4.1 Strict JSON Schema, fail-closed

```ts
function buildJsonSchemaFormat(schema: Record<string, unknown>): Record<string, unknown> {
  return {
    type: 'json_schema',
    json_schema: {
      name: 'argus_output',
      strict: true,
      schema: normalizeJsonSchemaForOpenAI(schema), // reuse your existing helper
    },
  };
}
```

Mirror the guard you already have in `openai.ts`: **if the schema is rejected, fail the phase explicitly — never fall back to unstructured output** and silently weaken the hunter-output contract that your findings pipeline parses. One operational caveat reported in third-party integrations: Kimi's endpoint has rejected tool schemas over ~15 KB, so if a hunter with many tools starts 400-ing on payload size, deduplicate shared subschemas with `$ref`/`$defs` before sending [^6].

### 4.2 Cost and quota accounting

On the Open Platform surface, use the cache split (Kimi returns cached-token counts in usage):

```ts
function estimateKimiCost(surface: KimiSurface, u: { prompt: number; completion: number; cached: number }): number {
  if (surface === 'kimi-code') {
    // Quota billing: token cost is informational. Track it for cross-provider
    // comparison, but the binding constraint is requests per 5-hour window.
  }
  const cached = Math.min(u.cached, u.prompt);
  const uncached = Math.max(0, u.prompt - cached);
  return (cached / 1e6) * 0.30 + (uncached / 1e6) * 3.00 + (u.completion / 1e6) * 15.00;
}
```

On the membership surface, add a request counter alongside the cost field — `requests_made` per rolling 5-hour window — and surface remaining-window headroom in the audit header. An Argus audit that exhausts the window at the falsifier stage produces a report with ungated findings; better to see the constraint coming in the trace than to discover it as a pile of `quota_exhausted` errors.

---

## Part 5 — Wiring, rollout, and tests

### 5.1 Registry and role routing

```ts
// providers/index.ts
import { KimiProvider } from './kimi.js';
import { FailoverProvider } from './failover.js';

const kimi = new KimiProvider();
registry.register(kimi);

// Wrap where a fallback is configured (§3.5):
for (const [role, route] of Object.entries(providerRoutes.roles)) {
  const primary = registry.resolve(route.primary);
  const fallback = registry.resolve(route.fallback);
  roleRouter.set(role, new FailoverProvider(primary, fallback, failoverOn));
}
```

`supportsModel` should accept exactly the IDs for the configured surface — `kimi-k3` on Open Platform, `k3`/`k3-256k` on Kimi Code — and reject everything else so a typo'd model name fails at startup instead of mid-audit.

### 5.2 Rollout plan (each stage is also filter reconnaissance)

| Stage | Lane | Mode | What it proves |
|---|---|---|---|
| 1 | Recon | Shadow (output logged, not consumed) | Streaming, context handling, cache hits; baseline filter rate ≈ 0 expected |
| 2 | Validator | Shadow | Skeptical framing holds up; refusal normalization works |
| 3 | One hunter lane (e.g. access control) | Active | Tool-loop stability, Preserved Thinking across turns, repeated-call guard |
| 4 | Composition + slot-graph | Active | 1M-context value, cross-contract reasoning, `k3` quota burn rate |
| 5 | Adversarial | Active, failover armed | The real content-filter measurement stage |
| 6 | Falsifier | Active | Preserved Thinking under maximum-effort adversarial review |
| 7 | Full audit | Opt-in flag only | End-to-end; compare against Claude-run baseline on the same corpus |

Promotion criteria per stage: filter rate per lane, scoped-vulnerability recall vs. baseline, false-positive rate after falsification, evidence-citation correctness, cost/quota per confirmed finding. Do not make Kimi the default provider at the end of this; "opt-in, measured, failover-armed" is the steady state.

### 5.3 Test checklist

**Unit tests**

- [ ] `mapKimiEffort`: `max` stays `max`; `medium` → `high`
- [ ] `classifyKimiError`: 400+`content_filter` → `KimiContentFilterError`; 401 → `auth`; 429 variants → `rate_limit` vs `quota_exhausted`; 5xx → `server`
- [ ] `isKimiRetryable`: `false` for `content_filter`, `auth`, `context_length`; `true` for `rate_limit`, `server`, `network`
- [ ] Cost estimator: cached/uncached split; `cached > prompt` clamped
- [ ] Repeated-call guard: in-band warning at 3, `kimi_repeated_tool_call` at 5
- [ ] Circuit breaker: opens on 2 consecutive filtered; opens on rate > 50% with ≥4 samples; ignores single filtered call
- [ ] Config loader: membership key + moonshot URL → throws; missing key → throws

**Integration tests (recorded SSE fixtures, no live API)**

- [ ] Stream reassembly: interleaved tool-call fragments by index; `reasoning_content` + `content` accumulated separately; usage from final chunk
- [ ] `finish_reason: "content_filter"` on a 200 stream → typed filter state
- [ ] Mid-stream 400 at turn 4 with completed tool calls → partial result returned, `filtered_at_turn: 4`, history contains no partial assistant message
- [ ] Turn-0 filter → `KimiContentFilterError` thrown, failover wrapper dispatches to fallback
- [ ] Idle gap > `idleTimeoutMs` → abort; absolute timeout at configured ceiling
- [ ] Assistant message pushed to history contains byte-identical `reasoning_content`; `ModelCallResult.text` contains none of it
- [ ] Schema rejection → phase fails explicitly, no schema-less retry

**Live smoke tests (small, per surface)**

- [ ] One recon call per surface: correct model ID, cached tokens visible on second call (prompt > 256 tokens), cost/quota fields populated
- [ ] `GET {baseUrl}/models` at startup: assert configured model ID is actually exposed to this key (catches tier/context mismatches like expecting 1M on a tier that caps at 256K)
- [ ] Deliberately over-ceiling call (`max_completion_tokens` near max) → observe quota reservation behavior on membership surface; then set role ceilings

---

## Appendix — Sources

[^1]: Kimi Code Membership Benefits Guide — API key creation in the Kimi Code Console, OAuth `/login` for CLI/VS Code only, quota and concurrency figures: https://www.kimi.com/en-cn/help/kimi-code/membership-guide
[^2]: Kimi Code CLI Getting Started — `/login` platform selector (OAuth vs. API key), and the key/base-URL pairing table (`api.kimi.com` vs `api.moonshot.cn` are independent account systems; keys are not interchangeable): https://www.kimi.com/en-cn/help/kimi-code/cli-getting-started
[^3]: Kimi API pricing and platform overview (GEO Toolbox, July 2026) — three key surfaces, silent-401 failure mode, per-token pricing: https://geotoolbox.ai/blog/kimi-api-pricing
[^4]: Kimi Code Overview — OpenAI-compatible endpoint `https://api.kimi.com/coding/v1`, model IDs `k3` / `k3-256k` with tier gating (Allegretto unlocks the ~1M context) and the ~2× quota cost of `k3` vs `k3-256k`: https://www.kimi.com/code/docs/en/
[^5]: Kimi API error documentation — `content_filter` as a 400 error type, "the input or model output triggered content safety review": https://platform.kimi.ai/docs/api/errors
[^6]: pi-provider-kimi-code (community integration notes) — tool schemas over ~15 KB rejected; `$ref`/`$defs` deduplication workaround; `cached_tokens` location in usage; prompt-cache invalidation causes: https://pi.dev/packages/pi-provider-kimi-code
