# Kimi K3 Provider Integration Plan for Argus

Status: design and feasibility assessment  
Research date: 2026-08-14  
Target repository: Argus 2.x  
Recommended first integration: Kimi Open Platform, international endpoint, direct Chat Completions API

## 1. Executive conclusion

Adding Kimi K3 to Argus is technically feasible and is a strong architectural fit for the long-context, tool-driven parts of the audit pipeline. K3 exposes an OpenAI-compatible Chat Completions API, supports custom tool calls, strict JSON Schema output, `reasoning_effort`, automatic prefix caching, and a 1-million-token context window. Those capabilities line up with Argus's recon, hunter, adversarial-hunter, validator, and falsifier calls.

The integration must not be implemented as “set the OpenAI SDK base URL and reuse `OpenAIProvider` unchanged.” That shortcut is incorrect for four reasons:

1. Argus's OpenAI provider is Responses-first, while Kimi's documented inference interface is Chat Completions.
2. K3 requires the complete assistant message, including `reasoning_content`, to be returned unchanged on later turns. Argus's current Chat loop reconstructs the assistant message and drops that field.
3. K3 accepts `low`, `high`, and `max` effort, while Argus's current OpenAI effort mapper collapses `max` and `xhigh` to `high`.
4. OpenAI pricing, retry behavior, output parameters, and refusal/error semantics are not valid substitutes for Kimi's.

The recommended production design is therefore a first-class `KimiProvider` backed by a small reusable OpenAI-compatible Chat transport. It should use the Kimi Open Platform API and the `kimi-k3` model initially. The membership-backed Kimi Code endpoint should remain an explicitly experimental profile until Moonshot confirms that a custom client such as Argus is an allowed Kimi Code consumer.

## 2. Feasibility by access route

### 2.1 Recommended: Kimi Open Platform API

This is the cleanest route for Argus.

| Property | Assessment |
| --- | --- |
| Product | Kimi Open Platform |
| International console | `https://platform.kimi.ai` |
| International API base | `https://api.moonshot.ai/v1` |
| Mainland China API base | `https://api.moonshot.cn/v1` |
| Model ID | `kimi-k3` |
| Billing | Pay as you go; no subscription plan |
| Unlock requirement | At least one successful top-up; official help currently states a $1 minimum |
| Authentication | Open Platform API key |
| Protocol | OpenAI-compatible Chat Completions |
| Argus suitability | High |

The Open Platform is explicitly intended for integrating model capabilities into products and custom applications. It has a console/dashboard for API keys, project management, balances, daily and per-model usage, historical spend, rate-limit tier, and project-level daily spending budgets. It also exposes token-estimation and balance-query APIs.

International and mainland-China accounts, balances, keys, and endpoints are isolated. Argus must never silently switch regions or try the other endpoint after an authentication failure. A global key should use `api.moonshot.ai`; a mainland-China key should use `api.moonshot.cn`.

Official references:

- [Kimi API overview](https://www.kimi.com/help/kimi-api/api-overview)
- [Kimi K3 API quickstart](https://platform.kimi.ai/docs/guide/kimi-k3-quickstart)
- [API troubleshooting and regional endpoint rules](https://www.kimi.com/help/kimi-api/api-troubleshooting)
- [Balance, usage, dashboard, and project budgets](https://www.kimi.com/help/kimi-api/api-balance-and-usage)

### 2.2 Possible but not recommended initially: Kimi Code membership API

Kimi Code exposes both OpenAI-compatible and Anthropic-compatible interfaces:

| Protocol | Base URL | K3 model IDs |
| --- | --- | --- |
| OpenAI-compatible | `https://api.kimi.com/coding/v1` | `k3`, `k3-256k` |
| Anthropic-compatible | `https://api.kimi.com/coding/` | `k3`, `k3-256k` |

The subscription route is attractive economically for personal coding use:

- Moderato: $19/month, or $15/month effective annual price. It enables K3, with up to 256K context.
- Allegretto: $39/month, or $31/month effective annual price. It enables K3's full 1M context and carries 5x the Kimi Code credits of Moderato.
- Allegro: $99/month, or $79/month effective annual price, with 15x Kimi Code credits.
- Vivace: $199/month, or $159/month effective annual price, with 30x Kimi Code credits.

Kimi Code quota refreshes weekly and also has a rolling five-hour limit. The published membership guidance describes roughly 300–1,200 requests per five-hour window depending on plan, with up to 30 concurrent streams. K3's `k3` 1M profile consumes approximately twice the membership quota of `k3-256k`.

Kimi's documentation creates a product-policy consideration for distributing a native Argus adapter:

- The Kimi Code benefit is described as personal-development access for terminal/IDE coding agents, not general product integration.
- One official benefits page says use of Kimi Code keys in unlisted tools may be considered misuse.
- The newer Kimi Code overview lists Kimi Code CLI, Claude Code, OpenCode, and Codex integrations, but does not name arbitrary custom clients.
- Kimi requires third-party tools to retain their real client identity and says tampering with the User-Agent can suspend benefits.

Argus is an operator-owned private tool and is not being distributed, so Kimi Code membership is the primary supported Kimi surface for local audits using the operator's own subscription key. A future decision to distribute Argus or offer third-party bring-your-own-key usage would reopen the product-policy question and should obtain written confirmation first. In every case, retain an honest Argus User-Agent and never impersonate Codex, Claude Code, Kimi Code, or another client.

Official references:

- [Kimi Code overview and platform comparison](https://www.kimi.com/code/docs/en/)
- [Kimi Code model configuration](https://www.kimi.com/code/docs/en/kimi-code/models.html)
- [Kimi Code benefits and supported-tool warning](https://www.kimi.com/help/kimi-code/benefits)
- [Membership pricing](https://www.kimi.com/help/membership/membership-pricing)

### 2.3 Optional later adapter: Kimi Code CLI

Calling the `kimi` executable is possible, but it should not be the primary provider implementation.

Advantages:

- It can use Kimi's device-code OAuth login rather than an API key.
- It is a Kimi-supported client for membership benefits.
- It owns K3 session/history compatibility and provides native coding-agent behavior.

Disadvantages:

- The current npm CLI requires Node.js 22.19.0 or newer, while Argus declares Node.js 20.19.0 or newer. Making Kimi CLI a hard dependency would unnecessarily raise Argus's runtime floor.
- It introduces subprocess lifecycle, terminal/noninteractive output, session isolation, cancellation, and output-parsing complexity.
- Native agent tools could bypass Argus's scoped custom file tools and make evidence capture less deterministic.
- Argus needs structured results, precise tool-call provenance, token/cost accounting, refusal normalization, and role-specific orchestration. Direct API calls expose these more cleanly.

If added later, the CLI should be an optional provider detected at runtime, like the Codex CLI provider. It must never be bundled as a dependency or cause the core Node engine requirement to change.

Official reference: [Kimi Code CLI getting started](https://www.kimi.com/help/kimi-code/cli-getting-started).

## 3. K3 capabilities relevant to Argus

### 3.1 Model and context

K3's Open Platform model ID is `kimi-k3`. Kimi describes it as a 2.8-trillion-parameter mixture-of-experts model with native vision and a 1M-token context window, designed for long-horizon coding, knowledge work, and reasoning.

The 1M context is valuable for Argus, but it should not become an excuse to send an entire repository indiscriminately. Argus's relational extraction, scope selection, and evidence assembly should remain the primary context-selection system. A larger context window should reduce accidental evidence loss at complex boundaries, not replace disciplined retrieval.

Official references:

- [Kimi K3 technical blog](https://www.kimi.com/blog/kimi-k3)
- [Kimi model list](https://platform.kimi.ai/docs/models)

### 3.2 Preserved thinking is a hard protocol requirement

K3 always reasons. Its response contains final `content` and may contain `reasoning_content`. For multi-turn conversations and tool calls, Kimi requires the complete assistant message returned by the API to be appended to the next request unchanged.

This is the most important implementation constraint. The current Argus Chat loop does this:

```ts
messages.push({
  role: 'assistant',
  content: assistantMsg.content,
  tool_calls: assistantMsg.tool_calls,
});
```

That reconstruction loses `reasoning_content` and any future Kimi-specific assistant fields. The Kimi transport must instead preserve the raw message object:

```ts
const assistantMessage = structuredClone(choice.message);
messages.push(assistantMessage);
```

The raw reasoning must be kept in the in-memory provider transcript but must not be:

- treated as the model's final answer;
- parsed as Argus structured output;
- printed in normal CLI output;
- copied into a finding report;
- persisted in traces unless an explicit, reviewed diagnostic mode permits it.

Kimi itself warns that omitting thinking history, or switching models mid-session, can make K3 output unstable. Argus should start a fresh provider conversation for every independent phase/call and must never reuse a K3 transcript with a different model.

Official references:

- [K3 quickstart: reasoning history and streaming fields](https://platform.kimi.ai/docs/guide/kimi-k3-quickstart)
- [K3 parameter reference](https://platform.kimi.ai/docs/api/models-overview)

### 3.3 Reasoning effort

Open Platform K3 accepts only `low`, `high`, and `max`; `max` is the API default. Membership K3 currently documents `high` as its default. Argus must send the value explicitly so behavior does not depend on the billing route.

Recommended mapping:

```ts
function mapKimiEffort(effort: EffortLevel): 'low' | 'high' | 'max' {
  switch (effort) {
    case 'low': return 'low';
    case 'medium': return 'high';
    case 'high': return 'high';
    case 'xhigh': return 'max';
    case 'max': return 'max';
  }
}
```

Recommended role defaults for the initial evaluation:

| Argus role | K3 effort | Rationale |
| --- | --- | --- |
| Recon | `low` | Structural coverage and context routing should favor latency and cost. |
| Hunter | `high` | Balanced deep reasoning for most candidate generation. |
| Adversarial hunter | `max` | Hard cross-contract and economic exploit hypotheses. |
| Validator | `high` | Careful validation without always paying maximum reasoning cost. |
| Falsifier | `max` | False-positive rejection is safety-critical and should exhaust counterarguments. |

Effort must remain constant within a provider conversation because changing it invalidates Kimi's prefix cache. If a phase needs a new effort, begin a fresh conversation.

### 3.4 Tool calling

K3 supports standard OpenAI-style function tools and `tool_choice` values `auto`, `none`, and `required`. Argus should continue to supply its own scoped tools and execute them locally.

The transport loop must:

1. Send all applicable tool definitions with stable ordering and stable JSON serialization.
2. Preserve the complete assistant message.
3. Execute every returned tool call exactly once per turn.
4. Append one `role: "tool"` result for every call, matching `tool_call_id` exactly.
5. Keep the tool definitions present on subsequent turns.
6. Stop at Argus's turn limit with an explicit `max_turns` status rather than pretending completion.
7. Detect identical, no-progress repeated calls.

Kimi specifically documents repeated-call failure modes. Add a deterministic loop guard keyed on canonical `(toolName, arguments)` plus a hash of the tool result:

```ts
interface RepeatState {
  signature: string;
  resultHash: string;
  consecutive: number;
}

if (sameSignature && sameResultHash) {
  repeat.consecutive += 1;
  if (repeat.consecutive >= 3) {
    // Return an explicit no-new-information tool error/reminder.
  }
  if (repeat.consecutive >= 5) {
    throw new ProviderLoopError('kimi_repeated_tool_call');
  }
}
```

This guard must not fire merely because the same tool is called again with changed arguments or because the second result contains new evidence.

Oversized tool results are bounded in transport with prefix/suffix evidence, the original byte count, and a SHA-256 digest. The complete result is deliberately not persisted as a raw local artifact: callers should issue a narrower or paginated query. If recoverable spill storage is added later, expose it through an audit-scoped opaque handle with bounded reads and cleanup, never an unrestricted filesystem path.

Do not enable Kimi's built-in web search in phase one. Kimi's documentation currently says it is being updated and is not recommended for near-term production use. Argus should retain its own evidence-aware acquisition paths.

### 3.5 Structured output

K3 supports strict JSON Schema through Chat Completions:

```ts
response_format: {
  type: 'json_schema',
  json_schema: {
    name: 'argus_output',
    strict: true,
    schema: normalizeJsonSchemaForOpenAI(options.outputSchema),
  },
}
```

Only `message.content` should be parsed as the structured result. `reasoning_content` must never be concatenated with it. If the schema request fails, Argus must fail the phase explicitly; it must not retry without a schema and silently weaken the contract.

The current `OpenAIProvider.callChatCompletionsWithRetry()` does not pass `outputSchema` at all. This is another reason not to alias Kimi to the existing provider unchanged.

### 3.6 Fixed and unsupported parameters

For K3, Kimi documents these values as fixed:

- `temperature = 1.0`
- `top_p = 0.95`
- `n = 1`
- `presence_penalty = 0`
- `frequency_penalty = 0`

The client should omit these fields. Passing configurable OpenAI sampling values can produce a 400 error.

Use `max_completion_tokens`, not deprecated `max_tokens`. K3 defaults to 131,072 completion tokens and permits a maximum bounded by the remaining 1M context. Argus must always send a deliberate role/phase-specific ceiling because Kimi reserves rate-limit capacity using prompt tokens plus `max_completion_tokens`, even when the model ultimately emits fewer tokens.

Initial conservative ceilings should be configuration, not hard protocol constants:

| Call type | Initial ceiling |
| --- | ---: |
| Recon / routing | 8,192 |
| Hunter candidate generation | 24,576 |
| Adversarial hunter | 32,768 |
| Validator | 16,384 |
| Falsifier | 32,768 |
| Small strict-schema extraction | 8,192–16,384 |

These values must be tuned from real Argus traces. A schema whose maximum valid output cannot fit the selected ceiling should fail preflight.

### 3.7 Context caching

Kimi automatically caches repeated initial prompt prefixes; no cache ID, TTL, or cache-control field is required. The preceding prompt must exceed 256 tokens before a later request can hit the cache.

Argus already separates `cacheableUserPrefix` from a variable prompt tail. For Kimi, join them while maintaining a stable initial sequence:

1. stable system prompt;
2. stable tool definitions, in sorted order;
3. stable audit context/source/evidence prefix;
4. variable role or round instructions;
5. later assistant and tool messages.

Do not include timestamps, random IDs, transient paths, or iteration counters in the stable prefix unless necessary. Changing model or reasoning effort invalidates the cache.

### 3.8 Vision

K3 supports image and video input. Public image URLs are not supported by the documented K3 API path; use base64 or an `ms://` file identifier. Vision is not needed for the first Argus provider milestone, because `ModelCallOptions.prompt` is currently text-only.

Add vision only after defining a provider-neutral content-block type. Do not smuggle base64 media into text prompts. A later use case could attach architecture diagrams, audit-scope screenshots, or rendered PDFs, but source-code evidence should remain text with exact file and line provenance.

## 4. Pricing and cost-control model

### 4.1 Open Platform price

Kimi's launch pricing for `kimi-k3` is:

| Token class | USD per 1M tokens |
| --- | ---: |
| Cache-hit input | $0.30 |
| Cache-miss input | $3.00 |
| Output | $15.00 |

Pricing excludes applicable taxes and can change. Treat these as versioned configuration with a `lastVerified` date, not immutable constants spread through provider code.

Official references:

- [K3 availability and launch pricing](https://www.kimi.com/blog/kimi-k3)
- [Kimi API pricing guide](https://www.kimi.com/help/kimi-api/api-pricing)

### 4.2 Correct per-call estimate

Kimi returns `prompt_tokens`, `completion_tokens`, `total_tokens`, and `cached_tokens`. Cost estimation should distinguish cached and uncached input:

```ts
const cached = Math.min(usage.cached_tokens ?? 0, usage.prompt_tokens ?? 0);
const uncached = Math.max(0, (usage.prompt_tokens ?? 0) - cached);

const costUsd =
  (cached / 1_000_000) * 0.30 +
  (uncached / 1_000_000) * 3.00 +
  ((usage.completion_tokens ?? 0) / 1_000_000) * 15.00;
```

Map `cached_tokens` to `ModelCallResult.usage.cache_read_input_tokens`. Do not report Kimi calls using `estimateCost()` from `openai.ts`; that would create materially wrong audit cost reports.

### 4.3 Operational budgets

Use three independent controls:

1. Open Platform project daily spending budget in the Kimi console.
2. Argus audit-level budget, enforced before scheduling new calls.
3. Per-call `max_completion_tokens`, enforced in every API request.

The console's daily spending limit can take approximately ten minutes to take effect due to billing latency, so it is not a substitute for Argus-side accounting. Before expensive full-audit runs, the optional preflight may call the balance API and token-estimation API, but failures in these advisory calls should not leak keys or silently select another provider.

## 5. Proposed Argus architecture

### 5.1 Provider identity

Add a provider named `kimi`:

```ts
export type ProviderName =
  | 'anthropic'
  | 'openai'
  | 'codex'
  | 'claude-direct'
  | 'kimi'
  | 'auto';
```

The provider name represents Moonshot/Kimi semantics, even though the wire format resembles OpenAI Chat Completions. This keeps routing, telemetry, cost, errors, and capability decisions honest.

### 5.2 Transport extraction

Refactor only the genuinely shared mechanics out of `openai.ts`:

```text
src/providers/
  openai.ts                    OpenAI-specific Responses and Chat policy
  kimi.ts                      Kimi-specific provider and capability policy
  openai-compatible-chat.ts   narrow Chat transport primitives
  transport-helpers.ts        schema/prompt helpers already shared
```

The shared transport may own:

- request dispatch through the OpenAI JavaScript SDK;
- abort/cancellation plumbing;
- basic Chat response validation;
- tool-schema conversion;
- tool result serialization.

It must not own provider policy such as:

- model recognition;
- effort mapping;
- retry classification;
- pricing;
- fixed parameters;
- refusal/error normalization;
- whether assistant messages may be reconstructed;
- Responses API fallback.

If extracting the current provider creates too much regression risk, implement `kimi.ts` independently first and consolidate only after both providers have contract tests. Correct duplication is preferable to a prematurely generic transport.

### 5.3 Provider configuration

Environment files contain credentials only:

```bash
KIMI_CODE_API_KEY=...  # private membership surface
# MOONSHOT_API_KEY=... # optional pay-per-token surface
```

Rules:

- `KIMI_CODE_API_KEY` alone selects the membership endpoint and `k3` model namespace.
- `MOONSHOT_API_KEY` is used only for deliberately selected Open Platform pay-per-token calls.
- Provider, role, model, and effort choices are audit-scoped CLI/MCP/API options. Legacy non-secret environment overrides remain compatibility/debugging inputs, not normal `.env` configuration.
- Validate the URL as HTTPS and allow only documented Kimi/Moonshot hosts by default. A separate explicit unsafe/custom-base flag would be required for proxies or self-hosted future weights.
- Never fall back to `OPENAI_API_KEY`.
- Never send `MOONSHOT_API_KEY` or any Kimi credential into target build/test subprocesses. Add it to the child-environment redaction tests.
- Do not read Kimi Code OAuth tokens from `~/.kimi-code`.

Keep membership credentials and model selection separate. Environment files hold secrets only; provider/model selection belongs to the individual audit invocation:

```bash
KIMI_CODE_API_KEY=...

# Example invocation; these values do not belong in .env:
argus audit ./target --provider kimi --meta-hunter-provider codex --falsifier-provider codex
```

Reject invalid profile/model combinations locally. For example, `kimi-k3` belongs to Open Platform while `k3` and `k3-256k` belong to Kimi Code.

### 5.4 Client construction

Use the existing `openai` package with a Kimi-specific client instance:

```ts
const client = new OpenAI({
  apiKey: config.apiKey,
  baseURL: config.baseUrl,
  maxRetries: 0,
  defaultHeaders: {
    'User-Agent': 'argus-audit',
  },
});
```

The unversioned identity is deliberate until CLI, MCP, engine, and package metadata share one canonical build-version source. Once that source exists, use `argus-audit/<version>` everywhere rather than hardcoding another drifting version.

Disable SDK retries because Argus already implements provider retries. Otherwise the OpenAI SDK's default retries can multiply each Argus attempt and unexpectedly exhaust Kimi RPM limits.

Before the first costly audit call, optionally perform `GET /v1/models` and confirm that `kimi-k3` is visible. Cache this preflight per provider instance. Do not perform it before every phase.

### 5.5 Request construction

The request should be K3-specific and explicit:

```ts
const body = {
  model: options.model,
  messages,
  reasoning_effort: mapKimiEffort(options.effort ?? roleDefault),
  max_completion_tokens: resolveKimiOutputLimit(options),
  ...(tools.length ? { tools, tool_choice: 'auto' as const } : {}),
  ...(options.outputSchema ? {
    response_format: {
      type: 'json_schema' as const,
      json_schema: {
        name: 'argus_output',
        strict: true,
        schema: normalizeJsonSchemaForOpenAI(options.outputSchema),
      },
    },
  } : {}),
};
```

Do not set sampling parameters. Do not attempt `client.responses.create()`. Do not retry on a different model without the caller explicitly allowing fallback.

### 5.6 Streaming and timeout strategy

Kimi allows a request to run for as long as two hours and recommends streaming for long generations because intermediate gateways may terminate a non-streaming request before headers arrive. Argus's current OpenAI timeout is five minutes, which can stop waiting while server-side generation continues and is still billable.

Implement Kimi streaming in the production provider:

- consume SSE deltas;
- accumulate `reasoning_content` separately from final `content`;
- reconstruct tool-call argument fragments by call index/ID;
- collect usage from the final chunk using `stream_options: { include_usage: true }`;
- report progress heartbeats without exposing reasoning text;
- abort on the Argus cancellation signal;
- use an idle timeout plus a larger absolute timeout, rather than a five-minute wall-clock timeout only.

Suggested defaults:

- idle timeout: 120 seconds with no received SSE event;
- absolute per-turn timeout: 30 minutes;
- configurable maximum: up to Kimi's documented two-hour server limit;
- audit-wide deadline remains authoritative.

A non-streaming implementation is acceptable only for the first local proof-of-concept, not the production rollout.

### 5.7 Retry and error taxonomy

Normalize Kimi errors into stable categories:

| Kimi condition | Retry? | Argus result |
| --- | --- | --- |
| `engine_overloaded_error` / transient 502/503 | Yes | exponential backoff with jitter and `Retry-After` |
| connection reset before any response | Limited | retry within audit budget |
| `rate_limit_reached_error` | Delayed/limited | honor reset headers; scheduler backpressure |
| `exceeded_current_quota_error` | No | explicit quota failure |
| 401 invalid key/region/model entitlement | No | configuration/auth failure |
| 400 invalid schema/parameter | No | implementation or request-contract failure |
| `content_filter` | No automatic retry | explicit policy refusal/failure with request ID |
| repeated identical tool loop | No after threshold | provider loop failure |
| `finish_reason=length` | No silent continuation | incomplete output; controlled Partial Mode only if designed |
| transient failure after completed tool turns | No whole-call replay | `transport_interrupted`; retain bounded partial work and mark coverage degraded |

Use exponential backoff with jitter and cap attempts by elapsed time as well as count. Parse Kimi's rate-limit headers into diagnostics. Never retry a content filter by mutating or obfuscating the security-research prompt; record it as a provider policy failure so the coordinator can preserve pipeline integrity.

`transport_interrupted` is an interim evidence-preservation contract: because returning the partial completes the adapter call, the runner intentionally does not retry or fall back. Revisit this path when runner-visible per-turn continuation exists; continuation must resume after the last committed turn without replaying tool effects.

### 5.8 Refusal and security-review behavior

Kimi documents a `content_filter` error when either input or generated output is considered unsafe or sensitive, and says the precise rules are not disclosed. Because Argus performs authorized adversarial security research, false positives are operationally possible.

Integration requirements:

- retain the Kimi `request_id`, status, error type, and redacted message in diagnostics;
- normalize content-filter failures through `src/providers/refusal.ts`;
- ensure the phase is marked failed or refused, never as “zero findings”;
- permit the existing orchestrator to retry through an explicitly configured different provider, if its policy allows;
- keep authorization/scope context in the stable system prompt;
- never evade a provider review mechanism or disguise the request.

This behavior is necessary both for research transparency and to prevent a filtered hunter/falsifier from creating false confidence.

### 5.9 Scope and tool safety

`KimiProvider.supportsBuiltInTools()` should return `false`. When `cwd` is supplied, use Argus's existing custom file tools, as the OpenAI provider does. Every file operation must remain rooted in the audited repository and respect acquisition/scope policy.

Do not enable Kimi Code CLI native terminal tools or Open Platform official Code Runner in the first integration. Argus must preserve the existing separation between:

- model-generated hypotheses;
- deterministic repository evidence;
- local tool results;
- executable PoC proof.

## 6. Exact repository change map

### 6.1 New files

`src/providers/kimi.ts`

- `KimiProvider` implementation.
- Open Platform configuration and validation.
- model recognition for `kimi-k3` initially.
- K3 effort mapping.
- K3 Chat request/stream loop.
- preserved-thinking transcript handling.
- pricing and cached-token accounting.
- refusal/error normalization.
- repeat-tool-call guard.

`src/providers/openai-compatible-chat.ts` (optional in first patch)

- only if shared transport extraction can be done without altering current OpenAI semantics.

`tests/unit/kimi-provider.test.ts`

- request contract, structured output, effort, preserved reasoning, tool turns, usage/cost, retry classes, and refusal tests.

`tests/fixtures/providers/kimi/`

- sanitized non-streaming and SSE response fixtures.

### 6.2 Existing files to update

`src/providers/types.ts`

- Add `kimi` to `ProviderName`.
- Consider adding `cached_input_tokens` or reuse `cache_read_input_tokens` consistently.
- Add a cancellation signal to `ModelCallOptions` if the orchestrator does not already provide one.
- Longer term, replace coarse boolean capability methods with a capability object.

`src/providers/index.ts`

- Export `KimiProvider`.

`src/providers/router.ts`

- Register `KimiProvider`.
- Add Kimi to environment documentation and provider validation.
- In `auto`, select Kimi only when `MOONSHOT_API_KEY` is set and no more explicit provider/session signal wins.
- Do not infer the Kimi Code profile from files in the user's home directory.

`src/engine/sdk-client.ts`

- Add Kimi role defaults to `PROVIDER_DEFAULT_MODELS`.
- Ensure `resolveModelForRole()` returns Kimi defaults rather than falling through to Anthropic.
- Preserve role-specific effort without the OpenAI mapper's lossy conversion.

Initial model defaults:

```ts
kimi: {
  recon: 'kimi-k3',
  hunter: 'kimi-k3',
  hunter_adversarial: 'kimi-k3',
  validator: 'kimi-k3',
  falsifier: 'kimi-k3',
}
```

Do not introduce K2.7 as an invisible cost fallback. It can be added later as an explicit model choice after comparative evaluation.

`src/cli.ts`

- Add `kimi` to `--provider` help.
- Validate provider values instead of casting arbitrary strings to `ProviderName`.
- Print a short actionable missing-key/region error.

`src/utils/child-env.ts`

- Redact `MOONSHOT_API_KEY`, `KIMI_CODE_API_KEY`, and future Kimi credential aliases from all target-controlled subprocesses.

`src/providers/refusal.ts`

- Recognize Kimi `content_filter` and normalized policy error forms without classifying ordinary validation errors as refusals.

Documentation/configuration files

- Add setup for Open Platform console, $1 unlock, key creation, global/China region selection, budgets, and provider invocation.
- State clearly that Kimi Code membership keys are a separate product and are not accepted by Open Platform.
- Add `.env.example` placeholders without actual keys.

## 7. Implementation phases

### Phase 0: account and protocol spike

Goal: verify the real account and wire contract before modifying the router.

1. Create an international Open Platform account at `platform.kimi.ai`.
2. Top up the minimum required amount.
3. Create a project and API key.
4. Set a low daily project budget and a balance alert.
5. Verify `GET /v1/models` includes `kimi-k3`.
6. Run one direct `chat/completions` call with `reasoning_effort=low`.
7. Run one strict JSON Schema call.
8. Run one two-turn custom-tool call and confirm `reasoning_content` preservation.
9. Save only redacted request/response shapes as fixtures.

Exit gate: the observed international endpoint and SDK response fields match the documentation.

### Phase 1: minimal first-class provider

Goal: correct single-turn K3 calls without modifying OpenAI behavior.

- Add `KimiProvider` and configuration validation.
- Use Chat Completions only.
- Support text, effort, strict JSON Schema, usage, cost, and normalized errors.
- Add provider/router/default-model wiring.
- Add secret redaction.
- Keep `maxTurns=1`; reject tool-enabled calls explicitly if the tool loop is not yet implemented.

Exit gate: no Kimi call can be mistaken for OpenAI in routing, tracing, billing, or errors.

### Phase 2: preserved-thinking tool loop

Goal: support Argus hunters and falsifiers safely.

- Preserve complete raw assistant messages.
- Execute all tool calls and append matching results.
- Add repeated-call detection.
- Respect turn ceilings and cancellation.
- Keep final content separate from reasoning.

Exit gate: a three-turn fixture proves `reasoning_content` survives unchanged and every tool call has exactly one result.

### Phase 3: production streaming

Goal: avoid timeout/billing ambiguity on long K3 generations.

- Implement SSE accumulation for text, reasoning, tool calls, and usage.
- Add idle and absolute timeouts.
- Emit safe progress heartbeats.
- Honor rate-limit/reset headers and `Retry-After`.

Exit gate: a fragmented tool-argument stream reconstructs valid JSON, cancellation stops the request, and no reasoning text reaches normal logs.

### Phase 4: cost and scheduler integration

Goal: keep large multi-agent audits predictable.

- Feed Kimi cached/uncached token cost into audit totals.
- Add pre-scheduling budget checks.
- Apply provider-aware concurrency limits.
- Bound `max_completion_tokens` by phase.
- Surface dashboard/project-budget setup in preflight guidance.

Exit gate: an audit refuses to schedule a call that would exceed its local budget even if the console budget has not yet taken effect.

### Phase 5: Argus-specific evaluation and rollout

Goal: decide where K3 improves Argus rather than relying on vendor coding benchmarks.

Run the same frozen, authorized audit corpus through the current baseline and K3. Measure:

- scoped vulnerability recall;
- false-positive rate after falsification;
- independently executable PoC rate;
- evidence citation correctness;
- schema-valid completion rate;
- policy-refusal rate;
- repeated-tool-loop rate;
- time to first candidate and time to final report;
- input/output/cache tokens and USD per confirmed finding;
- performance by role, not only whole-audit totals.

Recommended rollout order:

1. recon shadow mode;
2. validator shadow mode;
3. one hunter lane;
4. adversarial hunter;
5. falsifier only after preserved-thinking and refusal semantics are proven;
6. explicit full Kimi audit selected per run;
7. keep provider choice audit-scoped after multiple real audits rather than persisting it in `.env`.

### Phase 6: private membership profile

- Use the operator's Kimi Code membership key for this private local tool.
- Keep distribution or third-party key support out of scope unless separately decided.
- Retain an honest Argus User-Agent.
- Keep `k3-256k`/`k3` validation distinct from Open Platform's `kimi-k3`.
- Treat weekly/five-hour quota errors separately from Open Platform balance errors.
- Add a CLI-backed provider only if device OAuth is materially valuable and noninteractive output is stable.

## 8. Test strategy

No live API calls should run in the normal unit suite. Use an injected mock client and captured, redacted fixtures.

### 8.1 Unit tests

- `supportsModel('kimi-k3')` true; membership aliases false in Open Platform profile.
- Missing key produces a Kimi-specific error before network dispatch.
- Wrong/non-HTTPS base URL is rejected.
- Effort mapping preserves `max`.
- Fixed sampling parameters are absent.
- `max_completion_tokens` is always present and bounded.
- `outputSchema` becomes strict `response_format.json_schema`.
- Schema failure never falls back to unstructured output.
- `reasoning_content` is returned byte-for-byte on the next turn.
- Final `text` contains only `content`.
- Multiple tool calls receive matching tool results.
- Malformed tool JSON becomes a deterministic tool error.
- Repeated no-progress calls stop at the configured threshold.
- Cached-token cost uses $0.30/$3/$15 rates correctly.
- `content_filter` becomes an explicit refusal.
- Quota/auth errors do not retry.
- Engine overload honors backoff.
- SDK retries are disabled.
- `MOONSHOT_API_KEY` is stripped from child environments.

### 8.2 Router and CLI tests

- `--provider kimi` selects Kimi.
- Invalid provider names fail immediately.
- `--provider kimi` remains scoped to one audit and does not mutate ambient provider state.
- role-specific overrides can mix Kimi with other providers.
- Kimi credentials do not silently make Kimi the automatic provider for unrelated runs.
- Kimi default models resolve for every role.

### 8.3 Stream contract tests

- reasoning and content deltas interleave safely;
- tool call names and arguments split across arbitrary chunks;
- final usage arrives in the last chunk;
- `[DONE]` without usage is recorded as unknown, not zero;
- an idle stream times out;
- an active long stream does not hit the idle timeout;
- abort closes the stream and produces an explicit cancelled result.

### 8.4 Live smoke tests

Live tests must be opt-in, low-budget, and excluded from default CI. Use a dedicated project/key with a strict daily limit.

1. one low-effort text call;
2. one strict-schema call;
3. one custom-tool round trip;
4. one cache-hit pair with an identical stable prefix;
5. one controlled invalid-model call to verify diagnostics;
6. one scoped mini-audit with no target execution.

## 9. Risks and mitigations

### K3 is proactive beyond ambiguous instructions

Kimi warns that K3 may make unexpected decisions on the user's behalf. Argus should give explicit boundaries in the system prompt and `AGENTS.md`, keep dangerous actions unavailable, and require deterministic verification before promotion.

### Preserved thinking increases state sensitivity

Dropping or mutating assistant history harms quality. Preserve raw messages in memory, test round trips, never switch models mid-session, and compact only through a deliberate provider-aware path.

### A 1M context can create high spend and latency

Continue using Argus retrieval and relational summaries, cap output, use cache-stable prefixes, and compare cost per confirmed finding.

### Rate limits interact badly with large output ceilings

Kimi reserves limit capacity using `max_completion_tokens`. Always send realistic phase ceilings, queue concurrent hunters, and consume rate-limit headers.

### Hidden retry multiplication

Set OpenAI SDK `maxRetries: 0`; make the Kimi adapter the only retry owner.

### Content filtering can masquerade as empty research output

Normalize refusal/error states and fail the phase. Never convert a filtered call into an empty candidate set or a successful falsification.

### Membership access may not permit Argus

Use Open Platform for the released integration. Obtain written approval before using Kimi Code subscription keys in a custom Argus client.

### Documentation is moving quickly

K3 launched recently, some official pages still contain older `.cn` or model guidance, and Kimi says parts of web-search documentation are outdated. Keep endpoints/model IDs in validated configuration, record the last verification date, and verify `GET /v1/models` during setup.

### Provider-side code confidentiality

Kimi states that API input and output are not used to train its models and that API traffic uses TLS and user data is isolated. Nevertheless, sending private target code is a third-party disclosure. Argus operators must confirm that the audit agreement permits it and use enterprise terms where required.

Official reference: [Kimi API data processing and security](https://www.kimi.com/help/kimi-api/api-data-security).

## 10. Definition of done

The Kimi integration is production-ready only when all of the following are true:

- `kimi` is a first-class provider, not an OpenAI alias.
- Open Platform and Kimi Code credentials/model IDs cannot be mixed accidentally.
- K3 Chat Completions is used directly; no Responses API call is attempted.
- complete assistant messages preserve `reasoning_content` across every tool turn.
- final output and structured parsing never include reasoning text.
- strict schemas are enforced without schema-less fallback.
- effort maps correctly through `max`.
- all calls set bounded `max_completion_tokens`.
- streaming, cancellation, idle timeout, and absolute timeout are deterministic.
- retries distinguish overload, rate limit, quota, auth, contract, and policy failures.
- cached and uncached token costs are reported using Kimi prices.
- Kimi keys are redacted from logs and target subprocess environments.
- content-filter failures are explicit pipeline failures.
- role-specific evaluation demonstrates acceptable recall, precision, cost, and refusal behavior.
- the released path uses Open Platform unless Kimi explicitly approves the membership custom-client use case.

## 11. Final recommendation

Implement K3 through the international Kimi Open Platform first, with `kimi-k3`, a dedicated `KimiProvider`, preserved-thinking Chat history, strict structured output, Argus-owned scoped tools, streaming, and provider-specific accounting. This route is technically straightforward, commercially intended for custom integrations, and compatible with Argus's current Node 20 runtime.

Treat Kimi Code membership as a potentially cheaper personal-use option, not as the foundation of the provider. It is technically compatible and offers K3 from $19/month, with full 1M context from $39/month, but its supported-client language is too restrictive and inconsistent to assume a native Argus client is permitted. Resolve that question with Kimi before implementing the profile.
