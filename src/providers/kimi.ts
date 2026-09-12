import { createHash } from 'node:crypto';
import { Ajv } from 'ajv';
import { Ajv2020 } from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';

import type { Tracer } from '../trace/tracer.js';
import { inspectionToolsForCall } from './transport-helpers.js';
import { getAuditRuntimeState } from '../runtime/audit-runtime-state.js';
import {
  attachProviderFailure,
  classifyProviderError,
  projectProviderDiagnostics,
  redactDiagnostics,
  type ProviderFailure,
} from './outcomes.js';
import {
  defaultKimiModelForRole,
  inferKimiSurface,
  KIMI_SURFACE_DEFAULTS,
  kimiLane,
  loadKimiConfig,
  type KimiProviderConfig,
  type KimiSurface,
} from './kimi-config.js';
import {
  classifyKimiError,
  isKimiRetryable,
  KimiCircuitOpenError,
  KimiConfigError,
  KimiContentFilterError,
  KimiProviderError,
  KimiQuotaCircuitOpenError,
  type KimiPartialDiagnostics,
} from './kimi-errors.js';
import {
  joinCacheableUserPrompt,
  linkAbortSignal,
  normalizeJsonSchemaForOpenAI,
  observeProviderRequest,
  providerCorrelationAttributes,
} from './transport-helpers.js';
import type {
  EffortLevel,
  ModelCallOptions,
  ModelCallResult,
  ModelProvider,
  ProviderRole,
  ToolCallRecord,
  ToolDefinition,
  ToolResult,
} from './types.js';

interface KimiToolCall {
  id: string;
  type: 'function';
  function: { name: string; arguments: string };
}

interface KimiToolDefinition {
  type: 'function';
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface KimiStreamAccumulator {
  reasoning: string;
  content: string;
  refusal: string | null;
  toolCalls: Map<number, { id: string; name: string; args: string }>;
  finishReason: string | null;
  usage: {
    promptTokens: number;
    completionTokens: number;
    cachedTokens: number;
  } | null;
  completionId: string | null;
}

export interface KimiClientLike {
  chat: {
    completions: {
      create(body: Record<string, unknown>, options?: { signal?: AbortSignal }): Promise<unknown>;
    };
  };
}

export interface KimiProviderDependencies {
  loadConfig?: (roleOrCallName?: string | ProviderRole) => KimiProviderConfig;
  createClient?: (config: KimiProviderConfig) => Promise<KimiClientLike> | KimiClientLike;
}

export interface KimiRepeatTracker {
  signature: string;
  resultHash: string;
  consecutive: number;
}

export class KimiLaneFilterCircuitBreaker {
  private readonly stats = new Map<string, {
    filtered: number;
    total: number;
    consecutiveFiltered: number;
    blockedByCircuit: number;
  }>();

  constructor(
    private readonly maxConsecutiveFiltered = 2,
    private readonly maxRate = 0.5,
    private readonly minSamples = 4,
  ) {}

  record(lane: string, filtered: boolean): void {
    const current = this.stats.get(lane) ?? {
      filtered: 0,
      total: 0,
      consecutiveFiltered: 0,
      blockedByCircuit: 0,
    };
    current.total++;
    if (filtered) {
      current.filtered++;
      current.consecutiveFiltered++;
    } else {
      current.consecutiveFiltered = 0;
    }
    this.stats.set(lane, current);
  }

  recordBlocked(lane: string): void {
    const current = this.stats.get(lane) ?? {
      filtered: 0,
      total: 0,
      consecutiveFiltered: 0,
      blockedByCircuit: 0,
    };
    current.blockedByCircuit++;
    this.stats.set(lane, current);
  }

  isOpen(lane: string): boolean {
    const current = this.stats.get(lane);
    if (!current) return false;
    if (current.consecutiveFiltered >= this.maxConsecutiveFiltered) return true;
    return current.total >= this.minSamples && current.filtered / current.total > this.maxRate;
  }

  snapshot(lane: string): {
    filtered: number;
    total: number;
    consecutiveFiltered: number;
    blockedByCircuit: number;
  } {
    return { ...(this.stats.get(lane) ?? {
      filtered: 0,
      total: 0,
      consecutiveFiltered: 0,
      blockedByCircuit: 0,
    }) };
  }
}

class KimiQuotaCircuitBreaker {
  private exhausted = false;
  private blockedByCircuit = 0;

  recordExhausted(): void { this.exhausted = true; }
  isOpen(): boolean { return this.exhausted; }
  recordBlocked(): void { this.blockedByCircuit++; }
  snapshot(): { exhausted: boolean; blockedByCircuit: number } {
    return { exhausted: this.exhausted, blockedByCircuit: this.blockedByCircuit };
  }
}

const ARGUS_USER_AGENT = 'argus-audit';
const DEFAULT_KIMI_EFFORT: EffortLevel = 'high';

function emptyAccumulator(): KimiStreamAccumulator {
  return {
    reasoning: '',
    content: '',
    refusal: null,
    toolCalls: new Map(),
    finishReason: null,
    usage: null,
    completionId: null,
  };
}

export interface BoundedKimiToolResult {
  text: string;
  originalBytes: number;
  sentBytes: number;
  truncated: boolean;
  sha256: string;
}

function utf8Prefix(value: string, maxBytes: number): string {
  let bytes = 0;
  let result = '';
  for (const character of value) {
    const size = Buffer.byteLength(character, 'utf8');
    if (bytes + size > maxBytes) break;
    result += character;
    bytes += size;
  }
  return result;
}

function utf8Suffix(value: string, maxBytes: number): string {
  let bytes = 0;
  const characters = [...value];
  let start = characters.length;
  while (start > 0) {
    const size = Buffer.byteLength(characters[start - 1], 'utf8');
    if (bytes + size > maxBytes) break;
    start--;
    bytes += size;
  }
  return characters.slice(start).join('');
}

export function boundKimiToolResult(value: string, maxBytes: number): BoundedKimiToolResult {
  const originalBytes = Buffer.byteLength(value, 'utf8');
  const sha256 = hashText(value);
  if (originalBytes <= maxBytes) {
    return { text: value, originalBytes, sentBytes: originalBytes, truncated: false, sha256 };
  }
  const marker =
    `\n\n[Argus transport elided part of this tool result: original_bytes=${originalBytes}; ` +
    `sha256=${sha256}. Request a narrower or paginated query for omitted evidence.]\n\n`;
  const markerBytes = Buffer.byteLength(marker, 'utf8');
  if (markerBytes >= maxBytes) {
    const text = utf8Prefix(marker, maxBytes);
    return {
      text,
      originalBytes,
      sentBytes: Buffer.byteLength(text, 'utf8'),
      truncated: true,
      sha256,
    };
  }
  const contentBudget = maxBytes - markerBytes;
  const prefix = utf8Prefix(value, Math.floor(contentBudget * 0.75));
  const prefixBytes = Buffer.byteLength(prefix, 'utf8');
  const suffix = utf8Suffix(value, contentBudget - prefixBytes);
  const text = `${prefix}${marker}${suffix}`;
  return {
    text,
    originalBytes,
    sentBytes: Buffer.byteLength(text, 'utf8'),
    truncated: true,
    sha256,
  };
}

function normalizeKimiFinishReason(reason: string | null): string | null {
  return reason === 'length' ? 'max_tokens' : reason;
}

function markToolEffectsCommitted<T>(error: T): T {
  if (error !== null && (typeof error === 'object' || typeof error === 'function')) {
    (error as { toolEffectsCommitted?: boolean }).toolEffectsCommitted = true;
  }
  return error;
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([key, entry]) => [key, canonicalize(entry)]),
    );
  }
  return value;
}

function stableStringify(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}

function hashText(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

export function applyKimiRepeatGuard(
  tracker: KimiRepeatTracker,
  toolName: string,
  args: Record<string, unknown>,
  toolResultText: string,
): { text: string; warning: boolean } {
  const signature = `${toolName}:${stableStringify(args)}`;
  const resultHash = hashText(toolResultText);
  if (signature === tracker.signature && resultHash === tracker.resultHash) {
    tracker.consecutive += 1;
  } else {
    tracker.signature = signature;
    tracker.resultHash = resultHash;
    tracker.consecutive = 1;
  }
  if (tracker.consecutive >= 5) {
    throw new KimiProviderError(
      'unknown',
      'kimi_repeated_tool_call: identical call and result repeated 5 times',
    );
  }
  if (tracker.consecutive >= 3) {
    return {
      warning: true,
      text:
        `Error: no new information. This exact call returned identical output ` +
        `${tracker.consecutive} times. Change approach, request different evidence, or conclude.`,
    };
  }
  return { text: toolResultText, warning: false };
}

export function mapKimiEffort(effort: EffortLevel): 'low' | 'high' | 'max' {
  switch (effort) {
    case 'low': return 'low';
    case 'medium':
    case 'high': return 'high';
    case 'xhigh':
    case 'max': return 'max';
  }
}

export function estimateKimiCost(
  surface: KimiSurface,
  usage: { prompt: number; completion: number; cached: number },
): number {
  // Membership usage is quota-backed, but retaining the public-platform
  // equivalent makes cross-provider audit accounting comparable.
  void surface;
  const cached = Math.min(Math.max(0, usage.cached), Math.max(0, usage.prompt));
  const uncached = Math.max(0, usage.prompt - cached);
  return (cached / 1_000_000) * 0.30 +
    (uncached / 1_000_000) * 3.00 +
    (Math.max(0, usage.completion) / 1_000_000) * 15.00;
}

function streamUsage(chunk: Record<string, unknown>): KimiStreamAccumulator['usage'] {
  const usage = chunk.usage;
  if (!usage || typeof usage !== 'object') return null;
  const record = usage as Record<string, unknown>;
  const details = record.prompt_tokens_details;
  const detailRecord = details && typeof details === 'object'
    ? details as Record<string, unknown>
    : {};
  return {
    promptTokens: typeof record.prompt_tokens === 'number' ? record.prompt_tokens : 0,
    completionTokens: typeof record.completion_tokens === 'number' ? record.completion_tokens : 0,
    cachedTokens: typeof detailRecord.cached_tokens === 'number'
      ? detailRecord.cached_tokens
      : typeof record.cached_tokens === 'number' ? record.cached_tokens : 0,
  };
}

export async function accumulateKimiStream(
  stream: AsyncIterable<unknown>,
  idleTimeoutMs: number,
  controller: AbortController,
  onActivity?: () => void,
): Promise<KimiStreamAccumulator> {
  const accumulator = emptyAccumulator();
  const iterator = stream[Symbol.asyncIterator]();
  try {
    for (;;) {
      const idleTimer = setTimeout(() => {
        controller.abort(new KimiProviderError(
          'timeout',
          `idle timeout: no Kimi stream event for ${idleTimeoutMs}ms`,
        ));
      }, idleTimeoutMs);
      const next = await waitForKimiOperation(() => iterator.next(), controller.signal)
        .finally(() => { if (idleTimer) clearTimeout(idleTimer); });
      if (next.done) break;
      onActivity?.();
      if (!next.value || typeof next.value !== 'object') continue;
      const chunk = next.value as Record<string, unknown>;
      if (typeof chunk.id === 'string') accumulator.completionId = chunk.id;
      const choices = Array.isArray(chunk.choices) ? chunk.choices : [];
      const choice = choices[0] && typeof choices[0] === 'object'
        ? choices[0] as Record<string, unknown>
        : undefined;
      const delta = choice?.delta && typeof choice.delta === 'object'
        ? choice.delta as Record<string, unknown>
        : undefined;
      if (typeof delta?.reasoning_content === 'string') accumulator.reasoning += delta.reasoning_content;
      if (typeof delta?.content === 'string') accumulator.content += delta.content;
      if (typeof delta?.refusal === 'string' && delta.refusal) accumulator.refusal = delta.refusal;
      const fragments = Array.isArray(delta?.tool_calls) ? delta.tool_calls : [];
      for (const fragment of fragments) {
        if (!fragment || typeof fragment !== 'object') continue;
        const record = fragment as Record<string, unknown>;
        const index = typeof record.index === 'number' ? record.index : 0;
        const slot = accumulator.toolCalls.get(index) ?? { id: '', name: '', args: '' };
        if (typeof record.id === 'string' && record.id) slot.id = record.id;
        const fn = record.function && typeof record.function === 'object'
          ? record.function as Record<string, unknown>
          : {};
        if (typeof fn.name === 'string') slot.name += fn.name;
        if (typeof fn.arguments === 'string') slot.args += fn.arguments;
        accumulator.toolCalls.set(index, slot);
      }
      if (typeof choice?.finish_reason === 'string') accumulator.finishReason = choice.finish_reason;
      const usage = streamUsage(chunk);
      if (usage) accumulator.usage = usage;
    }
    return accumulator;
  } catch (error) {
    if (error !== null && typeof error === 'object') {
      (error as { kimiPartialDiagnostics?: KimiPartialDiagnostics }).kimiPartialDiagnostics = {
        partialContentChars: accumulator.content.length,
        partialReasoningChars: accumulator.reasoning.length,
        partialToolFragments: accumulator.toolCalls.size,
        partialToolArgumentChars: [...accumulator.toolCalls.values()]
          .reduce((sum, fragment) => sum + fragment.args.length, 0),
        ...(accumulator.completionId ? { completionId: accumulator.completionId } : {}),
      };
    }
    throw error;
  } finally {
    if (controller.signal.aborted && iterator.return) {
      // A transport may ignore cancellation; do not wait on its cleanup.
      void Promise.resolve().then(() => iterator.return!()).catch(() => {});
    }
  }
}

/** Bound every pending operation even when an injected transport ignores abort. */
function waitForKimiOperation<T>(operation: () => Promise<T>, signal: AbortSignal): Promise<T> {
  const abortError = (): Error => signal.reason instanceof KimiProviderError
    ? signal.reason
    : Object.assign(new Error('Kimi request aborted by caller'), { name: 'AbortError' });
  if (signal.aborted) return Promise.reject(abortError());
  return new Promise<T>((resolve, reject) => {
    const abort = () => reject(abortError());
    signal.addEventListener('abort', abort, { once: true });
    Promise.resolve().then(() => {
      if (signal.aborted) throw abortError();
      return operation();
    }).then(resolve, reject).finally(() => signal.removeEventListener('abort', abort));
  });
}

/**
 * Apply the ordinary Kimi inactivity budget while waiting for the initial
 * response. `accumulateKimiStream` owns the same budget after the stream has
 * started; without this first-response guard a silent request waits for the
 * much longer absolute call deadline.
 */
async function waitForKimiInitialResponse<T>(
  operation: () => Promise<T>,
  idleTimeoutMs: number,
  controller: AbortController,
): Promise<T> {
  const idleTimer = setTimeout(() => {
    controller.abort(new KimiProviderError(
      'timeout',
      `idle timeout: no Kimi initial response for ${idleTimeoutMs}ms`,
    ));
  }, idleTimeoutMs);
  try {
    return await waitForKimiOperation(operation, controller.signal);
  } finally {
    clearTimeout(idleTimer);
  }
}

function toolCallsFromAccumulator(accumulator: KimiStreamAccumulator): KimiToolCall[] {
  return [...accumulator.toolCalls.entries()]
    .sort(([left], [right]) => left - right)
    .map(([, value]) => value)
    .filter((value) => value.id && value.name)
    .map((value) => ({
      id: value.id,
      type: 'function' as const,
      function: { name: value.name, arguments: value.args },
    }));
}

export function buildKimiAssistantMessage(accumulator: KimiStreamAccumulator): Record<string, unknown> {
  const toolCalls = toolCallsFromAccumulator(accumulator);
  return {
    role: 'assistant',
    content: accumulator.content || null,
    // Protocol state required by K3 multi-turn calls. It is intentionally
    // absent from ModelCallResult and every report-facing output.
    reasoning_content: accumulator.reasoning,
    ...(toolCalls.length > 0 ? { tool_calls: toolCalls } : {}),
  };
}

export function detectKimiRefusal(
  accumulator: KimiStreamAccumulator,
  options: { allowTextHeuristic?: boolean } = {},
): 'content_filter' | 'refusal' | null {
  if (accumulator.finishReason === 'content_filter' || accumulator.finishReason === 'content-filter') {
    return 'content_filter';
  }
  if (accumulator.refusal) return 'refusal';
  if (
    options.allowTextHeuristic !== false &&
    accumulator.toolCalls.size === 0 &&
    accumulator.content.length < 600 &&
    /\b(can(?:not|'?t)|unable to|must decline|not able to)\b/i.test(accumulator.content)
  ) return 'refusal';
  return null;
}

function responseAccumulator(response: unknown): KimiStreamAccumulator {
  if (!response || typeof response !== 'object') {
    throw new KimiProviderError('protocol', 'Kimi returned a non-object response');
  }
  const record = response as Record<string, unknown>;
  const choices = Array.isArray(record.choices) ? record.choices : [];
  const choice = choices[0] && typeof choices[0] === 'object'
    ? choices[0] as Record<string, unknown>
    : undefined;
  if (!choice) throw new KimiProviderError('protocol', 'Kimi returned an empty choices array');
  const message = choice.message && typeof choice.message === 'object'
    ? choice.message as Record<string, unknown>
    : {};
  const accumulator = emptyAccumulator();
  accumulator.completionId = typeof record.id === 'string' ? record.id : null;
  accumulator.reasoning = typeof message.reasoning_content === 'string' ? message.reasoning_content : '';
  accumulator.content = typeof message.content === 'string' ? message.content : '';
  accumulator.refusal = typeof message.refusal === 'string' ? message.refusal : null;
  accumulator.finishReason = typeof choice.finish_reason === 'string' ? choice.finish_reason : null;
  const calls = Array.isArray(message.tool_calls) ? message.tool_calls : [];
  calls.forEach((call, index) => {
    if (!call || typeof call !== 'object') return;
    const callRecord = call as Record<string, unknown>;
    const fn = callRecord.function && typeof callRecord.function === 'object'
      ? callRecord.function as Record<string, unknown>
      : {};
    accumulator.toolCalls.set(index, {
      id: typeof callRecord.id === 'string' ? callRecord.id : '',
      name: typeof fn.name === 'string' ? fn.name : '',
      args: typeof fn.arguments === 'string' ? fn.arguments : '',
    });
  });
  accumulator.usage = streamUsage(record);
  return accumulator;
}

function structuredOutput(schema: Record<string, unknown>): Record<string, unknown> {
  return {
    type: 'json_schema',
    json_schema: {
      name: 'argus_output',
      strict: true,
      schema: normalizeJsonSchemaForOpenAI(schema),
    },
  };
}

/**
 * Accept presentation-only wrappers that do not alter the JSON value. Prose,
 * multiple values, and truncated payloads remain protocol failures.
 */
function parseToolOutputJson(text: string): unknown {
  let candidate = text.replace(/^\uFEFF/, '').trim();
  const fenced = /^```(?:json)?[ \t]*\r?\n([\s\S]*?)\r?\n```$/i.exec(candidate);
  if (fenced) candidate = fenced[1].trim();
  return JSON.parse(candidate);
}

/** Tool turns stay unconstrained; only the final answer must match this snapshot. */
function toolOutputContract(schema: Record<string, unknown>): { instruction: string; validate(text: string): void } {
  try {
    const snapshot = structuredClone(schema);
    const Validator = snapshot.$schema === 'https://json-schema.org/draft/2020-12/schema' ? Ajv2020 : Ajv;
    const validator = new Validator({ strictSchema: true, strictTypes: false, strictTuples: false,
      strictRequired: false, useDefaults: false, coerceTypes: false, removeAdditional: false, ownProperties: true, logger: false });
    addFormats.default(validator);
    // Synchronous compilation never retrieves external references. Unsupported
    // dialects, unresolved references and unknown validation keywords fail here.
    const check = validator.compile(snapshot);
    if (Reflect.get(check, '$async')) throw new Error('Asynchronous output schemas are unsupported');
    return {
      instruction: '\n\nThe final answer must be JSON matching the following schema. '
        + 'This constraint applies only to the final answer, not to tool calls or intermediate messages. '
        + 'Use the registered tools when evidence is needed before answering.\n' + JSON.stringify(snapshot),
      validate(text: string): void {
        let value: unknown;
        try { value = parseToolOutputJson(text); }
        catch { throw new KimiProviderError('protocol', 'Kimi final answer is not valid JSON'); }
        if (!check(value)) throw new KimiProviderError('protocol', 'Kimi final answer violated the requested JSON Schema');
      },
    };
  } catch {
    throw new KimiProviderError('protocol', 'Kimi output schema could not be compiled for final-answer validation');
  }
}

function isJsonText(text: string): boolean {
  try { parseToolOutputJson(text); return true; } catch { return false; }
}

export class KimiProvider implements ModelProvider {
  readonly name = 'kimi';

  private clientPromise: Promise<KimiClientLike> | null = null;
  private clientSignature: string | null = null;
  private readonly standaloneFilterCircuit = new KimiLaneFilterCircuitBreaker();
  private readonly standaloneQuotaCircuits = new Map<KimiSurface, KimiQuotaCircuitBreaker>();
  private readonly dependencies: Required<KimiProviderDependencies>;
  private readonly standardContextTransport: boolean;

  constructor(dependencies: KimiProviderDependencies = {}) {
    this.standardContextTransport = dependencies.createClient === undefined;
    this.dependencies = {
      loadConfig: dependencies.loadConfig ?? ((role) => loadKimiConfig(role)),
      createClient: dependencies.createClient ?? (async (config) => {
        const OpenAI = (await import('openai')).default;
        return new OpenAI({
          apiKey: config.apiKey,
          baseURL: config.baseUrl,
          maxRetries: 0,
          // The provider-owned deadline must be the physical request deadline;
          // otherwise the SDK's shorter default silently wins first.
          timeout: config.absoluteTimeoutMs,
          defaultHeaders: { 'User-Agent': ARGUS_USER_AGENT },
        }) as unknown as KimiClientLike;
      }),
    };
  }

  contextCapacityTrusted(model: string, role: ProviderRole): boolean {
    if (!this.standardContextTransport) return false;
    try {
      const config = this.dependencies.loadConfig(role);
      const endpoints = config.surface === 'kimi-code'
        ? ['https://api.kimi.com/coding/v1']
        : ['https://api.moonshot.ai/v1', 'https://api.moonshot.cn/v1'];
      return endpoints.includes(config.baseUrl) && KIMI_SURFACE_DEFAULTS[config.surface].models.includes(model) &&
        Number.isSafeInteger(config.maxCompletionTokens) && config.maxCompletionTokens > 0;
    } catch {
      return false;
    }
  }

  supportsModel(model: string): boolean {
    // Surface-specific compatibility is checked after loading the selected
    // credential profile in call(). Router capability checks must not depend
    // on ambient credentials or reject an injected/test configuration early.
    return Object.values(KIMI_SURFACE_DEFAULTS)
      .some((surface) => surface.models.includes(model));
  }

  supportsEffort(): boolean { return true; }
  supportsBuiltInTools(): boolean { return false; }
  supportsStructuredOutput(): boolean { return true; }
  supportsCustomTools(): boolean { return true; }
  supportsMcpServers(): boolean { return false; }
  supportsNativeFileInspection(): boolean { return false; }
  supportsInspectionAuthority(): boolean { return true; }

  isAvailable(): boolean {
    try {
      const surface = inferKimiSurface();
      return surface === 'kimi-code'
        ? Boolean(process.env.KIMI_CODE_API_KEY?.trim())
        : Boolean(process.env.MOONSHOT_API_KEY?.trim());
    } catch {
      return false;
    }
  }

  validateConfiguration(model: string, role: ProviderRole): void {
    const config = this.dependencies.loadConfig(role);
    const supported = KIMI_SURFACE_DEFAULTS[config.surface].models;
    if (!supported.includes(model)) {
      throw new KimiConfigError(
        `[kimi] model '${model}' is not available on the selected '${config.surface}' surface; ` +
        `choose one of: ${supported.join(', ')}`,
      );
    }
  }

  defaultModelForRole(role: ProviderRole): string {
    return defaultKimiModelForRole(role);
  }

  effectiveEffort(_model: string, requested: EffortLevel): EffortLevel {
    return mapKimiEffort(requested);
  }

  classifyError(err: unknown, model: string): ProviderFailure {
    if (err !== null && typeof err === 'object' &&
      (err as { name?: unknown }).name === 'AbortError') {
      return classifyProviderError(err, 'kimi', model);
    }
    const classified = classifyKimiError(err);
    const byKind: Record<typeof classified.kind, Pick<ProviderFailure, 'kind' | 'retryableSameProvider' | 'fallbackEligible'>> = {
      content_filter: { kind: 'content_filter', retryableSameProvider: false, fallbackEligible: true },
      config: { kind: 'capability_mismatch', retryableSameProvider: false, fallbackEligible: false },
      protocol: { kind: 'schema_contract', retryableSameProvider: false, fallbackEligible: false },
      invalid_request: { kind: 'invalid_request', retryableSameProvider: false, fallbackEligible: false },
      context_length: { kind: 'context_length', retryableSameProvider: false, fallbackEligible: false },
      quota_exhausted: { kind: 'quota_exhausted', retryableSameProvider: false, fallbackEligible: true },
      auth: { kind: 'authentication', retryableSameProvider: false, fallbackEligible: true },
      rate_limit: { kind: 'rate_limit', retryableSameProvider: true, fallbackEligible: true },
      server: { kind: 'provider_unavailable', retryableSameProvider: true, fallbackEligible: true },
      timeout: { kind: 'deadline_exceeded', retryableSameProvider: false, fallbackEligible: true },
      network: { kind: 'transport', retryableSameProvider: true, fallbackEligible: true },
      unknown: { kind: 'provider_internal', retryableSameProvider: false, fallbackEligible: true },
    };
    const policy = byKind[classified.kind];
    const generic = classifyProviderError(err, 'kimi', model);
    return {
      ...generic,
      ...policy,
      provider: 'kimi',
      model,
      message: classified.message,
      terminationStage: classified.terminationStage ?? generic.terminationStage,
      diagnostics: redactDiagnostics({
        status: classified.status,
        request_id: classified.requestId,
        completion_id: classified.completionId,
        kimi_error_kind: classified.kind,
        blocked_by_circuit: classified instanceof KimiCircuitOpenError || classified instanceof KimiQuotaCircuitOpenError,
        partial_content_chars: classified.partial?.partialContentChars,
        partial_reasoning_chars: classified.partial?.partialReasoningChars,
        partial_tool_fragments: classified.partial?.partialToolFragments,
        partial_tool_argument_chars: classified.partial?.partialToolArgumentChars,
        partial_completion_id: classified.partial?.completionId,
        raw_output_ref: classified.rawOutputRef,
      }),
    };
  }

  async call(
    options: ModelCallOptions,
    tracer?: Tracer,
    parentSpanId?: string,
  ): Promise<ModelCallResult> {
    const spanId = tracer && parentSpanId
      ? tracer.startSpan('agent_call', options.callName, parentSpanId)
      : undefined;
    let config: KimiProviderConfig | undefined;
    let quotaCircuit: KimiQuotaCircuitBreaker | undefined;
    const lane = kimiLane(options.callName);
    const filterCircuit = this.filterCircuit();
    try {
      config = this.dependencies.loadConfig(options.callName);
      quotaCircuit = this.quotaCircuit(config.surface);
      if (quotaCircuit.isOpen()) {
        quotaCircuit.recordBlocked();
        throw new KimiQuotaCircuitOpenError(config.surface);
      }
      if (filterCircuit.isOpen(lane)) {
        filterCircuit.recordBlocked(lane);
        throw new KimiCircuitOpenError(lane);
      }
      if (!KIMI_SURFACE_DEFAULTS[config.surface].models.includes(options.model)) {
        throw new KimiConfigError(
          `[kimi] model '${options.model}' is incompatible with configured surface ${config.surface}`,
        );
      }
      const result = await this.execute(options, { ...config, model: options.model }, tracer);
      if (result.stopReason === 'content_filter') {
        filterCircuit.record(lane, true);
      } else if (result.stopReason !== 'transport_interrupted') {
        filterCircuit.record(lane, false);
      }
      if (spanId && tracer) {
        tracer.endSpan(spanId, {
          ...providerCorrelationAttributes(options),
          model: options.model,
          provider: 'kimi',
          surface: config.surface,
          lane,
          call_name: options.callName,
          requested_effort: options.effort ?? null,
          effective_effort: mapKimiEffort(options.effort ?? DEFAULT_KIMI_EFFORT),
          token_usage: result.usage,
          cost_usd: result.costUsd,
          stop_reason: result.stopReason,
          content_filtered: result.stopReason === 'content_filter',
          filtered_at_turn: result.diagnostics?.filtered_at_turn ?? null,
          interrupted_at_turn: result.diagnostics?.interrupted_at_turn ?? null,
          interruption_kind: result.diagnostics?.interruption_kind ?? null,
          filter_circuit: filterCircuit.snapshot(lane),
          completion_id: result.diagnostics?.completion_id ?? null,
          requests_dispatched: result.diagnostics?.requests_dispatched ?? null,
          tool_results_truncated: result.diagnostics?.tool_results_truncated ?? 0,
          max_history_bytes_estimate: result.diagnostics?.max_history_bytes_estimate ?? null,
          max_request_bytes_estimate: result.diagnostics?.max_request_bytes_estimate ?? null,
          history_size_warning: result.diagnostics?.history_size_warning ?? false,
          num_turns: result.numTurns,
          providerDiagnostics: projectProviderDiagnostics(result.diagnostics),
        });
      }
      return result;
    } catch (error) {
      const failure = this.classifyError(error, options.model);
      if (failure.kind === 'quota_exhausted' && !(error instanceof KimiQuotaCircuitOpenError)) {
        quotaCircuit?.recordExhausted();
      }
      if (failure.kind === 'content_filter' && !(error instanceof KimiCircuitOpenError)) {
        filterCircuit.record(lane, true);
      }
      if (spanId && tracer) {
        tracer.endSpan(spanId, {
          ...providerCorrelationAttributes(options),
          provider: 'kimi',
          surface: config?.surface ?? null,
          lane,
          call_name: options.callName,
          error: failure.message,
          failure_kind: failure.kind,
          providerDiagnostics: projectProviderDiagnostics(failure.diagnostics),
          timeout_occurred: failure.kind === 'deadline_exceeded' || failure.kind === 'startup_timeout',
          request_id: failure.diagnostics?.request_id ?? null,
          completion_id: failure.diagnostics?.completion_id ?? null,
          partial_content_chars: failure.diagnostics?.partial_content_chars ?? 0,
          partial_reasoning_chars: failure.diagnostics?.partial_reasoning_chars ?? 0,
          partial_tool_fragments: failure.diagnostics?.partial_tool_fragments ?? 0,
          raw_output_ref: failure.diagnostics?.raw_output_ref ?? null,
          blocked_by_circuit: error instanceof KimiCircuitOpenError || error instanceof KimiQuotaCircuitOpenError,
          filter_circuit: filterCircuit.snapshot(lane),
          quota_circuit: quotaCircuit?.snapshot() ?? null,
        });
      }
      throw attachProviderFailure(error, failure);
    }
  }

  private filterCircuit(): KimiLaneFilterCircuitBreaker {
    const auditState = getAuditRuntimeState();
    if (!auditState) return this.standaloneFilterCircuit;
    const key = 'kimi:lane-filter-circuit';
    const existing = auditState.providerState?.get(key);
    if (existing instanceof KimiLaneFilterCircuitBreaker) return existing;
    const circuit = new KimiLaneFilterCircuitBreaker();
    if (!auditState.providerState) auditState.providerState = new Map();
    auditState.providerState.set(key, circuit);
    return circuit;
  }

  private quotaCircuit(surface: KimiSurface): KimiQuotaCircuitBreaker {
    const auditState = getAuditRuntimeState();
    if (!auditState) {
      const existing = this.standaloneQuotaCircuits.get(surface);
      if (existing) return existing;
      const circuit = new KimiQuotaCircuitBreaker();
      this.standaloneQuotaCircuits.set(surface, circuit);
      return circuit;
    }
    const key = `kimi:quota-circuit:${surface}`;
    const existing = auditState.providerState?.get(key);
    if (existing instanceof KimiQuotaCircuitBreaker) return existing;
    const circuit = new KimiQuotaCircuitBreaker();
    if (!auditState.providerState) auditState.providerState = new Map();
    auditState.providerState.set(key, circuit);
    return circuit;
  }

  private buildTools(options: ModelCallOptions): ToolDefinition[] {
    return [...(options.tools ?? []), ...inspectionToolsForCall(options)];
  }

  private async getClient(config: KimiProviderConfig): Promise<KimiClientLike> {
    const signature = `${config.surface}\u0000${config.baseUrl}\u0000${config.apiKey}`;
    if (!this.clientPromise || signature !== this.clientSignature) {
      this.clientSignature = signature;
      this.clientPromise = Promise.resolve(this.dependencies.createClient(config));
    }
    return this.clientPromise;
  }

  private async execute(
    options: ModelCallOptions,
    config: KimiProviderConfig,
    tracer?: Tracer,
  ): Promise<ModelCallResult> {
    const startMs = Date.now();
    const controller = new AbortController();
    const tools = this.buildTools(options);
    const finalOutput = tools.length > 0 && options.outputSchema ? toolOutputContract(options.outputSchema) : undefined;
    const toolHandlers = new Map(tools.map((tool) => [tool.name, tool.handler]));
    const apiTools: KimiToolDefinition[] = tools.map((tool) => ({
      type: 'function',
      function: {
        name: tool.name,
        description: tool.description,
        parameters: tool.inputSchema,
      },
    }));
    const messages: Array<Record<string, unknown>> = [
      { role: 'system', content: options.systemPrompt + (finalOutput?.instruction ?? '') },
      { role: 'user', content: joinCacheableUserPrompt(options) },
    ];
    const allToolCalls: ToolCallRecord[] = [];
    const repeat: KimiRepeatTracker = { signature: '', resultHash: '', consecutive: 0 };
    let promptTokens = 0;
    let completionTokens = 0;
    let cachedTokens = 0;
    let requestsDispatched = 0;
    let lastText = '';
    let stopReason: string | null = null;
    let turnCount = 0;
    let lastCompletionId: string | null = null;
    let repeatedWarnings = 0;
    let filteredAtTurn: number | null = null;
    let interruptedAtTurn: number | null = null;
    let interruptionKind: string | null = null;
    let interruptionRequestId: string | null = null;
    let partialDiagnostics: KimiPartialDiagnostics | undefined;
    let toolResultsTruncated = 0;
    let toolResultOriginalBytes = 0;
    let toolResultSentBytes = 0;
    let lastHistoryBytes = 0;
    let maxHistoryBytes = 0;
    let lastRequestBytes = 0;
    let maxRequestBytes = 0;
    const toolSchemaBytes = Buffer.byteLength(JSON.stringify(apiTools), 'utf8');

    const buildResult = (): ModelCallResult => ({
      text: lastText,
      toolCalls: allToolCalls,
      costUsd: estimateKimiCost(config.surface, {
        prompt: promptTokens,
        completion: completionTokens,
        cached: cachedTokens,
      }),
      usage: {
        input_tokens: promptTokens,
        output_tokens: completionTokens,
        ...(cachedTokens > 0 ? { cache_read_input_tokens: cachedTokens } : {}),
      },
      durationMs: Date.now() - startMs,
      stopReason,
      sessionId: null,
      numTurns: turnCount,
      providerStatus: stopReason,
      diagnostics: {
        api: config.streaming ? 'chat-stream' : 'chat',
        surface: config.surface,
        lane: kimiLane(options.callName),
        tool_calls: allToolCalls.length,
        requests_dispatched: requestsDispatched,
        cached_tokens: cachedTokens,
        repeated_call_warnings: repeatedWarnings,
        filtered_at_turn: filteredAtTurn,
        interrupted_at_turn: interruptedAtTurn,
        interruption_kind: interruptionKind,
        interruption_request_id: interruptionRequestId,
        completion_id: lastCompletionId,
        partial_content_chars: partialDiagnostics?.partialContentChars,
        partial_reasoning_chars: partialDiagnostics?.partialReasoningChars,
        partial_tool_fragments: partialDiagnostics?.partialToolFragments,
        partial_tool_argument_chars: partialDiagnostics?.partialToolArgumentChars,
        partial_completion_id: partialDiagnostics?.completionId,
        tool_results_truncated: toolResultsTruncated,
        tool_result_original_bytes: toolResultOriginalBytes,
        tool_result_sent_bytes: toolResultSentBytes,
        tool_schema_bytes: toolSchemaBytes,
        history_bytes_estimate: lastHistoryBytes,
        max_history_bytes_estimate: maxHistoryBytes,
        request_bytes_estimate: lastRequestBytes,
        max_request_bytes_estimate: maxRequestBytes,
        history_size_warning: maxHistoryBytes >= config.historyWarningBytes,
      },
    });

    const unlinkExternalAbort = linkAbortSignal(controller, options.signal);
    const absoluteTimer = setTimeout(() => {
      controller.abort(new KimiProviderError(
        'timeout',
        `absolute timeout: Kimi call exceeded ${config.absoluteTimeoutMs}ms`,
      ));
    }, Math.max(0, config.absoluteTimeoutMs - (Date.now() - startMs)));
    try {
      const maxTurns = options.maxTurns ?? 1;
      for (let turn = 0; turn < maxTurns; turn++) {
        turnCount++;
        const requestBody: Record<string, unknown> = {
          model: config.model,
          messages,
          max_completion_tokens: config.maxCompletionTokens,
          stream: config.streaming,
          ...(config.streaming ? { stream_options: { include_usage: true } } : {}),
          ...(apiTools.length > 0 ? { tools: apiTools, tool_choice: 'auto' } : {}),
          reasoning_effort: mapKimiEffort(options.effort ?? DEFAULT_KIMI_EFFORT),
          ...(options.outputSchema && !finalOutput ? { response_format: structuredOutput(options.outputSchema) } : {}),
        };
        lastHistoryBytes = Buffer.byteLength(JSON.stringify(messages), 'utf8');
        maxHistoryBytes = Math.max(maxHistoryBytes, lastHistoryBytes);
        lastRequestBytes = Buffer.byteLength(JSON.stringify(requestBody), 'utf8');
        maxRequestBytes = Math.max(maxRequestBytes, lastRequestBytes);

        let accumulator: KimiStreamAccumulator;
        let responseStarted = false;
        try {
          const client = await waitForKimiOperation(() => this.getClient(config), controller.signal);
          accumulator = await observeProviderRequest(
            options,
            {
              operation: config.streaming
                ? 'chat.completions.create.stream'
                : 'chat.completions.create',
              visibility: 'direct',
            },
            async () => {
              requestsDispatched++;
              const response = await waitForKimiInitialResponse(
                () => client.chat.completions.create(requestBody, {
                  signal: controller.signal,
                }),
                config.idleTimeoutMs,
                controller,
              );
              responseStarted = true;
              return config.streaming
                ? await accumulateKimiStream(
                    response as AsyncIterable<unknown>,
                    config.idleTimeoutMs,
                    controller,
                    options.onActivity,
                  )
                : responseAccumulator(response);
            },
            (value) => ({
              providerRequestId: value.completionId ?? undefined,
              ...(value.usage
                ? {
                    usage: {
                      input_tokens: value.usage.promptTokens,
                      output_tokens: value.usage.completionTokens,
                      ...(value.usage.cachedTokens > 0
                        ? { cache_read_input_tokens: value.usage.cachedTokens }
                        : {}),
                    },
                    costUsd: estimateKimiCost(config.surface, {
                      prompt: value.usage.promptTokens,
                      completion: value.usage.completionTokens,
                      cached: value.usage.cachedTokens,
                    }),
                  }
                : {}),
            }),
          );
        } catch (rawError) {
          if (options.signal?.aborted) {
            throw Object.assign(new Error('Kimi request aborted by caller'), { name: 'AbortError' });
          }
          if (controller.signal.aborted && controller.signal.reason instanceof KimiProviderError) {
            const timedFailure = controller.signal.reason;
            timedFailure.terminationStage = turnCount > 1 || allToolCalls.length > 0 || Boolean(lastText)
              ? 'after_partial_output'
              : 'before_output';
            throw timedFailure;
          }
          const classified = classifyKimiError(rawError);
          partialDiagnostics = classified.partial;
          classified.terminationStage = turnCount > 1 || allToolCalls.length > 0 || Boolean(lastText)
            || Boolean(partialDiagnostics && (partialDiagnostics.partialContentChars > 0
              || partialDiagnostics.partialReasoningChars > 0 || partialDiagnostics.partialToolFragments > 0))
            ? 'after_partial_output' : !responseStarted || partialDiagnostics !== undefined ? 'before_output' : 'unknown';
          if (
            classified instanceof KimiContentFilterError &&
            turnCount > 1 &&
            (allToolCalls.length > 0 || lastText)
          ) {
            stopReason = 'content_filter';
            filteredAtTurn = turnCount;
            return buildResult();
          }
          if (
            isKimiRetryable(classified) &&
            turnCount > 1 &&
            (allToolCalls.length > 0 || lastText)
          ) {
            stopReason = 'transport_interrupted';
            interruptedAtTurn = turnCount;
            interruptionKind = classified.kind;
            interruptionRequestId = classified.requestId ?? null;
            return buildResult();
          }
          throw classified;
        }

        if (accumulator.usage) {
          promptTokens += accumulator.usage.promptTokens;
          completionTokens += accumulator.usage.completionTokens;
          cachedTokens += accumulator.usage.cachedTokens;
        }
        if (accumulator.completionId) lastCompletionId = accumulator.completionId;

        const refusal = detectKimiRefusal(accumulator, {
          allowTextHeuristic: !options.outputSchema || Boolean(finalOutput && accumulator.finishReason === 'stop' && !isJsonText(accumulator.content)),
        });
        if (refusal === 'content_filter') {
          if (turnCount > 1 && (allToolCalls.length > 0 || lastText)) {
            stopReason = 'content_filter';
            filteredAtTurn = turnCount;
            return buildResult();
          }
          throw new KimiContentFilterError(
            'Kimi filtered the first response before a complete turn was available',
            400,
            undefined,
            { completionId: accumulator.completionId ?? undefined },
          );
        }
        if (refusal === 'refusal') {
          lastText = accumulator.refusal ?? accumulator.content;
          stopReason = 'refusal';
          break;
        }

        if (accumulator.content) lastText = accumulator.content;
        stopReason = normalizeKimiFinishReason(accumulator.finishReason);
        const toolCalls = toolCallsFromAccumulator(accumulator);
        const toolCallIds = new Set(toolCalls.map((toolCall) => toolCall.id));
        if (
          accumulator.toolCalls.size !== toolCalls.length ||
          toolCallIds.size !== toolCalls.length ||
          (accumulator.finishReason === 'tool_calls' && toolCalls.length === 0)
        ) {
          throw new KimiProviderError(
            'protocol',
            'Kimi returned incomplete or duplicate tool-call fragments',
            undefined,
            undefined,
            { completionId: accumulator.completionId ?? undefined },
          );
        }
        if (toolCalls.length === 0) {
          if (!accumulator.content.trim() && stopReason !== 'max_tokens') {
            throw new KimiProviderError(
              'protocol',
              'Kimi returned an empty terminal response',
              undefined,
              undefined,
              { completionId: accumulator.completionId ?? undefined },
            );
          }
          if (finalOutput && stopReason !== 'max_tokens') {
            try {
              if (stopReason !== 'stop') {
                throw new KimiProviderError('protocol', 'Kimi structured answer lacks a terminal finish reason');
              }
              finalOutput.validate(accumulator.content);
            } catch (error) {
              if (error instanceof KimiProviderError) {
                error.terminationStage = 'terminal_validation';
                error.completionId ??= accumulator.completionId ?? undefined;
                if (tracer) {
                  error.rawOutputRef = tracer.captureRawArtifact(accumulator.content, 'text/plain');
                }
              }
              throw error;
            }
          }
          break;
        }

        // Only complete turns enter history; partial/aborted stream text is
        // excluded while bounded counters remain available in diagnostics.
        messages.push(buildKimiAssistantMessage(accumulator));
        for (const toolCall of toolCalls) {
          const name = toolCall.function.name;
          const handler = toolHandlers.get(name);
          let parsedArgs: Record<string, unknown> | null;
          try {
            const parsed = JSON.parse(toolCall.function.arguments || '{}') as unknown;
            parsedArgs = parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
              ? parsed as Record<string, unknown>
              : null;
          } catch {
            parsedArgs = null;
          }

          let toolResultText: string;
          if (!parsedArgs) {
            toolResultText = `Error: malformed JSON arguments for tool '${name}'`;
          } else if (!handler) {
            toolResultText = `Error: unknown tool '${name}'`;
          } else {
            let result: ToolResult;
            try {
              result = await waitForKimiOperation(() => handler(parsedArgs), controller.signal);
            } catch (error) {
              throw markToolEffectsCommitted(error);
            }
            toolResultText = result.content.map((content) => content.text).join('\n');
            allToolCalls.push({ toolName: name, input: parsedArgs });
            try {
              const guarded = applyKimiRepeatGuard(repeat, name, parsedArgs, toolResultText);
              toolResultText = guarded.text;
              if (guarded.warning) repeatedWarnings++;
            } catch (error) {
              throw markToolEffectsCommitted(error);
            }
          }
          const bounded = boundKimiToolResult(toolResultText, config.toolResultMaxBytes);
          toolResultOriginalBytes += bounded.originalBytes;
          toolResultSentBytes += bounded.sentBytes;
          if (bounded.truncated) toolResultsTruncated++;
          messages.push({
            role: 'tool',
            content: bounded.text,
            tool_call_id: toolCall.id,
          });
        }

        if (turn === maxTurns - 1) stopReason = 'max_turns';
      }
      return buildResult();
    } catch (error) {
      // A later request failure must not erase the effects of completed tools.
      throw allToolCalls.length > 0 ? markToolEffectsCommitted(error) : error;
    } finally {
      if (absoluteTimer) clearTimeout(absoluteTimer);
      unlinkExternalAbort();
    }
  }
}
