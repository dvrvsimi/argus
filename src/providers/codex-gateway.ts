/** Trusted, single-call egress gateway. The native worker has no upstream credentials. */
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import type { AddressInfo } from 'node:net';
import type { CodexCredential } from './codex-auth.js';
import type { ModelCallOptions, ModelCallResult, ToolDefinition, ToolResult } from './types.js';
import { codexFailure, record, validateJson } from './codex-protocol.js';
import { attachProviderFailure, classifyProviderError, extractProviderFailure, type ProviderFailureKind } from './outcomes.js';
import { attachDispatchFailureSummary } from './dispatch-admission.js';
import type { TargetInspectionBroker, InspectionEvidenceHandle, InspectionEvidenceSink } from '../inspection/target-inspection.js';

export interface CodexGatewayLimits {
  requestBytes: number;
  responseBytes: number;
  toolResultBytes: number;
}
export const DEFAULT_CODEX_GATEWAY_LIMITS: Readonly<CodexGatewayLimits> = Object.freeze({
  requestBytes: 16 * 1024 * 1024, responseBytes: 32 * 1024 * 1024, toolResultBytes: 1024 * 1024,
});
export interface GatewayResponse {
  status: number;
  body: string;
  contentType: string;
  requestId?: string;
  captured?: boolean;
}
export type CodexUpstream = (path: 'responses' | 'models', body: string | undefined,
  signal: AbortSignal, sink?: InspectionEvidenceSink, onActivity?: () => void) => Promise<GatewayResponse>;

/** Content-free structural account of the most recent inference transport. */
export interface CodexTransportReceipt {
  stage: 'gateway-admission' | 'upstream-dispatch' | 'upstream-response' | 'response-validation' | 'terminal';
  inferenceRequest: number;
  requestBytes: number;
  requestDispatched: boolean;
  responseStarted: boolean;
  responseBytes?: number;
  httpStatus?: number;
  terminalObserved: boolean;
  failureKind?: ProviderFailureKind;
}

/**
 * Hard inactivity cap for the upstream SSE transport. Long-lived codex
 * streams can die silently (no bytes, no FIN/RST — a half-open connection),
 * and without a transport-level cap each dead stream parks its attempt lane
 * until the much longer attempt idle watchdog fires. Kimi already aborts
 * silent streams at 120s; this gives codex the same property. A silent stream
 * fails as typed `transport`, so the runner retries or falls back instead of
 * parking. ARGUS_CODEX_STREAM_IDLE_MS overrides; 0 disables (not advised).
 */
export function codexStreamIdleMs(): number {
  const raw = process.env.ARGUS_CODEX_STREAM_IDLE_MS;
  if (raw === undefined) return 120_000;
  const value = Number(raw);
  if (!Number.isFinite(value)) return 120_000;
  return value > 0 ? value : 0;
}

/** Reject with a typed transport failure if `operation` produces no settlement for the idle budget. */
function raceWithStreamIdle<T>(
  operation: Promise<T>,
  idleMs: number,
  what: string,
  onTimeout?: (failure: Error) => void,
): Promise<T> {
  if (idleMs <= 0) return operation;
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const failure = codexFailure('transport', `Codex upstream ${what} was inactive for ${idleMs}ms`);
      onTimeout?.(failure);
      reject(failure);
    }, idleMs);
    timer.unref?.();
  });
  return Promise.race([operation, timeout]).finally(() => { if (timer) clearTimeout(timer); });
}

async function boundedResponse(
  response: Response,
  limit: number,
  transport: AbortController,
  sink?: InspectionEvidenceSink,
  onActivity?: () => void,
): Promise<string> {
  if (!response.body) return '';
  const idleMs = codexStreamIdleMs();
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  const reader = response.body.getReader();
  try {
    while (true) {
      const result = await raceWithStreamIdle(
        reader.read(),
        idleMs,
        'response stream',
        failure => transport.abort(failure),
      );
      if (result.done) return Buffer.concat(chunks).toString('utf8');
      onActivity?.();
      bytes += result.value.byteLength;
      if (sink && !sink.write(result.value)) throw codexFailure('transport', 'Codex upstream evidence output limit exceeded');
      if (bytes > limit) throw codexFailure('transport', 'Codex upstream output limit exceeded');
      chunks.push(result.value);
    }
  } catch (error) {
    throw attachProviderFailure(error, { ...classifyProviderError(error, 'codex', ''),
      terminationStage: bytes > 0 ? 'after_partial_output' : 'before_output' });
  } finally {
    // Aborting the request controller is the physical cancellation. Reader
    // cancellation is best-effort cleanup and must never reintroduce an
    // unbounded wait after the transport has already been terminated.
    transport.abort();
    void reader.cancel().catch(() => {});
  }
}

/** Fixed native surfaces only: callers cannot turn the gateway into an HTTP proxy. */
export function nativeCodexUpstream(credential: CodexCredential, limit: number, clientVersion?: string): CodexUpstream {
  const allowed = credential.surface === 'chatgpt'
    ? 'https://chatgpt.com/backend-api/codex' : 'https://api.openai.com/v1';
  if (credential.baseUrl !== allowed) throw codexFailure('invalid_request', 'Unsupported Codex credential destination');
  return async (path, body, signal, sink, onActivity) => {
    const query = path === 'models' && credential.surface === 'chatgpt' && clientVersion
      ? `?client_version=${encodeURIComponent(clientVersion)}` : '';
    let response: Response;
    // Time-to-first-byte cap: a fetch whose upstream never sends headers is
    // the same silent-stall shape as a dead mid-stream connection.
    const idleMs = codexStreamIdleMs();
    const transport = new AbortController();
    try { response = await raceWithStreamIdle(fetch(`${allowed}/${path}${query}`, {
      method: path === 'responses' ? 'POST' : 'GET', redirect: 'error',
      signal: AbortSignal.any([signal, transport.signal]),
      headers: { ...credential.headers, 'Content-Type': 'application/json', Accept: path === 'responses' ? 'text/event-stream' : 'application/json',
        'User-Agent': 'argus', originator: 'argus' },
      ...(body === undefined ? {} : { body }),
    }), idleMs, 'response headers', failure => transport.abort(failure)); } catch (error) {
      throw attachProviderFailure(error, { ...classifyProviderError(error, 'codex', ''), terminationStage: 'before_output' });
    }
    onActivity?.();
    return { status: response.status, body: await boundedResponse(response, limit, transport, sink, onActivity), captured: Boolean(sink),
      contentType: response.headers.get('content-type') ?? '', requestId: response.headers.get('x-request-id') ?? undefined };
  };
}

interface ExpectedTool { name: string; arguments: Record<string, unknown>; state: 'ready' | 'running' | 'done'; result?: ToolResult }
interface VerifiedResponse { response: GatewayResponse; tools: Map<string, ExpectedTool>; text: string; usage?: ModelCallResult['usage'] }

function gatewayFailure(kind: ProviderFailureKind, message: string, codexReason: string, itemType?: unknown): Error {
  const error = codexFailure(kind, message);
  attachProviderFailure(error, { ...extractProviderFailure(error)!, diagnostics: { codexReason,
    ...(typeof itemType === 'string' ? { itemTypeSha256: createHash('sha256').update(itemType).digest('hex') } : {}) } });
  return error;
}

/** Compare authorization-bearing fields, not incidental stream metadata. */
function sameResponseItem(left: Record<string, any>, right: Record<string, any>): boolean {
  if (left.type !== right.type || left.id !== right.id) return false;
  if (left.type === 'function_call') return left.call_id === right.call_id && left.name === right.name
    && isDeepStrictEqual(JSON.parse(left.arguments), JSON.parse(right.arguments));
  if (left.type === 'message') return left.role === right.role && isDeepStrictEqual(left.content, right.content);
  return isDeepStrictEqual(left, right);
}

function responseUsage(response: GatewayResponse): ModelCallResult['usage'] | undefined {
  let usage: ModelCallResult['usage'] | undefined;
  for (const line of response.body.split(/\r?\n/)) {
    if (!line.startsWith('data:')) continue;
    try {
      const value = JSON.parse(line.slice(5));
      const counters = value.response?.usage;
      if (counters && [counters.input_tokens, counters.output_tokens].every(n => Number.isSafeInteger(n) && n >= 0)) {
        const cached = counters.input_tokens_details?.cached_tokens;
        usage = { input_tokens: counters.input_tokens, output_tokens: counters.output_tokens,
          ...(Number.isSafeInteger(cached) && cached >= 0 ? { cache_read_input_tokens: cached } : {}) };
      }
    } catch { /* Malformed stream is rejected separately, without echoing its contents. */ }
  }
  return usage;
}

function normalizedToolOutput(output: unknown): unknown {
  if (typeof output === 'string') {
    try {
      const parsed: unknown = JSON.parse(output);
      if (Array.isArray(parsed)) return normalizedToolOutput(parsed);
    } catch { /* A plain text result is not necessarily JSON. */ }
    return [{ type: 'text', text: output }];
  }
  if (!Array.isArray(output)) return undefined;
  return output.map(item => {
    if (!item || !['text', 'input_text', 'inputText'].includes(item.type) || typeof item.text !== 'string') return undefined;
    return { type: 'text', text: item.text };
  });
}

function upstreamFailureKind(value: unknown, fallback: ProviderFailureKind): ProviderFailureKind {
  const code = typeof value === 'string' ? value : '';
  if (['content_filter', 'content_filtered', 'safety_filter'].includes(code)) return 'content_filter';
  if (['policy_refusal', 'refusal', 'policy_violation'].includes(code)) return 'policy_refusal';
  if (['insufficient_quota', 'quota_exhausted', 'billing_hard_limit_reached'].includes(code)) return 'quota_exhausted';
  if (['context_length_exceeded', 'context_length', 'context_window_exceeded'].includes(code)) return 'context_length';
  return fallback;
}

function verifyResponse(response: GatewayResponse, tools: ReadonlyMap<string, ToolDefinition>): VerifiedResponse {
  if (response.status < 200 || response.status >= 300) {
    const kind = response.status === 401 || response.status === 403 ? 'authentication'
      : response.status === 429 ? 'rate_limit' : response.status >= 500 ? 'transport' : 'invalid_request';
    let code: unknown;
    try { const error = JSON.parse(response.body).error; code = error?.code ?? error?.type; } catch { /* No response prose is copied. */ }
    const error = codexFailure(upstreamFailureKind(code, kind), `Codex upstream rejected the request (HTTP ${response.status})`);
    throw attachProviderFailure(error, { ...extractProviderFailure(error)!, terminationStage: 'before_output' });
  }
  const expected = new Map<string, ExpectedTool>();
  let text = '';
  let terminal: Record<string, any> | undefined;
  const completedItems = new Map<number, Record<string, any>>();
  // Buffer and validate the complete response before any worker-side action.
  const events = response.body.split(/\r?\n\r?\n/).filter(Boolean);
  for (const event of events) {
    const data = event.split(/\r?\n/).filter(line => line.startsWith('data:')).map(line => line.slice(5).trim()).join('\n');
    if (!data || data === '[DONE]') continue;
    const value = record(JSON.parse(data));
    const item = value.item;
    if (item && ['response.output_item.added', 'response.output_item.done'].includes(value.type)) {
      if (!['message', 'reasoning', 'function_call'].includes(item.type)) {
        throw gatewayFailure('capability_mismatch', 'Codex upstream requested an unregistered native operation', 'response-item-type', item.type);
      }
      if (item.type === 'function_call' && !tools.has(item.name)) {
        throw codexFailure('capability_mismatch', 'Codex upstream requested an unregistered tool');
      }
      if (value.type === 'response.output_item.done') {
        if (!Number.isSafeInteger(value.output_index) || value.output_index < 0 || completedItems.has(value.output_index)) {
          throw gatewayFailure('schema_contract', 'Codex upstream returned duplicate or invalid completed items', 'response-item-conflict');
        }
        completedItems.set(value.output_index, record(item));
      }
    }
    if (value.type === 'response.failed' || value.type === 'error') {
      const error = value.response?.error ?? value.error ?? value;
      throw codexFailure(upstreamFailureKind(error.code ?? error.type, 'transport'), 'Codex upstream stream reported failure');
    }
    if (value.type === 'response.completed' || value.type === 'response.incomplete') {
      if (terminal) throw codexFailure('schema_contract', 'Codex upstream returned multiple terminal responses');
      terminal = record(value.response);
    }
  }
  if (!terminal || terminal.status !== 'completed' || !Array.isArray(terminal.output)) {
    throw codexFailure(upstreamFailureKind(terminal?.incomplete_details?.reason, 'output_parse'), 'Codex upstream did not produce a complete terminal response');
  }
  // Native callbacks are driven by output_item.done, not by the terminal
  // envelope (which may contain only status and usage). Verify the same items
  // the worker consumes, and reject disagreement before exposing the stream.
  const streamed = [...completedItems].sort(([a], [b]) => a - b);
  if (streamed.some(([index], position) => index !== position)) {
    throw gatewayFailure('schema_contract', 'Codex upstream returned incomplete streamed items', 'response-item-conflict');
  }
  const output = streamed.length ? streamed.map(([, item]) => item) : terminal.output;
  if (streamed.length && terminal.output.length && (terminal.output.length !== output.length
    || terminal.output.some((item: unknown, index: number) => !sameResponseItem(record(item), output[index])))) {
    throw gatewayFailure('schema_contract', 'Codex streamed and terminal output disagree', 'response-item-conflict');
  }
  for (const raw of output) {
    const item = record(raw);
    if (item.type === 'message') {
      if (!Array.isArray(item.content)) throw codexFailure('schema_contract', 'Malformed Codex response message');
      if (item.content.some((entry: any) => entry.type === 'refusal')) throw codexFailure('policy_refusal', 'Codex upstream refused the audit task');
      if (item.role !== 'assistant' || item.content.some((entry: any) => entry.type !== 'output_text' || typeof entry.text !== 'string')) {
        throw codexFailure('schema_contract', 'Codex upstream returned unsupported terminal content');
      }
      text = item.content.map((entry: any) => entry.text).join('');
    } else if (item.type === 'function_call') {
      const tool = tools.get(item.name);
      if (!tool || typeof item.call_id !== 'string' || expected.has(item.call_id)) {
        throw codexFailure('capability_mismatch', 'Codex upstream returned an unregistered or duplicate tool call');
      }
      const args = record(JSON.parse(item.arguments));
      validateJson(args, tool.inputSchema);
      expected.set(item.call_id, { name: item.name, arguments: args, state: 'ready' });
    } else if (item.type !== 'reasoning') {
      throw gatewayFailure('capability_mismatch', 'Codex upstream requested an unregistered native operation', 'response-item-type', item.type);
    }
  }
  return { response, tools: expected, text, usage: responseUsage(response) };
}

export async function createCodexGateway(input: {
  options: ModelCallOptions;
  tools: ReadonlyMap<string, ToolDefinition>;
  upstream: CodexUpstream;
  limits?: CodexGatewayLimits;
  evidence?: { broker: TargetInspectionBroker; secrets?: readonly string[] };
  marginalCostKnown?: boolean;
}) {
  const { options, tools, upstream } = input;
  const limits = input.limits ?? DEFAULT_CODEX_GATEWAY_LIMITS;
  const admission = options.providerRequestContext?.dispatchAdmission;
  if (!admission) throw codexFailure('capability_mismatch', 'Codex requires runner-owned physical request admission');
  const controller = new AbortController();
  const abort = () => controller.abort();
  options.signal?.addEventListener('abort', abort, { once: true });
  if (options.signal?.aborted) abort();
  const pathToken = randomBytes(24).toString('hex');
  let permit = admission?.initialPermit;
  let expected = new Map<string, ExpectedTool>();
  let dispatching = false;
  let terminal = false;
  let terminalText = '';
  let failure: Error | undefined;
  let inferenceRequests = 0;
  let catalogRequests = 0;
  let usageKnown = true;
  const usage = { input_tokens: 0, output_tokens: 0, cache_read_input_tokens: 0 };
  const active = new Set<Promise<void>>();
  const evidence: InspectionEvidenceHandle[] = [];
  const toolTasks = new Set<Promise<ToolResult>>();
  let toolEffectsCommitted = false;
  const pendingCorrections = new Set<string>();
  let transportReceipt: CodexTransportReceipt | undefined;
  // Updated by every upstream byte, request admission, and tool callback so the
  // attempt layer can distinguish a stalled transport from slow legitimate work.
  // The optional caller heartbeat is content-free liveness, never a payload.
  let lastActivityMs = Date.now();
  const noteActivity = (): void => { lastActivityMs = Date.now(); options.onActivity?.(); };

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    try {
      if (controller.signal.aborted || failure) throw codexFailure('cancelled', 'Codex gateway is closed');
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const route = url.pathname === `/${pathToken}/responses` && req.method === 'POST' ? 'responses'
        : url.pathname === `/${pathToken}/models` && req.method === 'GET' ? 'models' : undefined;
      if (!route || req.headers.authorization || req.headers['content-encoding']) {
        throw codexFailure('capability_mismatch', 'Codex gateway denied an unauthorized route or credential');
      }
      if (route === 'models') {
        // Native catalog lookups are not billed inference attempts and carry no prompt.
        if (++catalogRequests > 4) throw codexFailure('capability_mismatch', 'Codex repeated an unsupported catalog lookup');
        noteActivity();
        const result = await upstream('models', undefined, controller.signal, undefined, noteActivity);
        if (Buffer.byteLength(result.body) > limits.responseBytes) throw new Error('Catalog overflow');
        res.writeHead(result.status, { 'Content-Type': 'application/json' }); res.end(result.body); return;
      }
      if (dispatching || terminal) throw codexFailure('capability_mismatch', 'Codex attempted an unpermitted retry or concurrent request');
      dispatching = true;
      const chunks: Buffer[] = [];
      let bytes = 0;
      for await (const chunk of req) {
        bytes += chunk.length;
        if (bytes > limits.requestBytes) throw codexFailure('invalid_request', 'Codex request body limit exceeded');
        chunks.push(chunk);
      }
      const body = record(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      transportReceipt = {
        stage: 'gateway-admission',
        inferenceRequest: inferenceRequests + 1,
        requestBytes: bytes,
        requestDispatched: false,
        responseStarted: false,
        terminalObserved: false,
      };
      if (body.model !== options.model || body.stream !== true || body.previous_response_id || body.background || body.conversation) {
        throw codexFailure('capability_mismatch', 'Codex changed the admitted model or requested opaque continuation');
      }
      if (inferenceRequests > 0) {
        if (!expected.size || [...expected.values()].some(tool => tool.state !== 'done')) {
          throw codexFailure('capability_mismatch', 'Codex retried without completed brokered tool results');
        }
        const outputs = Array.isArray(body.input) ? body.input.filter((entry: any) => entry.type === 'function_call_output') : [];
        for (const [id, tool] of expected) {
          const matching = outputs.filter((entry: any) => entry.call_id === id);
          if (matching.length !== 1 || !isDeepStrictEqual(normalizedToolOutput(matching[0].output), tool.result!.content)) {
            throw codexFailure('schema_contract', 'Codex continuation omitted or changed a brokered tool result');
          }
        }
        if (admission) permit = admission.continuationPermit(permit!, [...expected.keys()]);
      }
      // Rebuild the advertised registry; never forward built-in tools, namespaces, or remote MCP.
      body.tools = [...tools].map(([name, tool]) => ({ type: 'function', name, description: tool.description,
        parameters: tool.inputSchema, strict: false }));
      body.tool_choice = 'auto';
      body.store = false;
      delete body.context_management;
      const payload = JSON.stringify(body);
      const start = async (signal: AbortSignal): Promise<VerifiedResponse> => {
        inferenceRequests++;
        transportReceipt = {
          ...transportReceipt!,
          stage: 'upstream-dispatch',
          inferenceRequest: inferenceRequests,
          requestDispatched: true,
        };
        const sink = input.evidence?.broker.createEvidenceSink({ label: `${options.providerRequestContext!.attemptId}-response-${inferenceRequests}`,
          media: 'file', maxBytes: limits.responseBytes, secrets: input.evidence.secrets });
        let result: GatewayResponse;
        try {
          noteActivity();
          result = await upstream('responses', payload, AbortSignal.any([signal, controller.signal]), sink, noteActivity);
          transportReceipt = {
            ...transportReceipt!,
            stage: 'upstream-response',
            responseStarted: true,
            responseBytes: Buffer.byteLength(result.body),
            httpStatus: result.status,
          };
          if (sink && !result.captured && !sink.write(result.body)) throw codexFailure('transport', 'Codex upstream evidence output limit exceeded');
        } catch (error) {
          const failure = classifyProviderError(error, 'codex', options.model);
          throw attachProviderFailure(error, { ...failure, provider: 'codex', model: options.model,
            ...(inferenceRequests > 1 ? { terminationStage: 'after_partial_output' } : {}) });
        } finally { if (sink) evidence.push(await sink.close()); }
        if (Buffer.byteLength(result.body) > limits.responseBytes) throw codexFailure('transport', 'Codex response body limit exceeded');
        try {
          transportReceipt = { ...transportReceipt!, stage: 'response-validation' };
          const verified = verifyResponse(result, tools);
          if (verified.tools.size === 0 && pendingCorrections.size > 0) {
            throw codexFailure('tool_execution', 'Codex ended with unresolved inspection query errors');
          }
          transportReceipt = { ...transportReceipt!, stage: 'terminal', terminalObserved: true };
          return verified;
        }
        catch (error) {
          let failure = extractProviderFailure(error) ? error : codexFailure('schema_contract', 'Codex upstream returned malformed response data');
          const classified = classifyProviderError(failure, 'codex', options.model);
          failure = attachProviderFailure(failure, { ...classified, provider: 'codex', model: options.model,
            ...(inferenceRequests > 1 ? { terminationStage: 'after_partial_output' as const } : {}) });
          throw attachDispatchFailureSummary(failure, { providerRequestId: result.requestId, usage: responseUsage(result),
            ...(input.marginalCostKnown ? { costUsd: 0 } : {}) });
        }
      };
      const result = admission
        ? await admission.dispatch(permit!, { model: options.model, payload, operation: 'codex.responses' }, start,
          value => ({ providerRequestId: value.response.requestId, usage: value.usage, toolCallIds: [...value.tools.keys()],
            ...(input.marginalCostKnown ? { costUsd: 0 } : {}) }))
        : await start(controller.signal);
      expected = result.tools;
      terminal = expected.size === 0;
      terminalText = terminal ? result.text : '';
      if (result.usage) {
        usage.input_tokens += result.usage.input_tokens;
        usage.output_tokens += result.usage.output_tokens;
        usage.cache_read_input_tokens += result.usage.cache_read_input_tokens ?? 0;
      } else usageKnown = false;
      res.writeHead(result.response.status, { 'Content-Type': 'text/event-stream' });
      res.end(result.response.body);
    } catch (error) {
      failure = extractProviderFailure(error) && error instanceof Error ? error : codexFailure('transport', 'Codex gateway rejected malformed transport data');
      const classified = classifyProviderError(failure, 'codex', options.model);
      if (transportReceipt) transportReceipt = { ...transportReceipt, failureKind: classified.kind };
      controller.abort();
      if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'Argus gateway rejected the request' } }));
    } finally { dispatching = false; }
  };
  const server = createServer((req, res) => {
    const task = handle(req, res);
    active.add(task);
    void task.finally(() => active.delete(task));
  });
  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => { server.removeListener('error', reject); resolve(); });
  });
  const port = (server.address() as AddressInfo).port;
  return {
    port, baseUrl: `http://127.0.0.1:${port}/${pathToken}`,
    get failure() { return failure; },
    get terminal() { return terminal; },
    get terminalText() { return terminalText; },
    get evidence() { return [...evidence]; },
    get transportReceipt() { return transportReceipt ? { ...transportReceipt } : undefined; },
    get toolEffectsCommitted() { return toolEffectsCommitted; },
    get stats() { return { inferenceRequests, catalogRequests, usage: { ...usage }, usageKnown }; },
    get lastActivityMs() { return lastActivityMs; },
    invokeTool(callId: string, name: string, args: Record<string, unknown>): Promise<ToolResult> {
      const task = (async () => {
      noteActivity();
      if (controller.signal.aborted) throw codexFailure('cancelled', 'Codex tool callback arrived after cancellation');
      const call = expected.get(callId);
      const tool = tools.get(name);
      const reason = !tool ? 'callback-tool-unregistered' : !call ? 'callback-call-id-unknown'
        : call.state !== 'ready' ? 'callback-state' : call.name !== name ? 'callback-tool-name'
          : !isDeepStrictEqual(call.arguments, args) ? 'callback-arguments' : undefined;
      if (reason) {
        throw gatewayFailure('tool_execution', 'Codex tool callback does not match the verified upstream request', reason);
      }
      if (!call || !tool) throw new Error('Unreachable callback registration');
      call.state = 'running';
      if (tool.effect !== 'read-only' && tool.effect !== 'idempotent') toolEffectsCommitted = true;
      let result: ToolResult;
      try { result = await tool.handler(args); noteActivity(); }
      catch (error) {
        const failure = codexFailure('tool_execution', 'Argus tool handler failed during Codex inspection');
        if (tool.effect !== 'read-only' && tool.effect !== 'idempotent') Object.assign(failure, { toolEffectsCommitted: true });
        // Existing typed errors may mark a partial commit even for an idempotent handler.
        if (error && typeof error === 'object' && (error as { toolEffectsCommitted?: boolean }).toolEffectsCommitted) Object.assign(failure, { toolEffectsCommitted: true });
        throw failure;
      }
      if (controller.signal.aborted) throw codexFailure('cancelled', 'Codex tool result arrived after cancellation');
      if (Buffer.byteLength(JSON.stringify(result)) > limits.toolResultBytes || !Array.isArray(result.content)
        || result.content.some(entry => entry.type !== 'text' || typeof entry.text !== 'string')) {
        throw codexFailure('tool_execution', 'Codex tool result exceeded its registered transport contract');
      }
      const correction = result.inspectionRecovery;
      if (correction && (tool.effect !== 'read-only' || !/^[a-f0-9]{64}$/.test(correction.key)
        || correction.state !== (result.isError ? 'retry' : 'resolved'))) {
        throw codexFailure('tool_execution', 'Codex inspection returned invalid query-correction metadata');
      }
      if (result.isError && !correction) throw codexFailure('tool_execution', 'Codex inspection could not obtain the requested evidence');
      if (correction) {
        const key = `${name}:${correction.key}`;
        if (correction.state === 'retry') pendingCorrections.add(key);
        else pendingCorrections.delete(key);
      }
      call.result = result;
      call.state = 'done';
      return result;
      })();
      toolTasks.add(task);
      void task.then(() => toolTasks.delete(task), () => toolTasks.delete(task));
      return task;
    },
    async close() {
      controller.abort();
      options.signal?.removeEventListener('abort', abort);
      server.closeAllConnections();
      // Every teardown step is bounded: a hung tool handler or drained socket
      // must not hold the attempt's cleanup open past the runner's grace.
      const bounded = async (work: Promise<unknown>, ms: number): Promise<void> => {
        let timer: NodeJS.Timeout | undefined;
        try { await Promise.race([work, new Promise<void>(resolve => { timer = setTimeout(resolve, ms); })]); }
        finally { if (timer) clearTimeout(timer); }
      };
      await Promise.all([
        bounded(new Promise<void>(resolve => server.close(() => resolve())), 2_000),
        bounded(Promise.allSettled(active), 1_500),
        bounded(Promise.allSettled(toolTasks), 1_500),
      ]);
    },
  };
}
