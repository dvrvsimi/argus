import { randomUUID } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createCodexGateway, nativeCodexUpstream, codexStreamIdleMs, type CodexUpstream } from '../../src/providers/codex-gateway.js';
import { syntheticCodexResponse } from '../../src/providers/codex-conformance.js';
import { ProviderDispatchAdmission } from '../../src/providers/dispatch-admission.js';
import { extractProviderFailure } from '../../src/providers/outcomes.js';
import type { ModelCallOptions, ProviderRequestContext, ProviderRequestRecord, ToolDefinition, ToolResult } from '../../src/providers/types.js';

const cleanup: Array<() => Promise<void>> = [];
afterEach(async () => { await Promise.all(cleanup.splice(0).reverse().map(fn => fn())); vi.restoreAllMocks(); });
const message = (text = '{"complete":true}') => ({ type: 'message', id: 'message-1', role: 'assistant', status: 'completed',
  content: [{ type: 'output_text', text, annotations: [] }] });
const toolCall = (id = 'call-1', name = 'argus_tool_0', args = '{}') => ({ type: 'function_call', id: `item-${id}`, call_id: id, name, arguments: args });

async function fixture(responses: unknown[][] = [[message()]], handler = vi.fn(async (): Promise<ToolResult> => ({ content: [{ type: 'text' as const, text: 'synthetic evidence' }] }))) {
  const requests: ProviderRequestRecord[] = [];
  const context: ProviderRequestContext = { callId: randomUUID(), attemptId: randomUUID(), routeReason: 'synthetic',
    promptManifestId: randomUUID(), record: req => { requests.push(req); } };
  const options: ModelCallOptions = { model: 'gpt-5.5', prompt: 'synthetic', systemPrompt: 'synthetic',
    callName: 'synthetic-gateway', maxTurns: 3, providerRequestContext: context };
  const gate = new ProviderDispatchAdmission({ provider: 'codex', model: options.model, callName: options.callName,
    context, maxRequests: 3, contextCapacityTrusted: true });
  context.dispatchAdmission = gate;
  const tools = new Map<string, ToolDefinition>([['argus_tool_0', { name: 'Inspect', description: 'synthetic inspection',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false }, effect: 'read-only', handler }]]);
  let index = 0;
  const upstream = vi.fn<CodexUpstream>(async path => path === 'models'
    ? { status: 200, contentType: 'application/json', body: '{"models":[]}' }
    : { status: 200, contentType: 'text/event-stream', requestId: `upstream-${index}`,
      body: syntheticCodexResponse(responses[index++], index) });
  const gateway = await createCodexGateway({ options, tools, upstream });
  cleanup.push(() => gate.close(), () => gateway.close());
  const send = (extra: Record<string, unknown> = {}) => fetch(`${gateway.baseUrl}/responses`, { method: 'POST',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ model: options.model, stream: true,
      input: [{ role: 'user', content: 'synthetic request' }], tools: [{ type: 'custom', name: 'apply_patch' }, { type: 'namespace', name: 'skills' }], ...extra }) });
  return { gateway, gate, options, requests, tools, upstream, handler, send };
}

describe('trusted Codex gateway', () => {
  it('retains terminal-only response compatibility', async () => {
    const f = await fixture();
    f.upstream.mockResolvedValueOnce({ status: 200, contentType: 'text/event-stream', body:
      `data: ${JSON.stringify({ type: 'response.completed', response: { status: 'completed', output: [message()] } })}\n\n` });
    expect((await f.send()).status).toBe(200);
    expect(f.gateway.terminalText).toBe('{"complete":true}');
    expect(f.gateway.transportReceipt).toMatchObject({
      stage: 'terminal', requestDispatched: true, responseStarted: true,
      httpStatus: 200, terminalObserved: true,
    });
  });

  it('authorizes streamed completed items when the terminal envelope omits repeated output', async () => {
    const f = await fixture();
    const wire = syntheticCodexResponse([toolCall()], 1).split('\n').map(line => {
      if (!line.startsWith('data: ')) return line;
      const event = JSON.parse(line.slice(6));
      if (event.type === 'response.completed') event.response.output = [];
      return `data: ${JSON.stringify(event)}`;
    }).join('\n');
    f.upstream.mockResolvedValueOnce({ status: 200, contentType: 'text/event-stream', body: wire });
    expect((await f.send()).status).toBe(200);
    expect(f.gateway.terminal).toBe(false);
    await f.gateway.invokeTool('call-1', 'argus_tool_0', {});
    expect(f.handler).toHaveBeenCalledTimes(1);
    expect(f.requests).toHaveLength(1);
  });

  it.each(['arguments', 'call-id', 'name', 'text', 'duplicate-index', 'missing-index'])('rejects %s stream disagreement before returning it to the worker', async mode => {
    const f = await fixture();
    const wire = syntheticCodexResponse([mode === 'text' ? message() : toolCall()], 1).split('\n').map(line => {
      if (!line.startsWith('data: ')) return line;
      const event = JSON.parse(line.slice(6));
      if (event.type === 'response.completed') {
        if (mode === 'arguments') event.response.output[0].arguments = '{"altered":true}';
        if (mode === 'call-id') event.response.output[0].call_id = 'changed';
        if (mode === 'name') event.response.output[0].name = 'changed';
        if (mode === 'text') event.response.output[0].content[0].text = 'changed';
      }
      if (event.type === 'response.output_item.done' && mode === 'missing-index') event.output_index = 1;
      const serialized = `data: ${JSON.stringify(event)}`;
      return event.type === 'response.output_item.done' && mode === 'duplicate-index' ? `${serialized}\n\n${serialized}` : serialized;
    }).join('\n');
    f.upstream.mockResolvedValueOnce({ status: 200, contentType: 'text/event-stream', body: wire });
    expect((await f.send()).status).toBe(502);
    expect(extractProviderFailure(f.gateway.failure)?.diagnostics?.codexReason).toBe('response-item-conflict');
    expect(f.handler).not.toHaveBeenCalled();
    expect(f.requests[0].outcome).toBe('failed');
    expect(f.gateway.transportReceipt).toMatchObject({
      stage: 'response-validation', requestDispatched: true, responseStarted: true,
      httpStatus: 200, terminalObserved: false, failureKind: 'schema_contract',
    });
  });

  it('records bounded callback mismatch reasons without callback values', async () => {
    const f = await fixture([[toolCall()]]);
    await f.send();
    const error = await f.gateway.invokeTool('SYNTHETIC_SECRET', 'argus_tool_0', {}).catch(error => error);
    expect(extractProviderFailure(error)?.diagnostics).toEqual({ codexReason: 'callback-call-id-unknown' });
    expect(JSON.stringify(extractProviderFailure(error))).not.toContain('SYNTHETIC_SECRET');
  });

  it('strips native tools and binds the final text to the verified upstream response', async () => {
    const f = await fixture();
    expect((await f.send()).status).toBe(200);
    const wire = JSON.parse(f.upstream.mock.calls[0][1]!);
    expect(wire.tools.map((tool: any) => tool.name)).toEqual(['argus_tool_0']);
    expect(wire.tools[0].type).toBe('function');
    expect(wire.tools[0].strict).toBe(false);
    expect(f.gateway.terminalText).toBe('{"complete":true}');
    expect(f.requests).toHaveLength(1);
    expect(f.requests[0]).toMatchObject({ visibility: 'direct', outcome: 'completed', usage: { input_tokens: 1, output_tokens: 1 } });
    expect((await f.send()).status).toBe(502);
    expect(f.upstream).toHaveBeenCalledTimes(1);
  });

  it('returns a real handler result and grants exactly one continuation', async () => {
    const f = await fixture([[toolCall()], [message()]]);
    expect((await f.send()).status).toBe(200);
    await expect(f.gateway.invokeTool('forged', 'argus_tool_0', {})).rejects.toThrow('verified');
    const result = await f.gateway.invokeTool('call-1', 'argus_tool_0', {});
    expect(result.content[0].text).toBe('synthetic evidence');
    await expect(f.gateway.invokeTool('call-1', 'argus_tool_0', {})).rejects.toThrow('verified');
    const second = await f.send({ input: [{ type: 'function_call_output', call_id: 'call-1',
      output: [{ type: 'input_text', text: 'synthetic evidence' }] }] });
    expect(second.status).toBe(200);
    expect(f.requests).toHaveLength(2);
    expect(f.handler).toHaveBeenCalledTimes(1);
  });

  it.each(['missing', 'substituted', 'extra-text'])('rejects %s brokered output before another upstream request', async mode => {
    const f = await fixture([[toolCall()], [message()]]);
    await f.send(); await f.gateway.invokeTool('call-1', 'argus_tool_0', {});
    const output = mode === 'missing' ? [] : [{ type: 'function_call_output', call_id: 'call-1',
      output: mode === 'substituted' ? 'different' : 'synthetic evidence plus altered context' }];
    expect((await f.send({ input: output })).status).toBe(502);
    expect(f.upstream).toHaveBeenCalledTimes(1);
  });

  it.each(['unknown', 'native', 'duplicate', 'bad-arguments'])('rejects %s upstream tools before invoking anything', async mode => {
    const output = mode === 'unknown' ? [toolCall('call-1', 'unregistered')]
      : mode === 'native' ? [{ type: 'custom_tool_call', name: 'apply_patch', input: 'synthetic' }]
      : mode === 'duplicate' ? [toolCall(), toolCall()] : [toolCall('call-1', 'argus_tool_0', '{"unexpected":true}')];
    const f = await fixture([output]);
    expect((await f.send()).status).toBe(502);
    expect(f.handler).not.toHaveBeenCalled();
    expect(f.requests).toHaveLength(1);
    expect(f.requests[0].outcome).toBe('failed');
  });

  it('records refusal usage without returning a clean empty terminal response', async () => {
    const f = await fixture([[{ ...message(), content: [{ type: 'refusal', refusal: 'synthetic refusal' }] }]]);
    expect((await f.send()).status).toBe(502);
    expect(extractProviderFailure(f.gateway.failure)?.kind).toBe('policy_refusal');
    expect(f.requests[0]).toMatchObject({ outcome: 'failed', usage: { input_tokens: 1, output_tokens: 1 } });
    expect(f.gateway.terminal).toBe(false);
  });

  it.each([
    [429, 'insufficient_quota', 'quota_exhausted'],
    [400, 'context_length_exceeded', 'context_length'],
    [403, 'content_filter', 'content_filter'],
  ])('classifies HTTP %s / %s without retaining error prose', async (status, code, kind) => {
    const f = await fixture();
    f.upstream.mockResolvedValueOnce({ status: Number(status), contentType: 'application/json',
      body: JSON.stringify({ error: { code, message: 'SYNTHETIC_SECRET' } }) });
    expect((await f.send()).status).toBe(502);
    expect(extractProviderFailure(f.gateway.failure)?.kind).toBe(kind);
    expect(f.requests).toHaveLength(1);
    expect(f.requests[0].outcome).toBe('failed');
    expect(String(f.gateway.failure)).not.toContain('SYNTHETIC_SECRET');
    expect(f.gateway.terminal).toBe(false);
    expect(f.gateway.transportReceipt).toMatchObject({
      stage: 'response-validation', requestDispatched: true, responseStarted: true,
      httpStatus: Number(status), terminalObserved: false, failureKind: kind,
    });
  });

  it.each(['response.failed', 'response.incomplete'])('preserves filtering in a %s stream', async type => {
    const f = await fixture();
    const response = { status: type === 'response.failed' ? 'failed' : 'incomplete', output: [],
      error: { code: 'content_filter' }, incomplete_details: { reason: 'content_filter' },
      usage: { input_tokens: 9, output_tokens: 2 } };
    f.upstream.mockResolvedValueOnce({ status: 200, contentType: 'text/event-stream',
      body: `data: ${JSON.stringify({ type, response })}\n\n` });
    expect((await f.send()).status).toBe(502);
    expect(extractProviderFailure(f.gateway.failure)?.kind).toBe('content_filter');
    expect(f.requests[0]).toMatchObject({ outcome: 'failed', usage: { input_tokens: 9, output_tokens: 2 } });
    expect(f.gateway.terminal).toBe(false);
  });

  it('does not turn unavailable inspection evidence into a clean continuation', async () => {
    const f = await fixture([[toolCall()], [message()]]);
    f.handler.mockResolvedValueOnce({ content: [{ type: 'text', text: 'unavailable' }], isError: true } as any);
    await f.send();
    const error = await f.gateway.invokeTool('call-1', 'argus_tool_0', {}).catch(error => error);
    expect(extractProviderFailure(error)?.kind).toBe('tool_execution');
    expect((await f.send({ input: [{ type: 'function_call_output', call_id: 'call-1', output: 'unavailable' }] })).status).toBe(502);
    expect(f.upstream).toHaveBeenCalledTimes(1);
    expect(f.gateway.terminal).toBe(false);
  });

  it('returns a correctable tool error and admits a matching correction within the same turn budget', async () => {
    const f = await fixture([[toolCall()], [toolCall('call-2')], [message()]]);
    const key = 'a'.repeat(64);
    f.handler.mockResolvedValueOnce({ content: [{ type: 'text', text: 'use a smaller bounded query' }],
      isError: true, inspectionRecovery: { key, state: 'retry' } });
    f.handler.mockResolvedValueOnce({ content: [{ type: 'text', text: 'bounded evidence' }],
      inspectionRecovery: { key, state: 'resolved' } });
    await f.send();
    const retry = await f.gateway.invokeTool('call-1', 'argus_tool_0', {});
    expect(retry.isError).toBe(true);
    expect((await f.send({ input: [{ type: 'function_call_output', call_id: 'call-1', output: retry.content }] })).status).toBe(200);
    const corrected = await f.gateway.invokeTool('call-2', 'argus_tool_0', {});
    expect((await f.send({ input: [{ type: 'function_call_output', call_id: 'call-2', output: corrected.content }] })).status).toBe(200);
    expect(f.requests).toHaveLength(3);
    expect(f.requests.every(request => request.outcome === 'completed')).toBe(true);
    expect(f.gateway.terminal).toBe(true);
  });

  it.each(['terminal', 'unrelated-success', 'repeated-error'])('cannot clear pending query correction with %s', async mode => {
    const f = await fixture(mode === 'terminal' ? [[toolCall()], [message()]] : [[toolCall()], [toolCall('call-2')], [message()]]);
    f.handler.mockResolvedValueOnce({ content: [{ type: 'text', text: 'correct the bounded query' }],
      isError: true, inspectionRecovery: { key: 'a'.repeat(64), state: 'retry' } });
    await f.send();
    let result = await f.gateway.invokeTool('call-1', 'argus_tool_0', {});
    let callId = 'call-1';
    if (mode !== 'terminal') {
      f.handler.mockResolvedValueOnce({ content: [{ type: 'text', text: 'synthetic next result' }],
        ...(mode === 'repeated-error' ? { isError: true } : {}),
        inspectionRecovery: { key: mode === 'repeated-error' ? 'a'.repeat(64) : 'b'.repeat(64),
          state: mode === 'repeated-error' ? 'retry' : 'resolved' } });
      expect((await f.send({ input: [{ type: 'function_call_output', call_id: callId, output: result.content }] })).status).toBe(200);
      callId = 'call-2'; result = await f.gateway.invokeTool(callId, 'argus_tool_0', {});
    }
    expect((await f.send({ input: [{ type: 'function_call_output', call_id: callId, output: result.content }] })).status).toBe(502);
    expect(extractProviderFailure(f.gateway.failure)?.kind).toBe('tool_execution');
    expect(f.requests.at(-1)).toMatchObject({ outcome: 'failed', usage: { input_tokens: 1, output_tokens: 1 } });
    expect(f.gateway.terminal).toBe(false);
  });

  it('preserves literal JSON-looking text in brokered tool results', async () => {
    const f = await fixture([[toolCall()], [message()]]);
    const text = '{"synthetic":true}';
    f.handler.mockResolvedValueOnce({ content: [{ type: 'text', text }] });
    await f.send(); await f.gateway.invokeTool('call-1', 'argus_tool_0', {});
    expect((await f.send({ input: [{ type: 'function_call_output', call_id: 'call-1', output: text }] })).status).toBe(200);
    expect(f.requests).toHaveLength(2);
  });

  it.each([{ model: 'other-model' }, { previous_response_id: 'old-session' }, { stream: false }])('denies changed route or opaque continuation %#', async extra => {
    const f = await fixture();
    expect((await f.send(extra)).status).toBe(502);
    expect(f.upstream).not.toHaveBeenCalled();
  });

  it('does not leak malformed upstream content in errors or accounting', async () => {
    const f = await fixture();
    f.upstream.mockResolvedValueOnce({ status: 200, contentType: 'text/event-stream', body: 'data: SYNTHETIC_SECRET\n\n' });
    expect((await f.send()).status).toBe(502);
    expect(String(f.gateway.failure)).not.toContain('SYNTHETIC_SECRET');
    expect(JSON.stringify(f.requests)).not.toContain('SYNTHETIC_SECRET');
  });

  it('keeps catalog requests separate from inference accounting', async () => {
    const f = await fixture();
    expect((await fetch(`${f.gateway.baseUrl}/models?client_version=synthetic`)).status).toBe(200);
    expect(f.requests).toHaveLength(0);
    expect(f.gateway.stats.catalogRequests).toBe(1);
  });

  it('has no unmetered production dispatch path', async () => {
    await expect(createCodexGateway({ options: { model: 'synthetic', prompt: '', systemPrompt: '', callName: 'synthetic' },
      tools: new Map(), upstream: vi.fn() })).rejects.toThrow('runner-owned');
  });

  it('aborts and accounts for active upstream work when the gateway closes', async () => {
    const f = await fixture();
    let started!: () => void;
    const ready = new Promise<void>(resolve => { started = resolve; });
    let observedSignal: AbortSignal | undefined;
    f.upstream.mockImplementationOnce(async (_path, _body, signal) => {
      observedSignal = signal;
      started();
      return new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(new Error('synthetic aborted request')), { once: true });
      });
    });
    const response = f.send().catch(() => undefined);
    await ready;
    await f.gateway.close();
    await response;
    expect(observedSignal?.aborted).toBe(true);
    expect(f.requests).toHaveLength(1);
    expect(f.requests[0].outcome).toBe('failed');
    expect(f.gateway.terminal).toBe(false);
  });

  it('settles close within its bound when a tool handler never resolves', async () => {
    const f = await fixture([[toolCall()]], vi.fn(() => new Promise<ToolResult>(() => {})));
    expect((await f.send()).status).toBe(200);
    const callback = f.gateway.invokeTool('call-1', 'argus_tool_0', {});
    void callback.catch(() => {});
    const before = Date.now();
    await f.gateway.close();
    // Previously close() awaited the hung handler forever and parked the
    // provider attempt lane behind teardown.
    expect(Date.now() - before).toBeLessThan(10_000);
    expect(f.gateway.lastActivityMs).toBeGreaterThan(0);
  }, 15_000);

  it('injects credentials only into a fixed native destination with redirects denied', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('synthetic', { status: 200 }));
    const upstream = nativeCodexUpstream({ surface: 'chatgpt', identity: 'synthetic-id',
      baseUrl: 'https://chatgpt.com/backend-api/codex', headers: { Authorization: 'Bearer SYNTHETIC_SENTINEL' } }, 100);
    await upstream('responses', '{}', new AbortController().signal);
    expect(fetchMock).toHaveBeenCalledWith('https://chatgpt.com/backend-api/codex/responses', expect.objectContaining({ redirect: 'error',
      headers: expect.objectContaining({ Authorization: 'Bearer SYNTHETIC_SENTINEL', originator: 'argus' }) }));
    expect(() => nativeCodexUpstream({ surface: 'chatgpt', identity: 'synthetic', baseUrl: 'https://unrelated.invalid', headers: {} }, 100)).toThrow('destination');
  });

  it.each(['headers', 'empty-body', 'partial-body'])('classifies native transport interruption at %s from observed bytes', async phase => {
    const upstream = nativeCodexUpstream({ surface: 'chatgpt', identity: 'synthetic',
      baseUrl: 'https://chatgpt.com/backend-api/codex', headers: {} }, 1000);
    if (phase === 'headers') vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('fetch failed'));
    else {
      let reads = 0;
      const body = new ReadableStream({ pull(controller) {
        if (phase === 'partial-body' && reads++ === 0) controller.enqueue(new TextEncoder().encode('synthetic partial'));
        else controller.error(new Error('fetch failed'));
      } });
      vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(body));
    }
    const error = await upstream('responses', '{}', new AbortController().signal).catch(error => error);
    expect(extractProviderFailure(error)).toMatchObject({ kind: 'transport',
      terminationStage: phase === 'partial-body' ? 'after_partial_output' : 'before_output' });
  });

  it('does not mark a continuation rejection as pre-output after an earlier tool response', async () => {
    const f = await fixture([[toolCall()]]);
    expect((await f.send()).status).toBe(200);
    const toolResult = await f.gateway.invokeTool('call-1', 'argus_tool_0', {});
    f.upstream.mockResolvedValueOnce({ status: 503, contentType: 'application/json', body: '{"error":{}}' });
    expect((await f.send({ input: [{ type: 'function_call_output', call_id: 'call-1', output: JSON.stringify(toolResult.content) }] })).status).toBe(502);
    expect(extractProviderFailure(f.gateway.failure)?.terminationStage).toBe('after_partial_output');
  });
});

describe('codex stream inactivity abort', () => {
  afterEach(() => { vi.unstubAllEnvs(); });

  const credential = { surface: 'chatgpt' as const, identity: 'synthetic',
    baseUrl: 'https://chatgpt.com/backend-api/codex', headers: {} };

  it('aborts a stream that never emits bytes as before_output transport', async () => {
    vi.stubEnv('ARGUS_CODEX_STREAM_IDLE_MS', '50');
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(new ReadableStream({ start() { /* never enqueues */ } })));
    const upstream = nativeCodexUpstream(credential, 1000);
    const error = await upstream('responses', '{}', new AbortController().signal).catch(caught => caught);
    expect(extractProviderFailure(error)).toMatchObject({ kind: 'transport', terminationStage: 'before_output' });
  });

  it('aborts a stream that goes silent after partial output as after_partial_output', async () => {
    vi.stubEnv('ARGUS_CODEX_STREAM_IDLE_MS', '50');
    let sent = false;
    const body = new ReadableStream({ pull(controller) {
      if (!sent) { sent = true; controller.enqueue(new TextEncoder().encode('data: partial')); }
      // Never enqueues again — the silent half-open stream shape.
    } });
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(body));
    const upstream = nativeCodexUpstream(credential, 1000);
    const error = await upstream('responses', '{}', new AbortController().signal).catch(caught => caught);
    expect(extractProviderFailure(error)).toMatchObject({ kind: 'transport', terminationStage: 'after_partial_output' });
  });

  it('aborts a fetch that never delivers response headers', async () => {
    vi.stubEnv('ARGUS_CODEX_STREAM_IDLE_MS', '50');
    vi.spyOn(globalThis, 'fetch').mockImplementation(((_url: string, init?: RequestInit) =>
      new Promise<Response>((_, reject) => {
        const signal = init?.signal;
        signal?.addEventListener('abort', () => reject(signal.reason));
      })) as typeof fetch);
    const upstream = nativeCodexUpstream(credential, 1000);
    const error = await upstream('responses', '{}', new AbortController().signal).catch(caught => caught);
    expect(extractProviderFailure(error)).toMatchObject({ kind: 'transport', terminationStage: 'before_output' });
  });

  it('parses ARGUS_CODEX_STREAM_IDLE_MS with disable and fallback semantics', () => {
    expect(codexStreamIdleMs()).toBe(120_000);
    vi.stubEnv('ARGUS_CODEX_STREAM_IDLE_MS', '0');
    expect(codexStreamIdleMs()).toBe(0);
    vi.stubEnv('ARGUS_CODEX_STREAM_IDLE_MS', 'not-a-number');
    expect(codexStreamIdleMs()).toBe(120_000);
    vi.stubEnv('ARGUS_CODEX_STREAM_IDLE_MS', '5000');
    expect(codexStreamIdleMs()).toBe(5000);
  });
});
