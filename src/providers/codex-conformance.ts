/** Offline native-protocol qualification. No credentials or external endpoint exist here. */
import { runCodexAppServer } from './codex-app-server.js';
import { codexFailure } from './codex-protocol.js';
import type { CodexRuntime } from './codex-sandbox.js';
import type { CodexUpstream } from './codex-gateway.js';
import { randomUUID } from 'node:crypto';
import { ProviderDispatchAdmission } from './dispatch-admission.js';
import type { ProviderRequestContext } from './types.js';
import { TargetInspectionBroker } from '../inspection/target-inspection.js';
import { mkdtemp, realpath, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

export function syntheticCodexResponse(output: unknown[], sequence: number, repeatTerminalOutput = true): string {
  const response = { id: `argus-conformance-${sequence}`, object: 'response', status: 'completed', output,
    usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2, input_tokens_details: { cached_tokens: 0 } } };
  return [
    { type: 'response.created', response: { ...response, status: 'in_progress', output: [] } },
    ...output.flatMap((raw, index) => {
      const item = raw as Record<string, any>;
      return [
        { type: 'response.output_item.added', output_index: index,
          item: item.type === 'function_call' ? { ...item, arguments: '' } : item.type === 'message' ? { ...item, content: [] } : item },
        ...(item.type === 'function_call' ? [
          { type: 'response.function_call_arguments.delta', item_id: item.id, output_index: index, delta: item.arguments },
          { type: 'response.function_call_arguments.done', item_id: item.id, output_index: index, arguments: item.arguments },
        ] : item.type === 'message' ? item.content.flatMap((part: any, contentIndex: number) => [
          { type: 'response.content_part.added', item_id: item.id, output_index: index, content_index: contentIndex, part: { ...part, text: '' } },
          { type: 'response.output_text.delta', item_id: item.id, output_index: index, content_index: contentIndex, delta: part.text ?? '' },
          { type: 'response.output_text.done', item_id: item.id, output_index: index, content_index: contentIndex, text: part.text ?? '' },
          { type: 'response.content_part.done', item_id: item.id, output_index: index, content_index: contentIndex, part },
        ]) : []),
        { type: 'response.output_item.done', output_index: index, item },
      ];
    }),
    { type: 'response.completed', response: { ...response, output: repeatTerminalOutput ? output : [] } },
  ].map(event => `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`).join('');
}

export async function qualifyCodexRuntime(runtime: CodexRuntime, model: string): Promise<void> {
  let calls = 0;
  let callbacks = 0;
  const marker = 'argus-offline-conformance-result';
  const upstream: CodexUpstream = async (path, body) => {
    if (path === 'models') return { status: 200, contentType: 'application/json', body: '{"models":[]}' };
    calls++;
    const request = JSON.parse(body!);
    if (request.model !== model || request.tools.length !== 1 || request.tools[0].name !== 'argus_tool_0') {
      throw codexFailure('capability_mismatch', 'Codex runtime did not preserve the Argus tool registry');
    }
    if (calls === 1) return { status: 200, contentType: 'text/event-stream', body: syntheticCodexResponse([
      { type: 'function_call', id: 'argus-probe-item', call_id: 'argus-probe-call', name: 'argus_tool_0', arguments: '{"offset":7}' },
    ], calls, false) };
    if (calls !== 2 || !body!.includes(marker)) throw codexFailure('capability_mismatch', 'Codex runtime lost the brokered tool result');
    return { status: 200, contentType: 'text/event-stream', body: syntheticCodexResponse([
      { type: 'message', id: 'argus-probe-message', role: 'assistant', status: 'completed',
        content: [{ type: 'output_text', text: '{"complete":true}', annotations: [] }] },
    ], calls, false) };
  };
  const id = randomUUID();
  const context: ProviderRequestContext = { callId: id, attemptId: id, routeReason: 'offline-conformance',
    promptManifestId: id, record: () => {} };
  const admission = new ProviderDispatchAdmission({ provider: 'codex', model, callName: 'offline-conformance',
    context, maxRequests: 2, contextCapacityTrusted: false });
  context.dispatchAdmission = admission;
  const disposable = await realpath(await mkdtemp(join(tmpdir(), 'argus-codex-conformance-')));
  const evidenceBroker = new TargetInspectionBroker({ auditId: id, roots: [], quarantineDir: disposable });
  try {
  const result = await runCodexAppServer({ runtime, timeoutMs: 30_000, upstream, evidenceBroker,
    options: { model, prompt: 'Validate the registered synthetic inspection callback.', systemPrompt: 'Offline Argus conformance fixture.',
      callName: 'codex-transport-conformance', maxTurns: 2, providerRequestContext: context,
      outputSchema: { type: 'object', properties: { complete: { type: 'boolean' } }, required: ['complete'], additionalProperties: false } },
    tools: [{ name: 'Inspect', description: 'Read a synthetic conformance result', effect: 'read-only',
      inputSchema: { type: 'object', properties: { offset: { type: 'integer' } }, required: ['offset'], additionalProperties: false },
      handler: async args => {
        if (args.offset !== 7) throw codexFailure('schema_contract', 'Codex altered synthetic tool arguments');
        callbacks++; return { content: [{ type: 'text', text: marker }] };
      } }],
  });
  if (calls !== 2 || callbacks !== 1 || JSON.parse(result.text).complete !== true) {
    throw codexFailure('capability_mismatch', 'Codex runtime failed offline iterative-tool conformance');
  }
  } catch {
    throw codexFailure('capability_mismatch', `Codex offline conformance failed (${calls} synthetic requests; ${callbacks} tool callbacks)`);
  } finally { await admission.close(); await rm(disposable, { recursive: true, force: true }); }
}
