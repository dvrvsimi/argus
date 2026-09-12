import { mkdtemp, mkdir, realpath, rm, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { runCodexAppServer } from '../../src/providers/codex-app-server.js';
import { syntheticCodexResponse } from '../../src/providers/codex-conformance.js';
import { CodexRpc } from '../../src/providers/codex-protocol.js';
import { prepareCodexRuntime, type CodexRuntime } from '../../src/providers/codex-sandbox.js';
import { getInspectionSession } from '../../src/inspection/inspection-session.js';
import { TargetInspectionBroker, type InspectionEvidenceHandle } from '../../src/inspection/target-inspection.js';
import { createScopedFileTools } from '../../src/utils/file-tools.js';
import { ProviderCallRunner } from '../../src/providers/runner.js';
import { runWithAuditRuntimeState } from '../../src/runtime/audit-runtime-state.js';
import type { ModelRouter } from '../../src/providers/router.js';
import type { ModelProvider, ModelCallOptions, CallIntent } from '../../src/providers/types.js';
import type { RepositoryAccessPolicy } from '../../src/context/repository-access-policy.js';

// A missing/broken runtime is a failure on macOS, never a runtime-execution skip.
describe.runIf(process.platform === 'darwin')('offline installed Codex app-server contract', () => {
  let runtime: CodexRuntime;
  const disposable: string[] = [];
  beforeAll(async () => { runtime = await prepareCodexRuntime(); }, 30_000);
  afterAll(async () => { for (const root of disposable) await rm(root, { recursive: true, force: true }); });

  it.each((['recon', 'hunter', 'falsifier'] as const).flatMap(role =>
    ['populated', 'empty'].map(terminalOutput => ({ role, terminalOutput }))))('$role retrieves fresh bounded source with $terminalOutput terminal output', async ({ role, terminalOutput }) => {
    const root = await realpath(await mkdtemp(join(tmpdir(), 'argus-native-contract-')));
    disposable.push(root);
    await mkdir(join(root, 'src'));
    await writeFile(join(root, 'src/Main.sol'), `${'contract Padding {}\n'.repeat(2500)}contract FreshBoundary { string marker = "MAIN_FRESH"; }\n`);
    await writeFile(join(root, 'src/Context.sol'), 'contract FreshContext { string marker = "CONTEXT_FRESH"; }\n');
    const policy: RepositoryAccessPolicy = { root, scoped: true, scopeSource: 'synthetic-native-test',
      primary: new Set(['src/Main.sol']), evidence: new Set(['src/Context.sol']), excluded: new Set() };
    const auditId = randomUUID();
    const evidenceBroker = new TargetInspectionBroker({ auditId, roots: [], quarantineDir: join(root, 'evidence') });
    await runWithAuditRuntimeState({ auditId, routerEnabled: false }, async () => {
      const session = getInspectionSession(root, policy);
      const tools = createScopedFileTools(policy, session);
      const readIndex = tools.findIndex((tool) => tool.name === 'Read');
      const sourceRequests = role === 'recon' ? [{ file_path: 'src/Main.sol', offset: 2501, limit: 1 }]
        : [{ file_path: 'src/Main.sol', offset: 2501, limit: 1 }, { file_path: 'src/Context.sol', offset: 1, limit: 1 }];
      const correctInitialQuery = role === 'recon';
      const requestCount = correctInitialQuery ? 3 : 2;
      // Native SSE consumers obtain completed items from output_item.done. Some
      // streams do not repeat these items in the terminal usage/status envelope.
      const response = (output: unknown[], sequence: number) => syntheticCodexResponse(output, sequence)
        .split('\n').map(line => {
          if (terminalOutput !== 'empty' || !line.startsWith('data: ')) return line;
          const event = JSON.parse(line.slice(6));
          if (event.type === 'response.completed') event.response.output = [];
          return `data: ${JSON.stringify(event)}`;
        }).join('\n');
      const wireBodies: Array<Record<string, unknown>> = [];
      const diagnostics: unknown[] = [];
      const prototype = CodexRpc.prototype as unknown as { accept(message: Record<string, any>): void };
      const originalAccept = prototype.accept;
      const spy = vi.spyOn(prototype, 'accept').mockImplementation(function (this: CodexRpc, message) {
        if (message.method === 'error' || message.method === 'turn/completed' || message.error || message.id !== undefined && message.method) {
          // Fresh synthetic-only trace, never printed wholesale by a failing assertion.
          if (diagnostics.length < 30) diagnostics.push(message);
        }
        return originalAccept.call(this, message);
      });
      const options: ModelCallOptions = { model: 'gpt-5.5', callName: `${role}-synthetic-native`,
        prompt: 'Synthetic source preview is intentionally incomplete. Request the declared source ranges before answering.',
        systemPrompt: 'Offline synthetic Argus integration fixture.', maxTurns: requestCount, cwd: root, accessPolicy: policy,
        inspection: { mode: 'brokered', session },
        outputSchema: { type: 'object', properties: { phase: { type: 'string' }, complete: { type: 'boolean' }, optionalNote: { type: 'string' } }, required: ['phase', 'complete'], additionalProperties: false } };
      const provider: ModelProvider = { name: 'codex', supportsModel: () => true, supportsEffort: () => true,
        supportsBuiltInTools: () => false, supportsInspectionAuthority: () => true, supportsStructuredOutput: () => true,
        usesDispatchAdmission: () => true, contextCapacityTrusted: () => false,
        call: (call) => runCodexAppServer({ runtime, options: call, tools, evidenceBroker, timeoutMs: 15_000,
          upstream: async (path, body) => {
            if (path === 'models') return { status: 200, contentType: 'application/json', body: '{"models":[]}' };
            const request = JSON.parse(body!) as Record<string, unknown>;
            wireBodies.push(request);
            if (correctInitialQuery && wireBodies.length === 1) return { status: 200, contentType: 'text/event-stream', body: response([{
              type: 'function_call', id: 'fc_correction', call_id: 'call_correction', name: `argus_tool_${readIndex}`,
              arguments: JSON.stringify({ ...sourceRequests[0], max_bytes: 8 }),
            }], 1) };
            if (wireBodies.length === requestCount - 1) return { status: 200, contentType: 'text/event-stream', body: response(sourceRequests.map((args, index) => ({
              type: 'function_call', id: `fc_synthetic_${index}`, call_id: `call_synthetic_${index}`, name: `argus_tool_${readIndex}`, arguments: JSON.stringify(args),
            })), wireBodies.length) };
            if (wireBodies.length !== requestCount) throw new Error('Synthetic fixture received an unauthorized extra request');
            return { status: 200, contentType: 'text/event-stream', body: response([{ type: 'message', id: 'msg_synthetic_final', role: 'assistant', status: 'completed',
              content: [{ type: 'output_text', text: JSON.stringify({ phase: role, complete: true, optionalNote: null }), annotations: [] }] }], requestCount) };
          } }),
      };
      const router = { getConfig: () => ({ defaultProvider: 'codex', maxAttemptsPerProvider: 1 }), getProvider: () => provider,
        getProviderForRole: () => provider, listProviders: () => ['codex'] } as unknown as ModelRouter;
      const intent: CallIntent = { role: role === 'recon' ? 'recon' : role === 'falsifier' ? 'falsifier' : 'hunter', providerMode: 'strict', requestedProvider: 'codex',
        requestedModel: options.model, modelSource: 'explicit', requirements: { inspectionAuthority: true, structuredOutput: true }, sideEffectClass: 'idempotent' };
      try {
        const result = await new ProviderCallRunner(router).runForResult(intent, options);
        if (result.outcome.kind !== 'completed') {
          await writeFile(join(root, 'synthetic-protocol.json'), JSON.stringify(diagnostics, null, 2));
          const nativeErrors = diagnostics.filter((entry: any) => entry.method === 'error').map((entry: any) => ({
            code: entry.params?.error?.codexErrorInfo, message: String(entry.params?.error?.message ?? '').replace(/https?:\/\/\S+/g, '[url]').slice(0, 400),
          }));
          throw new Error(JSON.stringify({ outcome: result.outcome.kind, failure: result.outcome.kind === 'failed' ? result.outcome.failure.message : undefined,
            requests: wireBodies.length, callbacks: diagnostics.filter((entry: any) => entry.method === 'item/tool/call').length, nativeErrors, fixture: root }));
        }
        // Provider-introduced null is validated on the wire, then omitted from the domain result.
        expect(JSON.parse(result.result!.text)).toEqual({ phase: role, complete: true });
        expect(wireBodies).toHaveLength(requestCount);
        expect(JSON.stringify(wireBodies[0])).not.toContain('MAIN_FRESH');
        expect(JSON.stringify(wireBodies.at(-1))).toContain('MAIN_FRESH');
        if (correctInitialQuery) {
          expect(JSON.stringify(wireBodies[1])).toContain('requested-range-exceeds-page-limit');
          expect(JSON.stringify(wireBodies[1])).not.toContain('MAIN_FRESH');
          expect(JSON.stringify(wireBodies)).not.toContain('inspectionRecovery');
        }
        if (role !== 'recon') expect(JSON.stringify(wireBodies.at(-1))).toContain('CONTEXT_FRESH');
        for (const body of wireBodies) {
          expect((body.tools as Array<{ name: string }>).map((tool) => tool.name)).toEqual(tools.map((_, index) => `argus_tool_${index}`));
        }
        const outputs = (wireBodies.at(-1)!.input as Array<Record<string, unknown>>).filter((item) => item.type === 'function_call_output');
        expect(outputs.map((item) => item.call_id).sort()).toEqual([
          ...(correctInitialQuery ? ['call_correction'] : []), ...sourceRequests.map((_, index) => `call_synthetic_${index}`),
        ].sort());
        expect(result.result!.toolCalls).toHaveLength(sourceRequests.length + (correctInitialQuery ? 1 : 0));
        expect(result.result!.diagnostics).toMatchObject({
          codex_stage: 'upstream',
          tool_callback_count: sourceRequests.length + (correctInitialQuery ? 1 : 0),
          continuation_count: requestCount - 1,
        });
        expect(result.outcome.attempts).toHaveLength(1);
        expect(result.outcome.attempts[0].requests).toHaveLength(requestCount);
        expect(result.outcome.attempts[0].requests!.every((request) => request.visibility === 'direct' && request.admission?.budget.admitted)).toBe(true);
        const evidence = result.result!.diagnostics!.transportEvidence as InspectionEvidenceHandle[];
        expect(evidence).toHaveLength(requestCount + 2); // All responses plus native stdout/stderr.
        expect(evidence.filter((handle) => handle.media === 'stdout')).toHaveLength(1);
        expect(evidence.filter((handle) => handle.media === 'stderr')).toHaveLength(1);
        for (const handle of evidence) {
          expect((await evidenceBroker.readEvidence(handle)).status).toBe('invalid');
          const hydrated = await evidenceBroker.hydrateEvidence(handle, { offset: 0, maxBytes: 65536, reason: 'native-contract-check' });
          expect(hydrated.status).toBe('ok');
          expect(hydrated.bytes.length).toBe(handle.bytes);
          expect(createHash('sha256').update(hydrated.bytes).digest('hex')).toBe(handle.sha256);
        }
        expect(evidenceBroker.evidenceHydrationLog().filter((entry) => entry.reason === 'native-contract-check')).toHaveLength(requestCount + 2);
        expect(await readFile(join(root, 'src/Context.sol'), 'utf8')).toContain('CONTEXT_FRESH');
      } finally { spy.mockRestore(); }
    });
  }, 25_000);

  it.each(['apply_patch', 'local_shell_call'] as const)('denies undeclared native %s before another physical request', async (operation) => {
    const root = await realpath(await mkdtemp(join(tmpdir(), 'argus-native-denial-')));
    disposable.push(root);
    const sentinel = join(root, 'sentinel.txt');
    const evidenceBroker = new TargetInspectionBroker({ auditId: randomUUID(), roots: [], quarantineDir: join(root, 'evidence') });
    await writeFile(sentinel, 'UNCHANGED_SYNTHETIC_SOURCE');
    let requests = 0;
    const options: ModelCallOptions = { model: 'gpt-5.5', callName: 'native-denial-synthetic',
      prompt: 'Return structured completion using only declared capabilities.', systemPrompt: 'Offline synthetic fixture.',
      maxTurns: 2, inspection: { mode: 'supplied-source-only' } };
    const provider: ModelProvider = { name: 'codex', supportsModel: () => true, supportsEffort: () => true,
      supportsBuiltInTools: () => false, supportsInspectionAuthority: () => true,
      usesDispatchAdmission: () => true, contextCapacityTrusted: () => false,
      call: (call) => runCodexAppServer({ runtime, options: call, tools: [], evidenceBroker, timeoutMs: 15_000,
        upstream: async (path, body) => {
          if (path === 'models') return { status: 200, contentType: 'application/json', body: '{"models":[]}' };
          requests++;
          expect(JSON.parse(body!).tools).toEqual([]);
          const output = operation === 'apply_patch'
            ? { type: 'function_call', id: 'fc_denied', call_id: 'call_denied', name: 'apply_patch', arguments: '{}' }
            : { type: 'local_shell_call', id: 'shell_denied', call_id: 'call_denied', action: { type: 'exec', command: ['true'] } };
          return { status: 200, contentType: 'text/event-stream', body: syntheticCodexResponse([output], 1) };
        } }),
    };
    const router = { getConfig: () => ({ defaultProvider: 'codex', maxAttemptsPerProvider: 1 }), getProvider: () => provider,
      getProviderForRole: () => provider, listProviders: () => ['codex'] } as unknown as ModelRouter;
    await runWithAuditRuntimeState({ auditId: randomUUID(), routerEnabled: false }, async () => {
      const result = await new ProviderCallRunner(router).runForResult({ role: 'hunter', providerMode: 'strict',
        requestedProvider: 'codex', requestedModel: options.model, modelSource: 'explicit',
        requirements: { inspectionAuthority: true }, sideEffectClass: 'idempotent' }, options);
      expect(result.outcome.kind).toBe('failed');
      if (result.outcome.kind !== 'failed') throw new Error('Native operation unexpectedly completed');
      expect(result.outcome.failure.kind).toBe('capability_mismatch');
      expect(requests).toBe(1);
      expect(result.outcome.attempts).toHaveLength(1);
      expect(result.outcome.attempts[0].requests).toHaveLength(1);
      expect(result.outcome.attempts[0].requests![0].visibility).toBe('direct');
      expect(await readFile(sentinel, 'utf8')).toBe('UNCHANGED_SYNTHETIC_SOURCE');
    });
  }, 25_000);
});
