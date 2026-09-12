/** Codex's source-blind app-server uses Argus inspection and request brokers. */
import { existsSync } from 'node:fs';
import { jsonrepair } from 'jsonrepair';
import type { ModelProvider, ModelCallOptions, ModelCallResult, ProviderRole } from './types.js';
import type { Tracer } from '../trace/tracer.js';
import { normalizeSchemaForCodex as normalizeSchemaForCodexShared, providerCorrelationAttributes, inspectionToolsForCall } from './transport-helpers.js';
import { isPolicyRefusalReason, isPolicyRefusalText } from './refusal.js';
import { attachProviderFailure, classifyProviderError, providerFailureKindDefaults, projectProviderDiagnostics, redactDiagnostics,
  type ProviderFailure, type ProviderFailureKind } from './outcomes.js';
import { codexFailure } from './codex-protocol.js';
import { prepareCodexRuntime, type CodexRuntime } from './codex-sandbox.js';
import { qualifyCodexRuntime } from './codex-conformance.js';
import { runCodexAppServer } from './codex-app-server.js';
import { createCodexCredentialSource, hasCodexCredentialSignal } from './codex-auth.js';
import { DEFAULT_CODEX_GATEWAY_LIMITS, nativeCodexUpstream } from './codex-gateway.js';
import { resolveExecutable } from '../utils/subprocess.js';
import { DEFAULT_PROVIDER_ATTEMPT_POLICY, ProviderAttemptDeadline } from './attempt-policy.js';

type CodexFailureKind =
  | 'timeout'
  | 'transport_failure'
  | 'nonzero_exit'
  | 'no_final_output'
  | 'output_parse_failure';

interface CodexInvocationErrorOptions {
  kind: CodexFailureKind;
  attempt: number;
  retryable: boolean;
  exitCode?: number | null;
  signal?: NodeJS.Signals | null;
  stderr?: string;
  diagnostics?: Record<string, unknown>;
  cause?: unknown;
}

export class CodexInvocationError extends Error {
  readonly kind: CodexFailureKind;
  readonly attempt: number;
  readonly retryable: boolean;
  readonly exitCode: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly stderr: string;
  readonly diagnostics: Record<string, unknown>;

  constructor(message: string, options: CodexInvocationErrorOptions) {
    super(message, options.cause ? { cause: options.cause } : undefined);
    this.name = 'CodexInvocationError';
    this.kind = options.kind;
    this.attempt = options.attempt;
    this.retryable = options.retryable;
    this.exitCode = options.exitCode ?? null;
    this.signal = options.signal ?? null;
    this.stderr = options.stderr ?? '';
    this.diagnostics = options.diagnostics ?? {};
  }
}


export function codexTimeoutMsForCall(callName: string): number {
  const envOverride = Number(process.env.ARGUS_CODEX_TIMEOUT_MS);
  if (Number.isFinite(envOverride) && envOverride >= 0) return envOverride;

  const lower = callName.toLowerCase();
  if (lower.includes('_meta_') || lower.startsWith('falsify_') || lower.includes('valid')) {
    return DEFAULT_PROVIDER_ATTEMPT_POLICY.extendedTimeoutMs;
  }
  return DEFAULT_PROVIDER_ATTEMPT_POLICY.timeoutMs;
}

export function codexIdleTimeoutMsForCall(callName: string): number {
  const envOverride = Number(process.env.ARGUS_CODEX_IDLE_TIMEOUT_MS);
  if (Number.isFinite(envOverride) && envOverride >= 0) return envOverride;

  void callName;
  return 6 * 60_000;
}


export function shouldTerminateCodexForIdle(
  state: { lastActivityMs: number; progressEvents: number; startedItems: number; completedItems: number },
  idleTimeoutMs: number,
  nowMs = Date.now(),
): boolean {
  if (!Number.isFinite(idleTimeoutMs) || idleTimeoutMs <= 0) return false;
  if (nowMs - state.lastActivityMs < idleTimeoutMs) return false;

  // `codex exec --json` can legitimately go silent for several minutes while
  // the model is reasoning or finalizing after repository inspection. Treat the
  // idle timeout as a startup/no-output guard when explicitly configured.
  return state.progressEvents === 0 && state.startedItems === 0 && state.completedItems === 0;
}


export function normalizeSchemaForCodex(schema: Record<string, unknown>): Record<string, unknown> { return normalizeSchemaForCodexShared(schema); }
function extractStructuredJson(raw: string): unknown {
  const trimmed = raw.trim();
  const candidate = trimmed.startsWith('```')
    ? trimmed
        .split('\n')
        .slice(1, trimmed.endsWith('```') ? -1 : undefined)
        .join('\n')
        .trim()
    : trimmed;

  try {
    return JSON.parse(candidate);
  } catch {
    return JSON.parse(jsonrepair(candidate));
  }
}

function matchesBasicJsonSchema(value: unknown, schema: Record<string, unknown>): boolean {
  const schemaType = schema.type;
  if (typeof schemaType === 'string') {
    if (schemaType === 'null' && value !== null) {
      return false;
    }
    if (schemaType === 'object' && (typeof value !== 'object' || value === null || Array.isArray(value))) {
      return false;
    }
    if (schemaType === 'array' && !Array.isArray(value)) {
      return false;
    }
    if (schemaType === 'string' && typeof value !== 'string') {
      return false;
    }
    if (schemaType === 'number' && typeof value !== 'number') {
      return false;
    }
    if (schemaType === 'boolean' && typeof value !== 'boolean') {
      return false;
    }
  } else if (Array.isArray(schemaType)) {
    const valid = schemaType.some((candidate) => matchesBasicJsonSchema(value, { ...schema, type: candidate }));
    if (!valid) return false;
  }

  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    return false;
  }

  if (Array.isArray(value)) {
    const itemSchema =
      schema.items && typeof schema.items === 'object' && !Array.isArray(schema.items)
        ? schema.items as Record<string, unknown>
        : null;
    if (itemSchema) {
      return value.every((item) => matchesBasicJsonSchema(item, itemSchema));
    }
    return true;
  }

  if (typeof value === 'object' && value !== null) {
    const record = value as Record<string, unknown>;
    const required = Array.isArray(schema.required)
      ? schema.required.filter((item): item is string => typeof item === 'string')
      : [];
    for (const key of required) {
      if (!(key in record)) return false;
    }

    const properties =
      schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties)
        ? schema.properties as Record<string, unknown>
        : {};

    for (const [key, propertySchema] of Object.entries(properties)) {
      if (!(key in record) || propertySchema == null || typeof propertySchema !== 'object' || Array.isArray(propertySchema)) {
        continue;
      }
      if (!matchesBasicJsonSchema(record[key], propertySchema as Record<string, unknown>)) {
        return false;
      }
    }

    if (schema.additionalProperties === false) {
      for (const key of Object.keys(record)) {
        if (!(key in properties)) return false;
      }
    } else if (schema.additionalProperties && typeof schema.additionalProperties === 'object' && !Array.isArray(schema.additionalProperties)) {
      for (const [key, entryValue] of Object.entries(record)) {
        if (key in properties) continue;
        if (!matchesBasicJsonSchema(entryValue, schema.additionalProperties as Record<string, unknown>)) {
          return false;
        }
      }
    }
  }

  return true;
}

export function salvageCodexStructuredOutput(
  rawText: string,
  schema: Record<string, unknown> | undefined,
): { rawText: string; parsedJson: unknown } | null {
  if (!schema) return null;
  const trimmed = rawText.trim();
  if (!trimmed) return null;
  const parsedJson = extractStructuredJson(trimmed);
  if (!matchesBasicJsonSchema(parsedJson, schema)) return null;
  return {
    rawText: JSON.stringify(parsedJson),
    parsedJson,
  };
}

export function salvageCodexStructuredOutputFromJsonl(
  stdout: string,
  schema: Record<string, unknown> | undefined,
): { rawText: string; parsedJson: unknown } | null {
  if (!schema || isPolicyRefusalText(stdout)) return null;
  const lines = stdout.split(/\r?\n/).reverse();
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{')) continue;

    let event: Record<string, unknown>;
    try {
      event = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      continue;
    }

    if (event.type !== 'item.completed') continue;
    const item = event.item;
    if (typeof item !== 'object' || item === null || Array.isArray(item)) continue;
    const text = (item as Record<string, unknown>).text;
    if (typeof text !== 'string') continue;

    try {
      const salvaged = salvageCodexStructuredOutput(text, schema);
      if (salvaged) return salvaged;
    } catch {
      continue;
    }
  }
  return null;
}


export type CodexWorkingRootPlan = 'none' | 'mirror' | 'checkout';

/** Legacy staging planner; it provides no preventive read isolation. */
export function planCodexWorkingRoot(
  options: Pick<ModelCallOptions, 'cwd' | 'tools' | 'accessPolicy'>,
): CodexWorkingRootPlan {
  if (!options.cwd) return 'none';
  // Same predicate as shouldWrapWithToolProtocol, inlined so this planner
  // can accept a Pick<> of ModelCallOptions.
  if ((options.tools?.length ?? 0) > 0) return 'none';
  if (options.accessPolicy?.scoped) return 'mirror';
  return 'checkout';
}



export class CodexProvider implements ModelProvider {
  readonly name = 'codex';
  private runtime?: Promise<CodexRuntime>;
  private qualified = new Map<string, Promise<void>>();
  private qualificationComplete = new Set<string>();
  private credentialSource = createCodexCredentialSource();

  static resetAvailabilityCache(): void { /* Qualification is audit-instance scoped. */ }
  static hasCredentials(): boolean { return hasCodexCredentialSignal(); }
  static hasCredentialSignal(): boolean { return this.hasCredentials(); }
  static hasValidAuthFileSync(): boolean { return this.hasCredentials(); }
  static async hasValidAuthFile(): Promise<boolean> { return this.hasCredentials(); }
  static isAvailable(): boolean {
    return process.platform === 'darwin' && existsSync('/usr/bin/sandbox-exec')
      && Boolean(resolveExecutable('codex')) && this.hasCredentials();
  }
  supportsModel(model: string): boolean {
    // Routing predicate only; qualification checks exact native catalog membership.
    return /^(gpt-|o[134](?:-|$)|codex-)/.test(model);
  }
  supportsEffort(): boolean { return true; }
  supportsBuiltInTools(): boolean { return false; }
  supportsStructuredOutput(): boolean { return true; }
  supportsCustomTools(): boolean { return true; }
  supportsMcpServers(): boolean { return false; }
  supportsNativeFileInspection(): boolean { return false; }
  supportsInspectionAuthority(): boolean { return true; }
  usesDispatchAdmission(): boolean { return true; }
  isAvailable(): boolean { return CodexProvider.isAvailable(); }
  unavailabilityReason(): string {
    return process.platform !== 'darwin'
      ? 'Codex brokered transport currently requires the validated macOS sandbox backend'
      : 'Codex requires an installed native runtime and a usable selected Codex login';
  }
  defaultModelForRole(role: ProviderRole): string {
    if (role === 'recon') return 'gpt-5.4-mini';
    if (role === 'meta_hunter' || role === 'falsifier') return 'gpt-5.6-sol';
    return 'gpt-5.5';
  }
  effectiveEffort(_model: string, requested: import('./types.js').EffortLevel): import('./types.js').EffortLevel {
    return requested === 'max' ? 'xhigh' : requested;
  }
  contextCapacityTrusted(model: string): boolean { return this.qualificationComplete.has(model); }
  validateConfiguration(model: string): void {
    if (process.platform !== 'darwin' || !existsSync('/usr/bin/sandbox-exec') || !resolveExecutable('codex')) {
      throw codexFailure('capability_mismatch', this.unavailabilityReason(), model);
    }
    if (['OPENAI_BASE_URL', 'OPENAI_API_BASE'].some(name => process.env[name] !== undefined)
      || process.env.ARGUS_CODEX_NATIVE_MODE === 'true') {
      throw codexFailure('invalid_request', 'Codex brokered transport does not accept ambient endpoint or native-filesystem overrides', model);
    }
    if (!CodexProvider.hasCredentials()) throw codexFailure('authentication', this.unavailabilityReason(), model);
    if (!this.supportsModel(model)) throw codexFailure('invalid_request', 'Unsupported Codex model identifier', model);
  }
  async prepareConfiguration(model: string): Promise<void> {
    this.validateConfiguration(model);
    this.runtime ??= prepareCodexRuntime();
    let qualification = this.qualified.get(model);
    if (!qualification) {
      qualification = this.runtime.then(runtime => qualifyCodexRuntime(runtime, model));
      this.qualified.set(model, qualification);
    }
    try { await qualification; this.qualificationComplete.add(model); }
    catch (error) { this.qualified.delete(model); this.qualificationComplete.delete(model); throw error; }
  }
  async call(options: ModelCallOptions, tracer?: Tracer, parentSpanId?: string): Promise<ModelCallResult> {
    if (!options.providerRequestContext?.dispatchAdmission) {
      throw codexFailure('capability_mismatch', 'Codex requires the preventive transport boundary and runner-owned dispatch admission', options.model);
    }
    const spanId = tracer && parentSpanId ? tracer.startSpan('agent_call', options.callName, parentSpanId) : undefined;
    const timeoutMs = Math.min(options.attemptTimeoutMs ?? Infinity, codexTimeoutMsForCall(options.callName));
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) throw codexFailure('invalid_request', 'Codex brokered calls require a positive bounded timeout', options.model);
    const deadline = new ProviderAttemptDeadline(timeoutMs, options.signal,
      codexFailure('deadline_exceeded', 'Codex attempt exceeded its deadline', options.model));
    try {
      await deadline.run(() => this.prepareConfiguration(options.model));
      const runtime = await deadline.run(() => this.runtime!);
      const credential = await deadline.run(() => this.credentialSource(runtime));
      const tools = [...(options.tools ?? []), ...inspectionToolsForCall(options)];
      const names = new Set<string>();
      for (const tool of tools) {
        if (names.has(tool.name)) throw codexFailure('invalid_request', 'Duplicate Argus tool registration', options.model);
        names.add(tool.name);
      }
      const result = await runCodexAppServer({ runtime, options: { ...options, signal: deadline.signal }, tools,
        upstream: nativeCodexUpstream(credential, DEFAULT_CODEX_GATEWAY_LIMITS.responseBytes, runtime.version.replace(/^codex-cli /, '')),
        redactionSecrets: Object.values(credential.headers).flatMap(value => [value, value.replace(/^Bearer /, '')]),
        marginalCostKnown: credential.surface === 'chatgpt',
        timeoutMs: deadline.remainingMs(), idleTimeoutMs: codexIdleTimeoutMsForCall(options.callName) });
      result.diagnostics = { ...result.diagnostics, credentialSurface: credential.surface,
        costKnown: credential.surface === 'chatgpt', costBasis: credential.surface === 'chatgpt' ? 'subscription-marginal' : 'unknown' };
      if (spanId && tracer) tracer.endSpan(spanId, { ...providerCorrelationAttributes(options), provider: 'codex',
        model: options.model, stop_reason: result.stopReason, physical_requests: result.numTurns, native_repo_inspection: false,
        providerDiagnostics: projectProviderDiagnostics(result.diagnostics) });
      return result;
    } catch (error) {
      const failure = this.classifyError(error, options.model);
      if (spanId && tracer) tracer.endSpan(spanId, { ...providerCorrelationAttributes(options), provider: 'codex', failure_kind: failure.kind,
        providerDiagnostics: projectProviderDiagnostics(failure.diagnostics) });
      throw attachProviderFailure(error, failure);
    } finally {
      deadline.dispose();
    }
  }
  classifyError(err: unknown, model: string): ProviderFailure {
    if (err instanceof CodexInvocationError) {
      const rawProviderStatus =
        typeof err.diagnostics.providerStatus === 'string'
          ? err.diagnostics.providerStatus
          : null;
      const kind: ProviderFailureKind = isPolicyRefusalReason(err)
        ? 'policy_refusal'
        : (
            {
              timeout: 'deadline_exceeded',
              transport_failure: 'transport',
              nonzero_exit: 'nonzero_exit',
              no_final_output: 'provider_unavailable',
              output_parse_failure: 'output_parse',
            } as const
          )[err.kind];
      return {
        kind,
        provider: 'codex',
        model,
        message: err.message,
        retryableSameProvider:
          kind === 'policy_refusal' ? false : err.retryable,
        fallbackEligible: providerFailureKindDefaults(kind).fallbackEligible,
        rawProviderStatus,
        rawStopReason:
          typeof err.diagnostics.stopReason === 'string'
            ? err.diagnostics.stopReason
            : null,
        terminationStage:
          err.kind === 'output_parse_failure'
            ? 'terminal_validation'
            : err.diagnostics.hadPartialOutput === true
              ? 'after_partial_output'
              : err.diagnostics.progressEvents === 0 || err.diagnostics.hadPartialOutput === false
                ? 'before_output'
                : 'unknown',
        diagnostics: redactDiagnostics(err.diagnostics),
      };
    }
    return classifyProviderError(err, 'codex', model);
  }
}
