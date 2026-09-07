import { randomUUID } from 'node:crypto';
import type {
  ModelCallOptions,
  ModelCallResult,
  ProviderRequestVisibility,
} from './types.js';
import { sanitizeProviderMessage } from './outcomes.js';
import { createFileTools, createScopedFileTools } from '../utils/file-tools.js';
import { validateInspectionSession } from '../inspection/inspection-session.js';

/** Explicit authority overrides cwd; undefined preserves direct-adapter compatibility. */
export function inspectionToolsForCall(options: ModelCallOptions): import('./types.js').ToolDefinition[] {
  if (options.inspection?.mode === 'supplied-source-only') return [];
  const session = options.inspection?.mode === 'brokered' ? options.inspection.session : undefined;
  const cwd = session?.root ?? options.cwd;
  if (!cwd) return [];
  if (session) validateInspectionSession(session, cwd, options.accessPolicy);
  return options.accessPolicy ? createScopedFileTools(options.accessPolicy, session) : createFileTools(cwd, session);
}

export interface ProviderRequestSummary {
  providerRequestId?: string;
  usage?: ModelCallResult['usage'];
  costUsd?: number;
}

function providerRequestIdFromError(error: unknown): string | undefined {
  if (error === null || typeof error !== 'object') return undefined;
  const record = error as Record<string, unknown>;
  for (const key of ['requestId', 'request_id']) {
    if (typeof record[key] === 'string' && record[key]) {
      return sanitizeProviderMessage(record[key], 200);
    }
  }
  const headers = record.headers;
  if (headers !== null && typeof headers === 'object') {
    const get = (headers as { get?: unknown }).get;
    if (typeof get === 'function') {
      const value = (get as (name: string) => unknown).call(headers, 'x-request-id');
      if (typeof value === 'string' && value) return sanitizeProviderMessage(value, 200);
    }
    const value = (headers as Record<string, unknown>)['x-request-id'];
    if (typeof value === 'string' && value) return sanitizeProviderMessage(value, 200);
  }
  return undefined;
}

/** Correlation fields shared by every provider-owned agent span. */
export function providerCorrelationAttributes(
  options: Pick<ModelCallOptions, 'providerRequestContext'>,
): Record<string, unknown> {
  const context = options.providerRequestContext;
  return context
    ? {
        call_id: context.callId,
        attempt_id: context.attemptId,
        route_reason: context.routeReason,
        prompt_manifest_id: context.promptManifestId,
      }
    : {};
}

/**
 * Account for one adapter-visible request. Direct transports invoke this once
 * per HTTP turn. SDK/CLI adapters invoke it once for the opaque session and
 * explain why internal wire cardinality cannot be observed.
 */
export async function observeProviderRequest<T>(
  options: Pick<ModelCallOptions, 'providerRequestContext' | 'signal'>,
  metadata: {
    operation: string;
    visibility: ProviderRequestVisibility;
    opacityReason?: string;
  },
  start: () => Promise<T>,
  summarize?: (value: T) => ProviderRequestSummary,
): Promise<T> {
  const context = options.providerRequestContext;
  if (!context) return start();
  const record = (request: Parameters<typeof context.record>[0]): void => {
    try {
      context.record(request);
    } catch {
      // Request accounting is diagnostic-only and must not alter transport.
    }
  };

  const startedAt = new Date().toISOString();
  const startMs = Date.now();
  const base = {
    requestId: `request_${randomUUID()}`,
    callId: context.callId,
    attemptId: context.attemptId,
    routeReason: context.routeReason,
    operation: metadata.operation,
    visibility: metadata.visibility,
    startedAt,
    ...(metadata.opacityReason
      ? { opacityReason: sanitizeProviderMessage(metadata.opacityReason) }
      : {}),
  } as const;

  try {
    const value = await start();
    let summary: ProviderRequestSummary = {};
    try {
      summary = summarize?.(value) ?? {};
    } catch {
      // Accounting enrichment is diagnostic-only and must not fail a call.
    }
    record({
      ...base,
      durationMs: Date.now() - startMs,
      outcome: 'completed',
      ...summary,
    });
    return value;
  } catch (error) {
    const cancelled = options.signal?.aborted === true ||
      (error !== null && typeof error === 'object' &&
        ((error as { name?: unknown }).name === 'AbortError' ||
          (error as { code?: unknown }).code === 'ABORT_ERR'));
    const providerRequestId = providerRequestIdFromError(error);
    record({
      ...base,
      durationMs: Date.now() - startMs,
      outcome: cancelled ? 'cancelled' : 'failed',
      ...(providerRequestId ? { providerRequestId } : {}),
      error: sanitizeProviderMessage(error),
    });
    throw error;
  }
}

/** Link external cancellation to a provider-owned timeout controller. */
export function linkAbortSignal(
  controller: AbortController,
  signal: AbortSignal | undefined,
): () => void {
  if (!signal) return () => {};
  const abort = () => controller.abort(signal.reason);
  if (signal.aborted) abort();
  else signal.addEventListener('abort', abort, { once: true });
  return () => signal.removeEventListener('abort', abort);
}

export function joinCacheableUserPrompt(options: Pick<ModelCallOptions, 'prompt' | 'cacheableUserPrefix'>): string {
  return typeof options.cacheableUserPrefix === 'string' && options.cacheableUserPrefix.length > 0
    ? `${options.cacheableUserPrefix}\n\n${options.prompt}`
    : options.prompt;
}

function normalizeNestedJsonSchema(
  schema: Record<string, unknown>,
  options?: { forceClosedObjects?: boolean; nullableOptionalProperties?: boolean },
): Record<string, unknown> {
  const normalized: Record<string, unknown> = { ...schema };

  if (normalized.properties && typeof normalized.properties === 'object' && !Array.isArray(normalized.properties)) {
    const properties = normalized.properties as Record<string, unknown>;
    const required = Array.isArray(normalized.required)
      ? new Set(normalized.required.filter((item): item is string => typeof item === 'string'))
      : new Set<string>();
    normalized.properties = Object.fromEntries(
      Object.entries(properties).map(([key, value]) => {
        const nested = value && typeof value === 'object' && !Array.isArray(value)
          ? normalizeNestedJsonSchema(value as Record<string, unknown>, options)
          : value;
        return [
          key,
          options?.nullableOptionalProperties && !required.has(key) && nested && typeof nested === 'object' && !Array.isArray(nested)
            ? makeNullable(nested as Record<string, unknown>)
            : nested,
        ];
      }),
    );
    if (options?.forceClosedObjects) {
      normalized.additionalProperties = false;
      normalized.required = Object.keys(properties);
    }
  }

  if (normalized.items && typeof normalized.items === 'object' && !Array.isArray(normalized.items)) {
    normalized.items = normalizeNestedJsonSchema(normalized.items as Record<string, unknown>, options);
  }

  if (
    normalized.additionalProperties &&
    typeof normalized.additionalProperties === 'object' &&
    !Array.isArray(normalized.additionalProperties)
  ) {
    normalized.additionalProperties = normalizeNestedJsonSchema(
      normalized.additionalProperties as Record<string, unknown>,
      options,
    );
  }

  return normalized;
}

function makeNullable(schema: Record<string, unknown>): Record<string, unknown> {
  if (schema.type === undefined) {
    return {
      anyOf: [
        schema,
        { type: 'null' },
      ],
    };
  }
  if (Array.isArray(schema.type)) {
    return schema.type.includes('null') ? schema : { ...schema, type: [...schema.type, 'null'] };
  }
  if (schema.type === 'null') return schema;
  return { ...schema, type: [schema.type, 'null'] };
}

export function normalizeJsonSchemaForOpenAI(schema: Record<string, unknown>): Record<string, unknown> {
  return normalizeNestedJsonSchema(schema, {
    forceClosedObjects: true,
    nullableOptionalProperties: true,
  });
}

export function normalizeSchemaForCodex(schema: Record<string, unknown>): Record<string, unknown> {
  return normalizeNestedJsonSchema(schema, {
    forceClosedObjects: true,
    nullableOptionalProperties: true,
  });
}
