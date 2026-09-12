export type KimiErrorKind =
  | 'content_filter'
  | 'config'
  | 'protocol'
  | 'invalid_request'
  | 'context_length'
  | 'rate_limit'
  | 'quota_exhausted'
  | 'auth'
  | 'server'
  | 'timeout'
  | 'network'
  | 'unknown';

export interface KimiPartialDiagnostics {
  partialContentChars: number;
  partialReasoningChars: number;
  partialToolFragments: number;
  partialToolArgumentChars: number;
  completionId?: string;
}

export interface KimiErrorMetadata {
  completionId?: string;
  partial?: KimiPartialDiagnostics;
  rawOutputRef?: {
    artifactId: string;
    sha256: string;
    bytes: number;
    mediaType: string;
  };
}

export class KimiProviderError extends Error {
  readonly name: string = 'KimiProviderError';
  completionId?: string;
  partial?: KimiPartialDiagnostics;
  rawOutputRef?: KimiErrorMetadata['rawOutputRef'];
  terminationStage?: 'before_output' | 'after_partial_output' | 'terminal_validation' | 'unknown';

  constructor(
    readonly kind: KimiErrorKind,
    message: string,
    readonly status?: number,
    readonly requestId?: string,
    metadata: KimiErrorMetadata = {},
  ) {
    super(message);
    this.completionId = metadata.completionId;
    this.partial = metadata.partial;
    this.rawOutputRef = metadata.rawOutputRef;
  }
}

export class KimiContentFilterError extends KimiProviderError {
  override readonly name: string = 'KimiContentFilterError';

  constructor(
    message: string,
    status?: number,
    requestId?: string,
    metadata: KimiErrorMetadata = {},
  ) {
    super('content_filter', message, status, requestId, metadata);
  }
}

export class KimiConfigError extends KimiProviderError {
  override readonly name = 'KimiConfigError';

  constructor(message: string) {
    super('config', message);
  }
}

export class KimiCircuitOpenError extends KimiContentFilterError {
  override readonly name = 'KimiCircuitOpenError';
  readonly blockedByCircuit = true as const;

  constructor(readonly lane: string) {
    super(`[kimi] content-filter circuit is open for lane '${lane}' in this audit`);
  }
}

export class KimiQuotaCircuitOpenError extends KimiProviderError {
  override readonly name = 'KimiQuotaCircuitOpenError';
  readonly blockedByCircuit = true as const;

  constructor(readonly surface: string) {
    super('quota_exhausted', `[kimi] quota circuit is open for surface '${surface}' in this audit`);
  }
}

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object'
    ? value as Record<string, unknown>
    : undefined;
}

function nestedError(err: Record<string, unknown>): Record<string, unknown> {
  const direct = record(err.error);
  if (direct) return direct;
  const response = record(err.response);
  const data = response ? record(response.data) : undefined;
  return data ? record(data.error) ?? data : {};
}

function requestIdFrom(err: Record<string, unknown>, body: Record<string, unknown>): string | undefined {
  if (typeof err.requestID === 'string') return err.requestID;
  if (typeof err.request_id === 'string') return err.request_id;
  if (typeof body.request_id === 'string') return body.request_id;
  const headers = record(err.headers);
  const get = headers?.get;
  if (typeof get === 'function') {
    const value = (get as (name: string) => unknown).call(headers, 'x-request-id');
    if (typeof value === 'string') return value;
  }
  return undefined;
}

function partialDiagnosticsFrom(err: unknown): KimiPartialDiagnostics | undefined {
  const errorRecord = record(err);
  const partial = errorRecord ? record(errorRecord.kimiPartialDiagnostics) : undefined;
  if (!partial) return undefined;
  const count = (value: unknown): number =>
    typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : 0;
  const completionId = typeof partial.completionId === 'string'
    ? partial.completionId
    : undefined;
  return {
    partialContentChars: count(partial.partialContentChars),
    partialReasoningChars: count(partial.partialReasoningChars),
    partialToolFragments: count(partial.partialToolFragments),
    partialToolArgumentChars: count(partial.partialToolArgumentChars),
    ...(completionId ? { completionId } : {}),
  };
}

function preservePartial<T extends KimiProviderError>(classified: T, raw: unknown): T {
  const partial = classified.partial ?? partialDiagnosticsFrom(raw);
  if (partial) {
    classified.partial = partial;
    classified.completionId ??= partial.completionId;
  }
  return classified;
}

export function classifyKimiError(err: unknown): KimiProviderError {
  if (err instanceof KimiProviderError) return preservePartial(err, err);
  const anyErr = record(err) ?? {};
  const response = record(anyErr.response);
  const statusValue = anyErr.status ?? response?.status;
  const status = typeof statusValue === 'number' ? statusValue : undefined;
  const body = nestedError(anyErr);
  const type = typeof body.type === 'string' ? body.type : '';
  const code = typeof body.code === 'string' ? body.code : '';
  const message = err instanceof Error
    ? err.message
    : typeof anyErr.message === 'string'
      ? anyErr.message
      : typeof body.message === 'string'
        ? body.message
        : String(err);
  const combined = `${type} ${code} ${message}`;
  const transportIdentity = [anyErr.name, anyErr.code, record(anyErr.cause)?.code, code]
    .filter((value): value is string => typeof value === 'string').join(' ');
  const requestId = requestIdFrom(anyErr, body);

  if (type === 'content_filter' || code === 'content_filter' || /content[_ -]?filter/i.test(combined)) {
    return preservePartial(new KimiContentFilterError(message, status, requestId), err);
  }
  if (status === 400 && /context|length|token limit|maximum context/i.test(combined)) {
    return preservePartial(new KimiProviderError('context_length', message, status, requestId), err);
  }
  if (
    /quota|membership|rolling window|weekly|usage limit|balance|insufficient/i.test(combined) &&
    (status === 403 || status === 429 || /quota|limit|balance/i.test(code))
  ) {
    return preservePartial(new KimiProviderError('quota_exhausted', message, status, requestId), err);
  }
  if (
    status === 401 ||
    status === 403 ||
    /invalid api key|authentication|set (?:moonshot|kimi_code)_api_key|requires .*api_key/i.test(combined)
  ) {
    return preservePartial(new KimiProviderError('auth', message, status, requestId), err);
  }
  if (status === 429) {
    return preservePartial(new KimiProviderError(
      /quota|membership|rolling window|weekly|usage limit|balance|insufficient/i.test(combined)
        ? 'quota_exhausted'
        : 'rate_limit',
      message,
      status,
      requestId,
    ), err);
  }
  if (status !== undefined && status >= 500) {
    return preservePartial(new KimiProviderError('server', message, status, requestId), err);
  }
  if (status === 408 || /ETIMEDOUT|idle timeout|request timed out|absolute timeout/i.test(message) ||
    /\b(?:ETIMEDOUT|UND_ERR_CONNECT_TIMEOUT|UND_ERR_HEADERS_TIMEOUT|UND_ERR_BODY_TIMEOUT|APIConnectionTimeoutError)\b/.test(transportIdentity)) {
    return preservePartial(new KimiProviderError('timeout', message, status, requestId), err);
  }
  if (/ECONNRESET|ECONNREFUSED|ENOTFOUND|EAI_AGAIN|fetch failed|connection error/i.test(message) ||
    /\b(?:ECONNRESET|ECONNREFUSED|ENOTFOUND|EAI_AGAIN|UND_ERR_SOCKET|APIConnectionError)\b/.test(transportIdentity)) {
    return preservePartial(new KimiProviderError('network', message, status, requestId), err);
  }
  if (
    status === 400 ||
    /invalid[_ -]?request|bad request|unsupported (?:parameter|value)/i.test(combined)
  ) {
    return preservePartial(new KimiProviderError('invalid_request', message, status, requestId), err);
  }
  return preservePartial(new KimiProviderError('unknown', message, status, requestId), err);
}

export function isKimiRetryable(err: unknown): boolean {
  const classified = err instanceof KimiProviderError ? err : classifyKimiError(err);
  return classified.kind === 'rate_limit' || classified.kind === 'server' || classified.kind === 'network';
}
