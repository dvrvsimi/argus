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
  readonly name: string = 'KimiProviderError';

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
  override readonly name = 'KimiContentFilterError';

  constructor(message: string, status?: number, requestId?: string) {
    super('content_filter', message, status, requestId);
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

export function classifyKimiError(err: unknown): KimiProviderError {
  if (err instanceof KimiProviderError) return err;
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
  const requestId = requestIdFrom(anyErr, body);

  if (type === 'content_filter' || code === 'content_filter' || /content[_ -]?filter/i.test(combined)) {
    return new KimiContentFilterError(message, status, requestId);
  }
  if (status === 400 && /context|length|token limit|maximum context/i.test(combined)) {
    return new KimiProviderError('context_length', message, status, requestId);
  }
  if (
    status === 401 ||
    status === 403 ||
    /invalid api key|authentication|set (?:moonshot|kimi_code)_api_key|requires .*api_key/i.test(combined)
  ) {
    return new KimiProviderError('auth', message, status, requestId);
  }
  if (status === 429) {
    return new KimiProviderError(
      /quota|membership|rolling window|balance|insufficient/i.test(combined)
        ? 'quota_exhausted'
        : 'rate_limit',
      message,
      status,
      requestId,
    );
  }
  if (status !== undefined && status >= 500) {
    return new KimiProviderError('server', message, status, requestId);
  }
  if (/ECONNRESET|ETIMEDOUT|ECONNREFUSED|ENOTFOUND|EAI_AGAIN|fetch failed|idle timeout/i.test(message)) {
    return new KimiProviderError('network', message, status, requestId);
  }
  return new KimiProviderError('unknown', message, status, requestId);
}

export function isKimiRetryable(err: unknown): boolean {
  const classified = err instanceof KimiProviderError ? err : classifyKimiError(err);
  return classified.kind === 'rate_limit' || classified.kind === 'server' || classified.kind === 'network';
}
