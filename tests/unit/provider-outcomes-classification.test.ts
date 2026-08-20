import { describe, expect, it } from 'vitest';

import { classifyErrorKind } from '../../src/providers/outcomes.js';

describe('generic provider outcome classification', () => {
  it('uses structured HTTP status before incidental cancellation prose', () => {
    expect(classifyErrorKind({ status: 429, message: 'request aborted by upstream' }))
      .toBe('rate_limit');
  });

  it('does not infer auth or rate limits from unrelated digit runs', () => {
    expect(classifyErrorKind(new Error('request 140193 completed with an internal fault')))
      .toBe('provider_internal');
    expect(classifyErrorKind(new Error('trace 429123 could not be decoded')))
      .toBe('provider_internal');
  });

  it('recognizes quota exhaustion as terminal rather than retryable rate limiting', () => {
    expect(classifyErrorKind({ status: 429, type: 'insufficient_quota', message: 'usage limit reached' }))
      .toBe('quota_exhausted');
  });

  it('keeps explicit HTTP-like fallback diagnostics for untyped errors', () => {
    expect(classifyErrorKind(new Error('HTTP 503 service unavailable')))
      .toBe('provider_unavailable');
    expect(classifyErrorKind(new Error('status code: 401 authentication failed')))
      .toBe('authentication');
  });
});
