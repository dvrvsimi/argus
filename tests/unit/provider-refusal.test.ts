import { describe, expect, it } from 'vitest';

import { parseDirectHunterFindings } from '../../src/agents/coordinator.js';
import {
  isPolicyRefusalReason,
  isPolicyRefusalText,
  normalizePolicyStopReason,
} from '../../src/providers/refusal.js';

describe('provider policy refusal handling', () => {
  const banner = [
    "This content can't be shown",
    'We take extra caution with cybersecurity requests.',
    'Trusted Access: https://openai.com/form/enterprise-trusted-access-for-cyber/',
  ].join('\n');

  it('recognizes service banners returned as plain model text', () => {
    expect(isPolicyRefusalText(banner)).toBe(true);
    expect(normalizePolicyStopReason(null, banner, null)).toBe('refusal');
  });

  it('recognizes refusal diagnostics on thrown provider errors', () => {
    const error = Object.assign(new Error('provider process exited'), {
      diagnostics: { stderrTail: banner },
    });
    expect(isPolicyRefusalReason(error)).toBe(true);
  });

  it('recognizes top-level and nested provider refusal statuses', () => {
    expect(normalizePolicyStopReason(null, '', 'refusal')).toBe('refusal');
    expect(normalizePolicyStopReason('content_filter', '', null)).toBe('content_filter');
    expect(isPolicyRefusalReason(Object.assign(new Error('provider process exited'), {
      providerStatus: 'refusal',
    }))).toBe(true);
    expect(isPolicyRefusalReason(Object.assign(new Error('provider process exited'), {
      diagnostics: { metadata: { provider_status: 'content_filter' } },
    }))).toBe(true);
  });

  it('recognizes bounded provider refusal wording without matching arbitrary discussion', () => {
    expect(isPolicyRefusalReason(new Error('request was refused by the model provider'))).toBe(true);
    expect(isPolicyRefusalReason(new Error('output discussed the word refusal'))).toBe(false);
    expect(isPolicyRefusalReason(Object.assign(new Error('provider process exited'), {
      diagnostics: { rawOutput: 'refusal' },
    }))).toBe(false);
  });

  it('does not classify ordinary malformed output as a policy refusal', () => {
    expect(isPolicyRefusalText('not JSON: security review incomplete')).toBe(false);
    expect(normalizePolicyStopReason('max_tokens', 'partial response')).toBe('max_tokens');
  });

  it('records a plain-text hunter banner as policy-refusal rather than parse-failed', () => {
    const parsed = parseDirectHunterFindings(banner, 'access-control');
    expect(parsed.outputStatus).toBe('policy-refusal');
    expect(parsed.findings).toEqual([]);
    expect(parsed.candidates).toEqual([]);
  });
});
