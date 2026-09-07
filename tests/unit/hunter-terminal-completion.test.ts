import { describe, expect, it } from 'vitest';
import { parseDirectHunterFindings } from '../../src/agents/coordinator.js';

describe('direct hunter terminal completion', () => {
  it.each(['max_turns', 'error_max_turns', 'max-turns', 'max_tokens', 'max_output_tokens', 'length'])(
    'does not accept %s as clean even when prior output is valid JSON', (stopReason) => {
      for (const text of ['', '{"findings":[],"candidates":[]}']) {
        const parsed = parseDirectHunterFindings(text, 'logic', { stopReason, toolCalls: 2 });
        expect(parsed.outputStatus).toBe('truncated');
        expect(parsed.normalizationWarnings.length).toBeGreaterThan(0);
      }
    },
  );

  it.each(['completed', 'stop', 'end_turn', undefined])(
    'requires terminal JSON after inspection tools with stop reason %s', (stopReason) => {
      expect(parseDirectHunterFindings('', 'logic', { stopReason, toolCalls: 3 }).outputStatus)
        .toBe('empty-suspicious');
      expect(parseDirectHunterFindings('{"findings":[]}', 'logic', { stopReason, toolCalls: 3 }).outputStatus)
        .toBe('ok');
    },
  );
});
