import { describe, expect, it } from 'vitest';
import { createCodexOutputSchemaContract } from '../../src/providers/codex-output-schema.js';
import { validateJson } from '../../src/providers/codex-protocol.js';
import { extractProviderFailure } from '../../src/providers/outcomes.js';

// Fresh production-shaped contracts, never a stored audit response.
function hunterSchema(): Record<string, unknown> {
  return { type: 'object', additionalProperties: false, required: ['findings'], properties: {
    findings: { type: 'array', items: { type: 'object', required: ['id', 'location'], additionalProperties: false, properties: {
      id: { type: 'string' }, summary: { type: 'string' },
      location: { type: 'object', required: ['file'], additionalProperties: false, properties: {
        file: { type: 'string' }, function: { type: 'string' }, line: { type: ['number', 'null'] },
      } },
    } } },
    candidates: { type: 'array', items: { type: 'object', required: ['id'], additionalProperties: false, properties: {
      id: { type: 'string' }, sourcePremises: { type: 'array', items: { type: 'object', required: ['kind'], additionalProperties: false,
        properties: { kind: { type: 'string' }, snippet: { type: ['string', 'null'] } } } },
    } } },
  } };
}

describe('Codex wire-schema to domain-schema projection', () => {
  it('converts the formerly rejected optional hunter candidates placeholder to omission', () => {
    const original = hunterSchema();
    const contract = createCodexOutputSchemaContract(original);
    const wire = { findings: [], candidates: null };
    expect(() => validateJson(wire, original)).toThrow(); // Original failure predicate.
    expect(() => validateJson(wire, contract.wireSchema)).not.toThrow();
    expect(JSON.parse(contract.decode(JSON.stringify(wire)))).toEqual({ findings: [] });
  });

  it('projects object and array entries recursively without losing supplied nullable values', () => {
    const contract = createCodexOutputSchemaContract(hunterSchema());
    const wire = { findings: [{ id: 'fresh-id', summary: null,
      location: { file: 'src/Synthetic.sol', function: null, line: null } }],
    candidates: [{ id: 'fresh-candidate', sourcePremises: [{ kind: 'synthetic-kind', snippet: null }] }] };
    expect(JSON.parse(contract.decode(JSON.stringify(wire)))).toEqual({ findings: [{ id: 'fresh-id',
      location: { file: 'src/Synthetic.sol', line: null } }],
    candidates: [{ id: 'fresh-candidate', sourcePremises: [{ kind: 'synthetic-kind', snippet: null }] }] });
    expect(wire.findings[0].summary).toBeNull();
  });

  it('handles validator mitigation/checklist arrays and optional nested objects', () => {
    const schema = { type: 'object', required: ['verdict'], properties: {
      verdict: { type: 'string', enum: ['synthetic-verdict'] },
      mitigationsChecked: { type: 'array', items: { type: 'string' } },
      checklistResults: { type: 'array', items: { type: 'object', required: ['id'], properties: {
        id: { type: 'string' }, detail: { type: 'string' },
      } } },
      metadata: { type: 'object', required: ['source'], properties: { source: { type: 'string' }, note: { type: 'string' } } },
    } };
    const contract = createCodexOutputSchemaContract(schema);
    expect(JSON.parse(contract.decode(JSON.stringify({ verdict: 'synthetic-verdict', mitigationsChecked: null,
      checklistResults: [{ id: 'fresh-check', detail: null }], metadata: null })))).toEqual({
      verdict: 'synthetic-verdict', checklistResults: [{ id: 'fresh-check' }],
    });
  });

  it('preserves native nullable unions and required nulls, rather than removing every null', () => {
    const schema = { type: 'object', required: ['requiredNullable'], properties: {
      requiredNullable: { type: ['string', 'null'] },
      optionalNullable: { type: ['string', 'null'] },
      optionalUnion: { anyOf: [{ type: 'integer' }, { type: 'null' }] },
      optionalUnknown: {},
    } };
    const wire = { requiredNullable: null, optionalNullable: null, optionalUnion: null, optionalUnknown: null };
    expect(JSON.parse(createCodexOutputSchemaContract(schema).decode(JSON.stringify(wire)))).toEqual(wire);
  });

  it('preserves dictionaries whose value properties acquire optional placeholders', () => {
    const schema = { type: 'object', additionalProperties: { type: 'object', properties: {
      required: { type: 'string' }, optional: { type: 'string' },
    }, required: ['required'] } };
    const contract = createCodexOutputSchemaContract(schema);
    expect(JSON.parse(contract.decode('{"fresh":{"required":"present","optional":null}}')))
      .toEqual({ fresh: { required: 'present' } });
  });

  it.each([
    { findings: [], candidates: null, unknown: true },
    { findings: null, candidates: null },
    { findings: [{ id: null, summary: null, location: { file: 'src/Synthetic.sol', function: null, line: null } }], candidates: null },
    { findings: [], candidates: [{ id: 'fresh', sourcePremises: [{ kind: null, snippet: null }] }] },
    { findings: [] }, // Sent strict wire schema requires its introduced placeholders too.
  ])('rejects malformed wire/domain data without weakening required constraints %#', (value) => {
    expect(() => createCodexOutputSchemaContract(hunterSchema()).decode(JSON.stringify(value))).toThrow('schema');
  });

  it('rejects malformed JSON with a typed, content-free diagnostic', () => {
    let failure: unknown;
    try { createCodexOutputSchemaContract(hunterSchema()).decode('SYNTHETIC_SECRET_NOT_JSON'); } catch (error) { failure = error; }
    expect(extractProviderFailure(failure)?.kind).toBe('output_parse');
    expect(String(failure)).not.toContain('SYNTHETIC_SECRET');
  });

  it('pins the original and actually sent wire schema against caller mutation', () => {
    const original = hunterSchema();
    const contract = createCodexOutputSchemaContract(original);
    original.required = ['newRequired'];
    expect(Object.isFrozen(contract.wireSchema)).toBe(true);
    expect(Object.isFrozen(contract.wireSchema.properties)).toBe(true);
    expect(JSON.parse(contract.decode('{"findings":[],"candidates":null}'))).toEqual({ findings: [] });
  });
});
