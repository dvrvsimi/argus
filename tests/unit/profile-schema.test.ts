import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import { ProtocolEntrySchema, validateProtocolEntry } from '../../src/context/protocol-schema.js';

const protocolsDir = join(dirname(fileURLToPath(import.meta.url)), '../../src/knowledge/protocols');
const profileFiles = readdirSync(protocolsDir).filter((f) => f.endsWith('.json'));

describe('[SCHEMA-1] protocol profile schema', () => {
  // Regression net: every shipped profile MUST validate, or the loader's skip-on-fail
  // would silently DROP it (losing its notABug rules / fingerprint / slug).
  it.each(profileFiles)('%s validates against the schema', (file) => {
    const raw = JSON.parse(readFileSync(join(protocolsDir, file), 'utf8'));
    const result = validateProtocolEntry(raw, file);
    expect(result.ok, result.error).toBe(true);
  });

  it('accepts a minimal sparse profile (id + core fields only)', () => {
    const min = { id: 'x', displayName: 'X', type: 't', trustModel: 'tm', notABug: [] };
    expect(ProtocolEntrySchema.safeParse(min).success).toBe(true);
  });

  it('rejects a prose-string fingerprint (SCHEMA-2)', () => {
    const bad = { id: 'x', displayName: 'X', type: 't', trustModel: 'tm', notABug: [], fingerprint: 'BTC LST prose' };
    expect(ProtocolEntrySchema.safeParse(bad).success).toBe(false);
  });

  it('rejects aggressiveSearchAreas with the {area} shape that crashed the chain-hunter', () => {
    const bad = {
      id: 'x', displayName: 'X', type: 't', trustModel: 'tm', notABug: [],
      aggressiveSearchAreas: [{ area: 'rewards', files: ['x.sol'] }],
    };
    expect(ProtocolEntrySchema.safeParse(bad).success).toBe(false);
  });

  it('rejects criticalFlows authored as strings', () => {
    const bad = {
      id: 'x', displayName: 'X', type: 't', trustModel: 'tm', notABug: [],
      criticalFlows: ['trace the thing'],
    };
    expect(ProtocolEntrySchema.safeParse(bad).success).toBe(false);
  });

  it('rejects criticalBugPatterns keyed on {name} instead of {pattern}', () => {
    const bad = {
      id: 'x', displayName: 'X', type: 't', trustModel: 'tm', notABug: [],
      criticalBugPatterns: [{ name: 'p', class: 'c' }],
    };
    expect(ProtocolEntrySchema.safeParse(bad).success).toBe(false);
  });

  it('accepts a well-formed aggressiveSearchArea (the corrected shape)', () => {
    const ok = {
      id: 'x', displayName: 'X', type: 't', trustModel: 'tm', notABug: [],
      aggressiveSearchAreas: [{ file: 'X.sol', functions: ['f'], vulnerabilities: ['v'] }],
    };
    expect(ProtocolEntrySchema.safeParse(ok).success).toBe(true);
  });

  it('rejects malformed known-issue and intended-design claim elements', () => {
    const bad = {
      id: 'x', displayName: 'X', type: 't', trustModel: 'tm', notABug: [],
      knownIssueClaims: [{ id: 'KI-1', status: 'fixed' }],
      intendedDesignClaims: [{ id: 'ID-1', claim: 'draft prose without provenance' }],
    };
    expect(ProtocolEntrySchema.safeParse(bad).success).toBe(false);
  });

  it('rejects incomplete program context instead of silently dropping policy facts', () => {
    const bad = {
      id: 'x', displayName: 'X', type: 't', trustModel: 'tm', notABug: [],
      programContext: {
        platform: 'HackerOne',
        programUrl: 'https://hackerone.com/example',
        asset: { identifier: 'repo', eligibleForBounty: true },
      },
    };
    expect(ProtocolEntrySchema.safeParse(bad).success).toBe(false);
  });
});
