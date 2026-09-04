import { describe, expect, it } from 'vitest';

import { buildSourceBundleIdentity } from '../../src/context/source-provenance.js';

describe('source bundle identity', () => {
  it('binds both primary and evidence bytes and their corpus roles', () => {
    const primary = [{ path: 'src/A.sol', content: 'contract A {}' }];
    const withEvidence = buildSourceBundleIdentity(primary, [{ path: 'test/A.t.sol', content: 'contract AT {}' }]);
    const withoutEvidence = buildSourceBundleIdentity(primary);
    expect(withEvidence.sha256).not.toBe(withoutEvidence.sha256);
    expect(withEvidence.files.map((file) => [file.path, file.corpusRole])).toEqual([
      ['src/A.sol', 'primary'],
      ['test/A.t.sol', 'evidence'],
    ]);
  });

  it('rejects duplicate paths across corpora', () => {
    expect(() => buildSourceBundleIdentity(
      [{ path: './src/A.sol', content: 'one' }],
      [{ path: 'src/A.sol', content: 'two' }],
    )).toThrow('Duplicate source path');
  });
});
