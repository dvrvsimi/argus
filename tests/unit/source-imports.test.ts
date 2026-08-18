import { describe, expect, it } from 'vitest';

import {
  extractSolidityImportReferences,
  extractSolidityImportSpecifiers,
} from '../../src/context/source-imports.js';

describe('syntax-aware Solidity import extraction', () => {
  it('accepts the supported Solidity import forms and preserves source lines', () => {
    const source = [
      'import "./Bare.sol";',
      'import "./Alias.sol" as Alias;',
      'import * as Helpers from "./Helpers.sol";',
      'import {',
      '  A,',
      '  B as C',
      '} from "./Named.sol";',
    ].join('\n');

    expect(extractSolidityImportReferences(source)).toEqual([
      { specifier: './Bare.sol', line: 1 },
      { specifier: './Alias.sol', line: 2 },
      { specifier: './Helpers.sol', line: 3 },
      { specifier: './Named.sol', line: 4 },
    ]);
  });

  it('ignores import-shaped text in comments and string literals', () => {
    const source = [
      '// import "./LineComment.sol";',
      '/* import { X } from "./BlockComment.sol"; */',
      'string constant NOTE = "import \\"./String.sol\\";";',
      'import { Real } from "./Real.sol";',
    ].join('\n');

    expect(extractSolidityImportSpecifiers(source)).toEqual(['./Real.sol']);
  });

  it('requires a complete import statement', () => {
    expect(extractSolidityImportSpecifiers('import "./Incomplete.sol"')).toEqual([]);
  });
});
