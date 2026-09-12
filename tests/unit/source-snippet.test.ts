import { describe, expect, it } from 'vitest';
import { sourceSnippetMatches, sourceSnippetMatchKind } from '../../src/verify/source-snippet.js';

describe('source snippet presentation normalization', () => {
  it('accepts indentation, CRLF and token-separating formatting changes', () => {
    expect(sourceSnippetMatches('contract Synthetic {\r\n  function f(uint x) external { x += 1; }\r\n}',
      'function f ( uint x ) external\n{ x += 1 ; }')).toBe(true);
  });
  it('accepts ordered exact segments separated by standalone elision lines', () => {
    const source = `function checkpoint(uint amount) external {
      uint balanceBefore = balance;
      balance += amount;
      emit Checkpoint(balanceBefore, balance);
      accounting.sync(balance);
      return;
    }`;
    const snippet = `function checkpoint(uint amount) external {
      uint balanceBefore = balance;
      ...
      emit Checkpoint(balanceBefore, balance);
      ...
      accounting.sync(balance);
      return;
    }`;
    expect(sourceSnippetMatches(source, snippet)).toBe(true);
    expect(sourceSnippetMatchKind(source, snippet)).toBe('ordered-abbreviation');
  });
  it('accepts exact ordered lines after an explicit elision while surfacing abbreviation', () => {
    const source = `function checkpoint(uint amount) external {
      uint balanceBefore = balance;
      balance += amount;
      emit Checkpoint(balanceBefore, balance);
      accounting.sync(balance);
      return;
    }`;
    const snippet = `function checkpoint(uint amount) external {
      ...
      emit Checkpoint(balanceBefore, balance);
      return;
    }`;
    expect(sourceSnippetMatches(source, snippet)).toBe(true);
    expect(sourceSnippetMatchKind(source, snippet)).toBe('ordered-abbreviation');
  });
  it.each([
    ['function checkpoint(uint amount) external { return; }', '...\nreturn;'],
    ['function checkpoint(uint amount) external { return; }', 'function checkpoint(uint amount) external {\n...'],
    ['function checkpoint(uint amount) external { return; }', 'function checkpoint(...) external { return; }'],
    ['function checkpoint(uint amount) external { emit Done(amount); return; }',
      'emit Done(amount);\n...\nfunction checkpoint(uint amount) external {'],
    ['function checkpoint(uint amount) external { emit Done(amount); return; }',
      'function checkpoint(uint amount) external {\n...\nemit Done(other); return; }'],
    ['function checkpoint(uint amount) external { emit Done(amount); return; }',
      'function checkpoint(uint amount) external {\n...\n...\nreturn; }'],
  ])('rejects unsafe elision form %#', (source, snippet) => {
    expect(sourceSnippetMatches(source, snippet)).toBe(false);
  });
  it.each([
    ['value = "a b";', 'value = "ab";'],
    ['uint amount = 1;', 'uint mount = 1;'],
    ['value++;', 'value + +;'],
    ['value &= 1;', 'value & = 1;'],
    ['value = 0x12;', 'value = 0 x12;'],
    ['// value = 1;', 'value = 1;'],
    ['value = 1;', ''],
  ])('does not normalize semantic differences %#', (source, snippet) => {
    expect(sourceSnippetMatches(source, snippet)).toBe(false);
  });
});
