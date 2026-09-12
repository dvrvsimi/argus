const TOKEN_PATTERN = /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\/\/[^\r\n]*|\/\*[\s\S]*?\*\/|[A-Za-z_$][\w$]*|0[xX][\da-fA-F_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d[\d_]*)?|>>=|<<=|===|!==|=>|==|!=|<=|>=|&&|\|\||\+\+|--|\+=|-=|\*=|\/=|%=|&=|\|=|\^=|\*\*|<<|>>|::|->|:=|\S/g;
const STANDALONE_ELISION = /^\s*(?:\.\.\.|…)\s*$/u;
const MIN_ELIDED_TOTAL_TOKENS = 8;
const MIN_SUBSTANTIVE_ELIDED_LINES = 2;

export type SourceSnippetMatchKind = 'contiguous' | 'ordered-abbreviation' | 'mismatch';

function tokens(value: string): string[] {
  return value.match(TOKEN_PATTERN) ?? [];
}

function findSegment(actual: readonly string[], expected: readonly string[], start: number): number {
  for (let index = start; index + expected.length <= actual.length; index++) {
    if (expected.every((token, offset) => token === actual[index + offset])) return index;
  }
  return -1;
}

function orderedAbbreviationMatches(actual: readonly string[], snippet: string): boolean {
  const lines = snippet.trim().split(/\r?\n/u).filter(line => line.trim().length > 0);
  const markers = lines.map(line => STANDALONE_ELISION.test(line));
  if (!markers.some(Boolean) || markers[0] || markers[markers.length - 1] ||
    markers.some((marker, index) => marker && markers[index - 1])) return false;
  const quotedLines = lines.filter((_, index) => !markers[index]).map(tokens);
  const totalTokens = quotedLines.reduce((count, line) => count + line.length, 0);
  if (totalTokens < MIN_ELIDED_TOTAL_TOKENS ||
    quotedLines.filter(line => line.length >= 3).length < MIN_SUBSTANTIVE_ELIDED_LINES) return false;
  let cursor = 0;
  for (const line of quotedLines) {
    if (line.length === 0) return false;
    const index = findSegment(actual, line, cursor);
    if (index < 0) return false;
    cursor = index + line.length;
  }
  return true;
}

/** Whitespace may change presentation, but identifiers, operators and quoted
 * literals must still match. Keep comments as tokens: comment text is not code.
 * A standalone ellipsis line marks an abbreviated quotation. Every quoted line
 * must still occur exactly and in order inside the sealed range; inline,
 * leading, trailing and consecutive ellipses are never treated as wildcards. */
export function sourceSnippetMatchKind(source: string, snippet: string): SourceSnippetMatchKind {
  const actual = tokens(source);
  const expected = tokens(snippet);
  if (expected.length === 0) return 'mismatch';
  if (findSegment(actual, expected, 0) >= 0) return 'contiguous';
  return orderedAbbreviationMatches(actual, snippet) ? 'ordered-abbreviation' : 'mismatch';
}

export function sourceSnippetMatches(source: string, snippet: string): boolean {
  return sourceSnippetMatchKind(source, snippet) !== 'mismatch';
}

/**
 * Locate the 1-based line span of a snippet inside the source. Returns null
 * when the snippet does not match (same matching rules as
 * sourceSnippetMatchKind: contiguous token segment, or ordered abbreviation
 * with standalone ellipsis lines).
 */
export function locateSnippetSpan(source: string, snippet: string): [number, number] | null {
  // Tokenize the full source with byte offsets so multi-line tokens (block
  // comments) match sourceSnippetMatchKind's tokenization exactly.
  const matches = [...source.matchAll(TOKEN_PATTERN)];
  const all = matches.map(match => match[0]);
  const startLine: number[] = [];
  const endLine: number[] = [];
  let line = 1;
  let pos = 0;
  const countNewlines = (value: string): number => (value.match(/\n/g) ?? []).length;
  matches.forEach((match) => {
    line += countNewlines(source.slice(pos, match.index!));
    startLine.push(line);
    const inside = countNewlines(match[0]);
    endLine.push(line + inside);
    line += inside;
    pos = match.index! + match[0].length;
  });
  const expected = tokens(snippet);
  if (expected.length === 0) return null;
  const contiguous = findSegment(all, expected, 0);
  if (contiguous >= 0) return [startLine[contiguous], endLine[contiguous + expected.length - 1]];
  if (!orderedAbbreviationMatches(all, snippet)) return null;
  // ordered abbreviation: span from the first quoted line's first token to the
  // last quoted line's last token
  const lines = snippet.trim().split(/\r?\n/u).filter(line => line.trim().length > 0);
  const markers = lines.map(line => STANDALONE_ELISION.test(line));
  const quotedLines = lines.filter((_, index) => !markers[index]).map(tokens);
  let cursor = 0;
  let first = -1;
  let last = -1;
  for (const quoted of quotedLines) {
    const index = findSegment(all, quoted, cursor);
    if (index < 0) return null;
    if (first < 0) first = index;
    last = index + quoted.length - 1;
    cursor = index + quoted.length;
  }
  return first < 0 ? null : [startLine[first], endLine[last]];
}
