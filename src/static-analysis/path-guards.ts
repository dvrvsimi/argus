import type { FileContent, PathGuardEvidence, RelationalNode } from '../types/index.js';

export interface PathGuardOptions {
  sinkLine?: number;
  missingGuards?: string[];
  maxGuards?: number;
}

export function buildSourceMap(files: Array<Pick<FileContent, 'path' | 'content'>>): Map<string, string> {
  return new Map(files.map((file) => [file.path, file.content]));
}

function normalize(value: string): string {
  return value.toLowerCase().replace(/\s+/g, ' ').trim();
}

function stripLineComment(line: string): string {
  const idx = line.indexOf('//');
  return idx >= 0 ? line.slice(0, idx) : line;
}

function stripBlockComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, (match) => match.replace(/[^\n]/g, ' '));
}

function stripStringLiterals(line: string): string {
  return line
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/'(?:\\.|[^'\\])*'/g, "''");
}

function findMatchingParen(text: string, openIdx: number): number {
  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    const ch = text[i];
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function extractCallCondition(line: string, keyword: 'require' | 'assert'): string | undefined {
  const idx = line.indexOf(keyword);
  if (idx < 0) return undefined;
  const open = line.indexOf('(', idx + keyword.length);
  if (open < 0) return undefined;
  const close = findMatchingParen(line, open);
  if (close < 0) return undefined;
  const raw = line.slice(open + 1, close);
  const comma = raw.indexOf(',');
  return (comma >= 0 ? raw.slice(0, comma) : raw).trim();
}

function extractIfRevertCondition(line: string): string | undefined {
  const ifIdx = line.indexOf('if');
  if (ifIdx < 0 || !/\b(revert|return)\b/.test(line)) return undefined;
  const open = line.indexOf('(', ifIdx + 2);
  if (open < 0) return undefined;
  const close = findMatchingParen(line, open);
  if (close < 0) return undefined;
  return line.slice(open + 1, close).trim();
}

function extractGuardCall(line: string): string | undefined {
  const match = line.match(/\b(_?(?:check|require|validate|verify|assert)[A-Za-z0-9_]*|hasRole|only[A-Z][A-Za-z0-9_]*)\s*\(([^;]*)\)/);
  if (!match) return undefined;
  return `${match[1]}(${match[2].slice(0, 160)})`;
}

function guardTokens(guard: string): Set<string> {
  const normalized = normalize(guard).replace(/^(mod|role):/, '');
  const tokens = new Set<string>();
  for (const token of normalized.split(/[^a-z0-9_]+/)) {
    if (token.length >= 3) tokens.add(token);
  }
  if (/owner/.test(normalized)) tokens.add('owner');
  if (/admin/.test(normalized)) tokens.add('admin');
  if (/operator/.test(normalized)) tokens.add('operator');
  if (/guardian/.test(normalized)) tokens.add('guardian');
  if (/manager/.test(normalized)) tokens.add('manager');
  if (/govern/.test(normalized)) tokens.add('govern');
  if (/authori[sz]/.test(normalized)) tokens.add('authorize');
  if (/role/.test(normalized)) tokens.add('role');
  if (/owner|admin|govern|manager|operator|guardian|authori[sz]|role/.test(normalized)) tokens.add('authority');
  if (/pause|paused|unpaused/.test(normalized)) tokens.add('pause');
  if (/deny|blacklist|sanction|allowlist|whitelist/.test(normalized)) tokens.add('list');
  if (/nonce|replay|used|executed|filled|cancel/.test(normalized)) tokens.add('nonce');
  if (/phase|state|status|settle|resolve|final/.test(normalized)) tokens.add('phase');
  return tokens;
}

function conditionTokens(condition: string): Set<string> {
  const normalized = normalize(condition);
  const tokens = new Set<string>();
  for (const token of normalized.split(/[^a-z0-9_]+/)) {
    if (token.length >= 3) tokens.add(token);
  }
  if (/owner/.test(normalized)) tokens.add('owner');
  if (/admin/.test(normalized)) tokens.add('admin');
  if (/operator/.test(normalized)) tokens.add('operator');
  if (/guardian/.test(normalized)) tokens.add('guardian');
  if (/manager/.test(normalized)) tokens.add('manager');
  if (/govern/.test(normalized)) tokens.add('govern');
  if (/authori[sz]/.test(normalized)) tokens.add('authorize');
  if (/hasrole|role/.test(normalized)) tokens.add('role');
  if (/msg\.sender|_msgsender|sender|owner|admin|govern|manager|operator|guardian|authori[sz]|hasrole|role/.test(normalized)) tokens.add('authority');
  if (/paused|pause|whenpaused|whennotpaused/.test(normalized)) tokens.add('pause');
  if (/deny|blacklist|sanction|allowlist|whitelist|allowed/.test(normalized)) tokens.add('list');
  if (/nonce|replay|used|executed|filled|cancel/.test(normalized)) tokens.add('nonce');
  if (/phase|state|status|settle|resolve|final|deadline|expiry/.test(normalized)) tokens.add('phase');
  return tokens;
}

function matchMissingGuards(condition: string, missingGuards: string[]): string[] {
  if (missingGuards.length === 0) return [];
  const cTokens = conditionTokens(condition);
  const matched: string[] = [];
  const broadTokens = new Set(['authority', 'pause', 'list', 'nonce', 'phase']);
  for (const guard of missingGuards) {
    const gTokens = guardTokens(guard);
    let specificHits = 0;
    let broadHits = 0;
    for (const token of gTokens) {
      if (!cTokens.has(token)) continue;
      if (broadTokens.has(token)) broadHits++;
      else specificHits++;
    }
    // Specific lexical overlap is required to treat an inline guard as equivalent
    // to a missing sibling guard. Broad categories are retained for evidence, but
    // never enough to suppress a lead alone (e.g. onlyOwner != msg.sender == operator).
    if (specificHits > 0 || (broadHits > 0 && gTokens.size === broadHits)) matched.push(guard);
  }
  return matched;
}

function confidenceFor(kind: PathGuardEvidence['kind'], matched: string[]): PathGuardEvidence['confidence'] {
  if (matched.length > 0 && (kind === 'require' || kind === 'if-revert' || kind === 'assert')) return 'high';
  if (matched.length > 0) return 'medium';
  return kind === 'guard-call' ? 'low' : 'medium';
}

export function findDominatingInlineGuards(
  source: string | undefined,
  node: RelationalNode | undefined,
  options: PathGuardOptions = {},
): PathGuardEvidence[] {
  if (!source || !node) return [];
  const range = node.sourceRange;
  const startLine = range?.startLine ?? node.line ?? 1;
  const endLine = Math.max(startLine, Math.min(range?.endLine ?? startLine + 120, options.sinkLine ?? range?.endLine ?? startLine + 120));
  const sinkLine = Math.max(startLine, Math.min(options.sinkLine ?? endLine, endLine));
  const lines = stripBlockComments(source).split('\n');
  const guards: PathGuardEvidence[] = [];
  const missingGuards = options.missingGuards ?? [];
  let braceDepth = 0;
  let functionBodyDepth: number | undefined;

  for (let lineNum = startLine; lineNum < sinkLine && lineNum <= lines.length; lineNum++) {
    const raw = stripStringLiterals(stripLineComment(lines[lineNum - 1] ?? ''));
    if (!raw.trim()) continue;

    if (functionBodyDepth === undefined && raw.includes('{')) {
      functionBodyDepth = braceDepth + 1;
    }
    const shallow =
      functionBodyDepth === undefined ||
      braceDepth <= functionBodyDepth;

    const candidates: Array<{ kind: PathGuardEvidence['kind']; condition?: string }> = [
      { kind: 'require', condition: extractCallCondition(raw, 'require') },
      { kind: 'assert', condition: extractCallCondition(raw, 'assert') },
      { kind: 'if-revert', condition: extractIfRevertCondition(raw) },
      { kind: 'guard-call', condition: extractGuardCall(raw) },
    ];

    if (shallow) {
      for (const candidate of candidates) {
        if (!candidate.condition) continue;
        const matched = matchMissingGuards(candidate.condition, missingGuards);
        guards.push({
          line: lineNum,
          kind: candidate.kind,
          condition: candidate.condition,
          confidence: confidenceFor(candidate.kind, matched),
          matchedMissingGuards: matched.length > 0 ? matched : undefined,
        });
        if (guards.length >= (options.maxGuards ?? 6)) return guards;
      }
    }

    for (const ch of raw) {
      if (ch === '{') braceDepth++;
      else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
    }
  }

  return guards;
}

export function matchedAllMissingGuards(inlineGuards: PathGuardEvidence[], missingGuards: string[]): boolean {
  if (missingGuards.length === 0) return false;
  const matched = new Set(
    inlineGuards
      .filter((guard) => guard.confidence !== 'low')
      .flatMap((guard) => guard.matchedMissingGuards ?? []),
  );
  return missingGuards.every((guard) => matched.has(guard));
}
