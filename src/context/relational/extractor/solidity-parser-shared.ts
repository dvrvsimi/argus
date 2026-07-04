import type { ControlSummary, RelationalNode } from '../../../types/index.js';

export interface BodyParseFrame {
  node: RelationalNode;
  storagePointers: Map<string, string>;
  memoryLocals: Set<string>;
  memberTypes: Map<string, string>;
  paramControls: Map<string, ControlSummary>;
  localControls: Map<string, ControlSummary>;
  structTypes: Map<string, Map<string, string>>;
  locals: Set<string>;
  contractKind: 'contract' | 'library' | 'interface';
  passesMemoryCount: number;
}

export interface ContractFrame {
  name: string;
  kind: 'contract' | 'library' | 'interface';
  inherits: string[];
  startBraceDepth: number;
  bodyDepth: number;
  bodyOpened: boolean;
}

export interface FunctionFrame extends BodyParseFrame {
  startBraceDepth: number;
  bodyLines: string[];
  pendingStatement?: { text: string; line: number; parenDepth: number };
  headerLine: number;
  headerEndLineIdx: number;
  bodyOpened: boolean;
}

const NON_REFERENCE_DECL_TYPES = new Set([
  'address',
  'bool',
  'string',
  'bytes',
  'tuple',
  'mapping',
]);

export const RESERVED_FUNCTION_TOKENS = new Set([
  'require',
  'assert',
  'revert',
  'emit',
  'return',
  'if',
  'else',
  'for',
  'while',
  'do',
  'try',
  'catch',
  'function',
  'modifier',
  'event',
  'struct',
  'enum',
  'mapping',
  'address',
  'uint',
  'int',
  'bool',
  'bytes',
  'string',
  'memory',
  'calldata',
  'storage',
  'new',
  'delete',
  'this',
  'super',
  'msg',
  'block',
  'tx',
  'abi',
  'keccak256',
  'sha256',
  'ripemd160',
  'ecrecover',
  'addmod',
  'mulmod',
  'blockhash',
  'gasleft',
  'type',
  'uint8',
  'uint16',
  'uint32',
  'uint64',
  'uint128',
  'uint256',
  'int8',
  'int16',
  'int32',
  'int64',
  'int128',
  'int256',
  'bytes1',
  'bytes4',
  'bytes32',
]);

export const KNOWN_CAPITALIZED_FREE_FUNCTIONS = new Set<string>([]);

const KNOWN_STATE_HINTS = new Set([
  'paused',
  '_status',
  '_initialized',
  '_initializing',
]);

export function stripBlockComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, (match) =>
    match.replace(/[^\n]/g, ' '),
  );
}

export function stripLineComment(line: string): string {
  const idx = line.indexOf('//');
  if (idx < 0) return line;
  return line.slice(0, idx);
}

export function parseParamTypes(paramList: string): string[] {
  if (!paramList.trim()) return [];
  return splitParamsAtDepth0(paramList).map((part) => {
    const typeSpec = part.replace(/\b(memory|calldata|storage)\b/g, ' ').trim();
    if (typeSpec.startsWith('mapping')) return 'mapping';
    if (typeSpec.startsWith('(')) return 'tuple';
    const token = typeSpec.split(/\s+/)[0];
    return token.replace(/\[\]$/, '[]');
  });
}

export function parseDeclarationFromOpenParen(
  lines: string[],
  startLineIdx: number,
  openParenAbs: number,
): { paramList: string; headerEndIdx: number; fullHeader: string } | null {
  let depth = 0;
  let started = false;
  let paramBuf = '';
  let endLineIdx = -1;
  const maxLines = Math.min(startLineIdx + 32, lines.length);
  for (let lineIdx = startLineIdx; lineIdx < maxLines; lineIdx++) {
    const line = lines[lineIdx];
    const fromCol = lineIdx === startLineIdx ? openParenAbs : 0;
    for (let col = fromCol; col < line.length; col++) {
      const ch = line[col];
      if (ch === '(') {
        depth++;
        if (!started) {
          started = true;
          continue;
        }
      } else if (ch === ')') {
        depth--;
        if (depth === 0) {
          endLineIdx = lineIdx;
          break;
        }
      }
      if (started) paramBuf += ch;
    }
    if (endLineIdx >= 0) break;
    if (started) paramBuf += ' ';
  }
  if (endLineIdx < 0) return null;

  const headerLines: string[] = [];
  for (let lineIdx = startLineIdx; lineIdx <= endLineIdx; lineIdx++) {
    headerLines.push(stripLineComment(lines[lineIdx]));
  }
  let tailEnd = endLineIdx;
  for (let lineIdx = endLineIdx; lineIdx < Math.min(endLineIdx + 8, lines.length); lineIdx++) {
    const line = stripLineComment(lines[lineIdx]);
    tailEnd = lineIdx;
    if (line.includes('{') || line.includes(';')) break;
  }
  for (let lineIdx = endLineIdx + 1; lineIdx <= tailEnd; lineIdx++) {
    headerLines.push(stripLineComment(lines[lineIdx]));
  }

  return {
    paramList: paramBuf.trim(),
    headerEndIdx: tailEnd,
    fullHeader: headerLines.join(' '),
  };
}

export function extractModifiers(header: string): string[] {
  const reserved = new Set([
    'public',
    'external',
    'internal',
    'private',
    'view',
    'pure',
    'payable',
    'virtual',
    'override',
    'returns',
    'function',
    'modifier',
    'memory',
    'calldata',
    'storage',
  ]);
  const modifiers: string[] = [];
  let trail = stripFirstParenGroup(header)
    .replace(/\{[\s\S]*$/, '')
    .replace(/;\s*$/, '');
  const returnsIdx = trail.search(/\breturns\b/);
  if (returnsIdx >= 0) {
    const openIdx = trail.indexOf('(', returnsIdx);
    if (openIdx >= 0) {
      const closeIdx = findMatchingParen(trail, openIdx);
      if (closeIdx > openIdx) {
        trail = trail.slice(0, returnsIdx) + trail.slice(closeIdx + 1);
      }
    }
  }
  let idx = 0;
  while (idx < trail.length) {
    const ch = trail[idx];
    if (/[A-Za-z_]/.test(ch)) {
      let end = idx + 1;
      while (end < trail.length && /[A-Za-z0-9_]/.test(trail[end])) end++;
      const name = trail.slice(idx, end);
      let args = '';
      if (trail[end] === '(') {
        const close = findMatchingParen(trail, end);
        if (close > 0) {
          args = trail.slice(end, close + 1);
          end = close + 1;
        }
      }
      if (!reserved.has(name)) modifiers.push(args ? `${name}${args}` : name);
      idx = end;
      continue;
    }
    idx++;
  }
  return dedupStr(modifiers);
}

function stripFirstParenGroup(source: string): string {
  const open = source.indexOf('(');
  if (open < 0) return source;
  const close = findMatchingParen(source, open);
  return close < 0 ? source : source.slice(close + 1);
}

export function findMatchingParen(source: string, openIdx: number): number {
  if (source[openIdx] !== '(') return -1;
  let depth = 0;
  for (let idx = openIdx; idx < source.length; idx++) {
    if (source[idx] === '(') depth++;
    else if (source[idx] === ')') {
      depth--;
      if (depth === 0) return idx;
    }
  }
  return -1;
}

export function findOpenBraceAfter(lines: string[], start: number): number {
  for (let idx = start; idx < Math.min(start + 12, lines.length); idx++) {
    if (lines[idx].includes('{')) return idx;
    if (lines[idx].includes(';')) return -1;
  }
  return -1;
}

export function countBracesInLine(line: string, which: 'open' | 'close'): number {
  const ch = which === 'open' ? '{' : '}';
  let n = 0;
  for (let idx = 0; idx < line.length; idx++) if (line[idx] === ch) n++;
  return n;
}

export function inFunctionBody(stack: { node: RelationalNode }[]): boolean {
  return stack.length > 0;
}

export function splitParamsAtDepth0(paramList: string): string[] {
  if (!paramList.trim()) return [];
  const parts: string[] = [];
  let buf = '';
  let depth = 0;
  for (let idx = 0; idx < paramList.length; idx++) {
    const ch = paramList[idx];
    if (ch === '(') depth++;
    else if (ch === ')') depth--;
    if (ch === ',' && depth === 0) {
      if (buf.trim()) parts.push(buf.trim());
      buf = '';
      continue;
    }
    buf += ch;
  }
  if (buf.trim()) parts.push(buf.trim());
  return parts;
}

export function extractReferenceTypeFromDeclaration(spec: string): string | null {
  const normalized = spec
    .replace(/\b(memory|calldata|storage|payable|public|private|internal|external|immutable|constant|indexed)\b/g, ' ')
    .replace(/\[\]/g, '')
    .trim();
  if (!normalized || normalized.startsWith('mapping')) return null;
  const tokens = normalized.split(/\s+/).filter(Boolean);
  if (tokens.length < 2) return null;
  const typeToken = tokens[0];
  if (NON_REFERENCE_DECL_TYPES.has(typeToken)) return null;
  if (/^(?:u?int\d*|bytes\d*)$/i.test(typeToken)) return null;
  if (!/^[A-Z]/.test(typeToken)) return null;
  return typeToken;
}

export function extractReceiverTypeKey(spec: string): string | null {
  const normalized = spec
    .replace(/\b(memory|calldata|storage|payable|public|private|internal|external|immutable|constant|indexed)\b/g, ' ')
    .replace(/\[\]/g, '[]')
    .trim();
  if (!normalized) return null;
  if (normalized === '*') return '*';
  if (normalized.startsWith('mapping')) return 'mapping';
  if (normalized.startsWith('(')) return 'tuple';
  const token = normalized.split(/\s+/).filter(Boolean)[0];
  return token ? token.replace(/\[\]$/, '[]') : null;
}

export function seedMemberType(
  memberTypes: Map<string, string>,
  key: string,
  typeName: string,
  structTypes: Map<string, Map<string, string>>,
  maxDepth = 4,
): void {
  if (!key || !typeName) return;
  if (!memberTypes.has(key)) memberTypes.set(key, typeName);
  if (maxDepth <= 0) return;
  const fields = structTypes.get(typeName);
  if (!fields || fields.size === 0) return;
  for (const [fieldName, fieldType] of fields.entries()) {
    const path = `${key}.${fieldName}`;
    if (!memberTypes.has(path)) memberTypes.set(path, fieldType);
    seedMemberType(memberTypes, path, fieldType, structTypes, maxDepth - 1);
  }
}

export function extractRolesFromModifiers(modifiers: string[]): string[] {
  const roles: string[] = [];
  for (const modifier of modifiers) {
    const match = modifier.match(/onlyRole\s*\(\s*([^)]+)\s*\)/i);
    if (match) roles.push(match[1].trim());
    else if (/^only[A-Z]/.test(modifier)) roles.push(modifier);
  }
  return dedupStr(roles);
}

export function looksLikeState(name: string, locals?: Set<string>): boolean {
  if (KNOWN_STATE_HINTS.has(name)) return true;
  if (locals?.has(name)) return false;
  if (/^_[a-z]/.test(name)) return true;
  if (/^s_[a-z]/i.test(name)) return true;
  return false;
}

function dedupStr(items: string[]): string[] {
  return [...new Set(items)];
}
