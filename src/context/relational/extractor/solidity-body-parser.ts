import type { RelationalGraph, RelationalNode } from '../../../types/index.js';
import {
  extractReceiverTypeKey,
  extractReferenceTypeFromDeclaration,
  findMatchingParen,
  KNOWN_CAPITALIZED_FREE_FUNCTIONS,
  looksLikeState,
  RESERVED_FUNCTION_TOKENS,
  seedMemberType,
  type BodyParseFrame,
} from './solidity-parser-shared.js';

const TEMPORAL_ORDERING_CAP = 32;
const PASSES_MEMORY_CAP = 8;
const REQUIRES_CAP = 16;
const REQUIRES_MAX_LEN = 80;

export function parseBodyLineForCallsAndState(
  line: string,
  lineNum: number,
  frame: BodyParseFrame,
  graph: RelationalGraph,
  stateVars: Set<string>,
): void {
  const node = frame.node;
  if (!node.temporalOrdering) node.temporalOrdering = [];
  if (!node.requires) node.requires = [];

  let scratch = line;
  let arithmeticOps = 0;
  scratch = scratch.replace(/(\*\*|\+\+|--|\+=|-=|\*=|\/=|%=)/g, () => {
    arithmeticOps += 1;
    return ' ';
  });
  arithmeticOps += (scratch.match(/[+\-*/%]/g) ?? []).length;
  node.arithmeticOps = (node.arithmeticOps ?? 0) + arithmeticOps;

  if (/\.(call|delegatecall|staticcall)\s*[\(\{]/.test(line)) {
    node.hasLowLevelCall = true;
  }

  const storagePtrMatch = line.match(
    /^\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)\s+storage\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);/,
  );
  if (storagePtrMatch) {
    const [, declType, localName, rhs] = storagePtrMatch;
    const rootMatch = rhs.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)/);
    if (rootMatch) frame.storagePointers.set(localName, rootMatch[1]);
    const memberType =
      extractReferenceTypeFromDeclaration(`${declType} storage ${localName}`) ??
      extractReceiverTypeKey(`${declType} storage ${localName}`);
    if (memberType) {
      seedMemberType(frame.memberTypes, localName, memberType, frame.structTypes);
      node.memberTypes = Object.fromEntries(frame.memberTypes);
    }
  }

  for (const match of line.matchAll(
    /\b[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?\s+(?:memory|calldata)\s+([A-Za-z_][A-Za-z0-9_]*)\s*[=;,)]/g,
  )) {
    frame.memoryLocals.add(match[1]);
    frame.locals.add(match[1]);
  }

  const localDeclRe =
    /^\s*((?:mapping\s*\([^\)]+\)|[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?(?:\[\])?))(?:\s+(?:memory|calldata|storage))?\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)/;
  const declMatch = line.match(localDeclRe);
  if (declMatch) {
    const [, declType, name] = declMatch;
    if (!RESERVED_FUNCTION_TOKENS.has(name)) {
      frame.locals.add(name);
      const memberType =
        extractReferenceTypeFromDeclaration(`${declType} ${name}`) ??
        extractReceiverTypeKey(`${declType} ${name}`);
      if (memberType) {
        seedMemberType(frame.memberTypes, name, memberType, frame.structTypes);
        node.memberTypes = Object.fromEntries(frame.memberTypes);
      }
    }
  }

  if (frame.contractKind !== 'interface') {
    extractRequires(line, node);
  }

  const normalized = line.replace(
    /([A-Z][A-Za-z0-9_]*)\([^)]*\)\.([A-Za-z_][A-Za-z0-9_]*)/g,
    '$1.$2',
  );
  for (const match of normalized.matchAll(/((?:[A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\s*\(/g)) {
    const receiverPath = match[1];
    const splitAt = receiverPath.lastIndexOf('.');
    if (splitAt <= 0 || splitAt >= receiverPath.length - 1) continue;
    const target = receiverPath.slice(0, splitAt);
    const method = receiverPath.slice(splitAt + 1);
    const callType =
      method === 'call'
        ? 'external'
        : method === 'delegatecall'
          ? 'delegatecall'
          : method === 'staticcall'
            ? 'staticcall'
            : 'external';
    const callee = `${target}.${method}`;
    if (!node.calls!.includes(callee)) node.calls!.push(callee);
    graph.edges.push({ from: node.id, to: callee, kind: 'calls', callType, line: lineNum });
    pushTemporal(node, { kind: 'call', target: callee, line: lineNum });
    maybeEmitPassesMemory(normalized, match.index ?? 0, callee, frame, graph, lineNum);
  }

  for (const match of line.matchAll(/(?<![.\w])([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/g)) {
    const fname = match[1];
    if (RESERVED_FUNCTION_TOKENS.has(fname)) continue;
    if (/^[A-Z]/.test(fname) && !KNOWN_CAPITALIZED_FREE_FUNCTIONS.has(fname)) continue;
    if (!node.calls!.includes(fname)) node.calls!.push(fname);
    graph.edges.push({ from: node.id, to: fname, kind: 'calls', callType: 'internal', line: lineNum });
    pushTemporal(node, { kind: 'call', target: fname, line: lineNum });
    maybeEmitPassesMemory(line, match.index ?? 0, fname, frame, graph, lineNum);
  }

  const writeMatch = line.match(
    /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\]|\.[A-Za-z_][A-Za-z0-9_]*)*\s*(?:[+\-*/%|&^]|<<|>>)?=(?!=)/,
  );
  let writtenBase: string | undefined;
  if (writeMatch) {
    const base = writeMatch[1];
    const resolved = frame.storagePointers.get(base) ?? base;
    writtenBase = resolved;
    if (stateVars.has(resolved) || looksLikeState(resolved, frame.locals)) {
      if (!node.writes!.includes(resolved)) node.writes!.push(resolved);
      graph.edges.push({ from: node.id, to: resolved, kind: 'writes', line: lineNum });
      pushTemporal(node, { kind: 'write', target: resolved, line: lineNum });
    }
  }

  const seenReadThisLine = new Set<string>();
  for (const match of line.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    const name = match[1];
    const resolved = frame.storagePointers.get(name) ?? name;
    if (resolved === writtenBase) continue;
    if (stateVars.has(resolved) || looksLikeState(resolved, frame.locals)) {
      if (!node.reads!.includes(resolved)) node.reads!.push(resolved);
      graph.edges.push({ from: node.id, to: resolved, kind: 'reads', line: lineNum });
      if (!seenReadThisLine.has(resolved)) {
        seenReadThisLine.add(resolved);
        pushTemporal(node, { kind: 'read', target: resolved, line: lineNum });
      }
    }
  }
}

function pushTemporal(
  node: RelationalNode,
  entry: { kind: 'read' | 'write' | 'call'; target: string; line: number },
): void {
  const list = (node.temporalOrdering ??= []);
  if (list.length >= TEMPORAL_ORDERING_CAP) return;
  list.push(entry);
}

function extractRequires(line: string, node: RelationalNode): void {
  const list = (node.requires ??= []);
  let searchFrom = 0;
  while (list.length < REQUIRES_CAP) {
    const idx = line.indexOf('require', searchFrom);
    if (idx < 0) break;
    searchFrom = idx + 7;
    if (idx > 0) {
      const prev = line[idx - 1];
      if (/[A-Za-z0-9_.$]/.test(prev)) continue;
    }
    let parenIdx = idx + 7;
    while (parenIdx < line.length && /\s/.test(line[parenIdx])) parenIdx++;
    if (line[parenIdx] !== '(') continue;
    const close = findMatchingParen(line, parenIdx);
    if (close < 0) {
      searchFrom = parenIdx + 1;
      continue;
    }
    let depth = 0;
    let commaAt = -1;
    for (let i = parenIdx + 1; i < close; i++) {
      const ch = line[i];
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      else if (ch === ',' && depth === 0) {
        commaAt = i;
        break;
      }
    }
    const end = commaAt >= 0 ? commaAt : close;
    let cond = line.slice(parenIdx + 1, end).trim();
    if (cond.length > REQUIRES_MAX_LEN) cond = cond.slice(0, REQUIRES_MAX_LEN);
    if (cond.length > 0 && !list.includes(cond)) {
      list.push(cond);
      list.sort();
    }
    searchFrom = close + 1;
  }
}

function maybeEmitPassesMemory(
  line: string,
  callIdxOnLine: number,
  callee: string,
  frame: BodyParseFrame,
  graph: RelationalGraph,
  lineNum: number,
): void {
  if (frame.passesMemoryCount >= PASSES_MEMORY_CAP) return;
  if (frame.memoryLocals.size === 0) return;
  const openIdx = line.indexOf('(', callIdxOnLine);
  if (openIdx < 0) return;
  const closeIdx = findMatchingParen(line, openIdx);
  if (closeIdx < 0) return;
  const argSlice = line.slice(openIdx + 1, closeIdx);
  for (const match of argSlice.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    if (frame.memoryLocals.has(match[1])) {
      graph.edges.push({
        from: frame.node.id,
        to: callee,
        kind: 'passes-memory',
        line: lineNum,
      });
      frame.passesMemoryCount += 1;
      return;
    }
  }
}
