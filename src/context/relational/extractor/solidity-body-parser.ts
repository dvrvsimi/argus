import type { AttackerControlFact, ControlSummary, RelationalGraph, RelationalNode } from '../../../types/index.js';
import {
  extractReceiverTypeKey,
  extractReferenceTypeFromDeclaration,
  findMatchingParen,
  KNOWN_CAPITALIZED_FREE_FUNCTIONS,
  looksLikeState,
  RESERVED_FUNCTION_TOKENS,
  seedMemberType,
  splitParamsAtDepth0,
  type BodyParseFrame,
} from './solidity-parser-shared.js';

const TEMPORAL_ORDERING_CAP = 32;
const PASSES_MEMORY_CAP = 8;
const REQUIRES_CAP = 16;
const REQUIRES_MAX_LEN = 80;

function storageKey(node: RelationalNode, slot: string): string {
  return node.contract ? `state::${node.contract}::${slot}` : slot;
}

function joinControl(left: ControlSummary | undefined, right: ControlSummary | undefined): ControlSummary {
  if (!left) return right ?? { actor: 'unknown', strength: 'unknown', reason: 'no control evidence' };
  if (!right) return left;
  if (left.actor === right.actor) return left.strength === 'direct' ? left : right;
  if (left.actor === 'unknown') return right;
  if (right.actor === 'unknown') return left;
  return { actor: 'mixed', strength: left.strength === 'direct' || right.strength === 'direct' ? 'direct' : 'derived', reason: `${left.reason}; ${right.reason}` };
}

function classifyExpressionControl(expr: string, frame: BodyParseFrame): ControlSummary {
  let summary: ControlSummary | undefined;
  for (const match of expr.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    const name = match[1];
    summary = joinControl(summary, frame.localControls.get(name) ?? frame.paramControls.get(name));
  }
  if (/\bmsg\.sender\b|\btx\.origin\b/.test(expr)) {
    summary = joinControl(summary, { actor: 'attacker', strength: 'direct', reason: 'expression references caller identity' });
  }
  if (/\b(block\.timestamp|block\.number|blockhash)\b/.test(expr)) {
    summary = joinControl(summary, { actor: 'external-user', strength: 'bounded', reason: 'expression references bounded block context' });
  }
  return summary ?? { actor: 'unknown', strength: 'unknown', reason: 'expression control not classified' };
}

function addControlFact(node: RelationalNode, fact: AttackerControlFact): void {
  const list = (node.controlFacts ??= []);
  const key = `${fact.subjectKind}:${fact.subject}:${fact.line ?? ''}:${fact.actor}:${fact.strength}`;
  if (list.some((existing) => `${existing.subjectKind}:${existing.subject}:${existing.line ?? ''}:${existing.actor}:${existing.strength}` === key)) return;
  if (list.length >= 48) return;
  list.push(fact);
}

function callArgs(line: string, openIdx: number): string[] {
  const close = findMatchingParen(line, openIdx);
  if (close < 0) return [];
  return splitParamsAtDepth0(line.slice(openIdx + 1, close)).map((arg) => arg.trim()).filter(Boolean).slice(0, 8);
}

function findCallOpenParenAfter(line: string, startIdx: number): number {
  let braceDepth = 0;
  for (let idx = startIdx; idx < line.length; idx++) {
    const ch = line[idx];
    if (ch === '{') {
      braceDepth++;
      continue;
    }
    if (ch === '}') {
      braceDepth = Math.max(0, braceDepth - 1);
      continue;
    }
    if (ch === '(' && braceDepth === 0) return idx;
    if (ch === ';' && braceDepth === 0) return -1;
  }
  return -1;
}

function extractCallValueOption(line: string, startIdx: number, openIdx: number): string | undefined {
  if (openIdx <= startIdx) return undefined;
  const options = line.slice(startIdx, openIdx);
  const match = options.match(/\bvalue\s*:\s*([^,}]+)/);
  return match?.[1]?.trim();
}

function recordCallControlFacts(
  node: RelationalNode,
  receiver: string | undefined,
  method: string,
  args: string[],
  lineNum: number,
  frame: BodyParseFrame,
): void {
  const methodText = method.toLowerCase();
  if (receiver) {
    const receiverControl = classifyExpressionControl(receiver, frame);
    if (receiverControl.actor !== 'unknown') {
      addControlFact(node, { ...receiverControl, subject: receiver, subjectKind: 'call-target', line: lineNum });
    }
  }
  const movementLike = /(transfer|transferfrom|safetransfer|mint|burn|deposit|withdraw|redeem|wrap|unwrap|refund|fee|call|send)/i.test(method);
  const signatureLike = /(ecrecover|recover|isvalidsignature|permit|signature|digest|hash|typeddata|authorization|authorize)/i.test(method);
  const oracleLike = /(oracle|price|feed|answer|round|twap|slot0|pyth|chainlink|uma|dvm|report|resolve|settle)/i.test(method);
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    const control = classifyExpressionControl(arg, frame);
    if (movementLike) addControlFact(node, { ...control, subject: arg, subjectKind: 'movement-arg', line: lineNum });
    if (signatureLike || /sig|signature|digest|hash|nonce|deadline|expiry|salt|order/i.test(arg)) {
      addControlFact(node, { ...control, subject: arg, subjectKind: 'signature-field', line: lineNum });
    }
    if (oracleLike || /price|answer|round|oracle|feed|resolution|outcome/i.test(arg)) {
      addControlFact(node, { ...control, subject: arg, subjectKind: 'oracle-input', line: lineNum });
    }
    if (index === 0 && /(functioncall|call|delegatecall)/i.test(methodText)) {
      addControlFact(node, { ...control, subject: arg, subjectKind: 'selector', line: lineNum });
    }
  }
}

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
      const assignmentIdx = line.indexOf('=');
      if (assignmentIdx >= 0) frame.localControls.set(name, classifyExpressionControl(line.slice(assignmentIdx + 1), frame));
    }
  }

  if (frame.contractKind !== 'interface') {
    extractRequires(line, node);
  }

  const normalized = line.replace(
    /([A-Z][A-Za-z0-9_]*)\([^)]*\)\.([A-Za-z_][A-Za-z0-9_]*)/g,
    '$1.$2',
  ).replace(
    /\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;()]*\)\.([A-Za-z_][A-Za-z0-9_]*)/g,
    '$1.$2',
  );
  for (const match of normalized.matchAll(/((?:[A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\s*(?:\{[^;]*?\}\s*)?\(/g)) {
    const receiverPath = match[1];
    const splitAt = receiverPath.lastIndexOf('.');
    if (splitAt <= 0 || splitAt >= receiverPath.length - 1) continue;
    const target = receiverPath.slice(0, splitAt);
    const method = receiverPath.slice(splitAt + 1);
    const afterReceiverIdx = (match.index ?? 0) + receiverPath.length;
    const openIdx = findCallOpenParenAfter(normalized, afterReceiverIdx);
    const args = openIdx >= 0 ? callArgs(normalized, openIdx) : [];
    const valueOption = extractCallValueOption(normalized, afterReceiverIdx, openIdx);
    const enrichedArgs = method === 'call' && valueOption ? [valueOption, ...args] : args;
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
    const targetControl = classifyExpressionControl(target, frame);
    graph.edges.push({ from: node.id, to: callee, kind: 'calls', callType, line: lineNum, control: targetControl.actor !== 'unknown' ? targetControl : undefined });
    pushTemporal(node, { kind: 'call', target: callee, line: lineNum, receiver: target, method, args: enrichedArgs });
    recordCallControlFacts(node, target, method, enrichedArgs, lineNum, frame);
    maybeEmitPassesMemory(normalized, match.index ?? 0, callee, frame, graph, lineNum);
  }

  for (const match of line.matchAll(/(?<![.\w])([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/g)) {
    const fname = match[1];
    if (RESERVED_FUNCTION_TOKENS.has(fname)) continue;
    if (/^[A-Z]/.test(fname) && !KNOWN_CAPITALIZED_FREE_FUNCTIONS.has(fname)) continue;
    const openIdx = line.indexOf('(', match.index ?? 0);
    const args = openIdx >= 0 ? callArgs(line, openIdx) : [];
    if (!node.calls!.includes(fname)) node.calls!.push(fname);
    graph.edges.push({ from: node.id, to: fname, kind: 'calls', callType: 'internal', line: lineNum });
    pushTemporal(node, { kind: 'call', target: fname, line: lineNum, method: fname, args });
    recordCallControlFacts(node, undefined, fname, args, lineNum, frame);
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
    const assignmentIdx = line.indexOf('=');
    if (assignmentIdx >= 0) {
      addControlFact(node, {
        ...classifyExpressionControl(line.slice(assignmentIdx + 1), frame),
        subject: resolved,
        subjectKind: 'storage-write',
        line: lineNum,
      });
    }
    if (stateVars.has(resolved) || looksLikeState(resolved, frame.locals)) {
      const key = storageKey(node, resolved);
      if (!node.writes!.includes(key)) node.writes!.push(key);
      graph.edges.push({ from: node.id, to: key, kind: 'writes', line: lineNum });
      pushTemporal(node, { kind: 'write', target: key, line: lineNum });
    }
  }

  const seenReadThisLine = new Set<string>();
  for (const match of line.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    const name = match[1];
    const resolved = frame.storagePointers.get(name) ?? name;
    if (resolved === writtenBase) continue;
    if (stateVars.has(resolved) || looksLikeState(resolved, frame.locals)) {
      const key = storageKey(node, resolved);
      if (!node.reads!.includes(key)) node.reads!.push(key);
      graph.edges.push({ from: node.id, to: key, kind: 'reads', line: lineNum });
      if (!seenReadThisLine.has(key)) {
        seenReadThisLine.add(key);
        pushTemporal(node, { kind: 'read', target: key, line: lineNum });
      }
    }
  }
}

function pushTemporal(
  node: RelationalNode,
  entry: NonNullable<RelationalNode['temporalOrdering']>[number],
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
