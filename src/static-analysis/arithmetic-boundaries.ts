import { createHash } from 'crypto';

import type { FileContent } from '../types/index.js';

export type ArithmeticOperationKind = 'muldiv-denominator' | 'division-denominator' | 'division-assignment-denominator';
export type ArithmeticAnalysisTier = 'exact-syntax' | 'bounded-def-use';
export type GuardAnalysisTier = 'bounded-control-flow';
export type ArithmeticGuardStatus = 'guarded' | 'unguarded' | 'unknown';

export interface ArithmeticBoundaryFact {
  id: string;
  file: string;
  function: string;
  line: number;
  operation: ArithmeticOperationKind;
  denominator: string;
  denominatorRoots: string[];
  origin: {
    kind: 'direct-capacity-call' | 'local-capacity-assignment';
    capacityFunctions: string[];
  };
  reachability: {
    readOnlyPath: true;
    entrypoints: string[];
    resolver: 'unique-local-name';
  };
  analysisTier: ArithmeticAnalysisTier;
  guardAnalysisTier: GuardAnalysisTier;
  guardStatus: ArithmeticGuardStatus;
  confidence: number;
  actionable: boolean;
  evidence: {
    expression: string;
    guard?: string;
  };
  probeBinding: {
    targetFile: string;
    targetFunction: string;
    targetLine: number;
    boundary: 'zero-denominator';
    assertionId: string;
  };
}

interface ParsedSourceFunction {
  name: string;
  header: string;
  body: string;
  bodyStartLine: number;
  calls: string[];
}

interface ArithmeticDenominatorUse {
  offset: number;
  expression: string;
  form: 'mulDiv' | 'division' | 'division-assignment';
}

interface CapacityOrigin {
  kind: ArithmeticBoundaryFact['origin']['kind'];
  capacityFunctions: string[];
}

function stableId(value: unknown): string {
  return `arithmetic-${createHash('sha256').update(JSON.stringify(value)).digest('hex').slice(0, 20)}`;
}

function countBraceDelta(text: string): number {
  let delta = 0;
  let quote: string | null = null;
  let escaped = false;
  for (const ch of text) {
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quote) {
      if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '{') delta++;
    else if (ch === '}') delta--;
  }
  return delta;
}

/** Preserve offsets while removing comments and string contents. */
function maskSolidityNonCode(source: string): string {
  let out = '';
  let mode: 'code' | 'line-comment' | 'block-comment' | 'string' = 'code';
  let quote = '';
  let escaped = false;
  for (let index = 0; index < source.length; index++) {
    const ch = source[index];
    const next = source[index + 1];
    if (mode === 'line-comment') {
      if (ch === '\n') { mode = 'code'; out += ch; } else out += ' ';
      continue;
    }
    if (mode === 'block-comment') {
      if (ch === '*' && next === '/') { out += '  '; index++; mode = 'code'; }
      else out += ch === '\n' ? '\n' : ' ';
      continue;
    }
    if (mode === 'string') {
      out += ch === '\n' ? '\n' : ' ';
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) mode = 'code';
      continue;
    }
    if (ch === '/' && next === '/') { out += '  '; index++; mode = 'line-comment'; continue; }
    if (ch === '/' && next === '*') { out += '  '; index++; mode = 'block-comment'; continue; }
    if (ch === '"' || ch === "'") {
      mode = 'string';
      quote = ch;
      out += ' ';
    } else {
      out += ch;
    }
  }
  return out;
}

function extractFunctionCalls(body: string): string[] {
  const calls = new Set<string>();
  const keywords = new Set([
    'if', 'for', 'while', 'return', 'require', 'assert', 'revert', 'emit', 'new', 'delete', 'unchecked', 'assembly', 'catch',
  ]);
  const re = /\b([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(body))) {
    if (/\.\s*$/.test(body.slice(Math.max(0, match.index - 8), match.index))) continue;
    if (!keywords.has(match[1])) calls.add(match[1]);
  }
  return [...calls];
}

function parseSolidityFunctions(file: FileContent): ParsedSourceFunction[] {
  const lines = maskSolidityNonCode(file.content).split('\n');
  const functions: ParsedSourceFunction[] = [];
  for (let index = 0; index < lines.length; index++) {
    const startMatch = lines[index].match(/\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
    if (!startMatch) continue;
    const collected: string[] = [];
    let braceDepth = 0;
    let sawOpen = false;
    let endIndex = index;
    for (let cursor = index; cursor < lines.length; cursor++) {
      collected.push(lines[cursor]);
      braceDepth += countBraceDelta(lines[cursor]);
      if (lines[cursor].includes('{')) sawOpen = true;
      if (!sawOpen && lines[cursor].includes(';')) { endIndex = cursor; break; }
      if (sawOpen && braceDepth <= 0) { endIndex = cursor; break; }
    }
    if (!sawOpen) { index = endIndex; continue; }
    const text = collected.join('\n');
    const openIndex = text.indexOf('{');
    const closeIndex = text.lastIndexOf('}');
    const header = text.slice(0, openIndex);
    const body = closeIndex > openIndex ? text.slice(openIndex + 1, closeIndex) : '';
    const bodyStartLine = index + text.slice(0, openIndex + 1).split('\n').length;
    functions.push({
      name: startMatch[1],
      header,
      body,
      bodyStartLine,
      calls: extractFunctionCalls(body),
    });
    index = endIndex;
  }
  return functions;
}

function isReadOnlyOrPreviewFunction(fn: ParsedSourceFunction): boolean {
  const externallyCallable = /\b(public|external)\b/.test(fn.header);
  return externallyCallable && (
    /\b(view|pure)\b/.test(fn.header) ||
    /^(max|preview|convertTo)(Deposit|Mint|Withdraw|Redeem|Assets|Shares)?$/i.test(fn.name)
  );
}

function splitTopLevelArguments(value: string): string[] {
  const args: string[] = [];
  let start = 0;
  let depth = 0;
  let quote: string | null = null;
  let escaped = false;
  for (let index = 0; index < value.length; index++) {
    const ch = value[index];
    if (escaped) { escaped = false; continue; }
    if (quote) {
      if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) { args.push(value.slice(start, index).trim()); start = index + 1; }
  }
  args.push(value.slice(start).trim());
  return args.filter(Boolean);
}

function findMatchingParen(text: string, openIndex: number): number {
  let depth = 0;
  for (let index = openIndex; index < text.length; index++) {
    if (text[index] === '(') depth++;
    else if (text[index] === ')' && --depth === 0) return index;
  }
  return -1;
}

function leadingDenominatorExpression(text: string): string | undefined {
  const start = text.match(/^\s*/)?.[0].length ?? 0;
  if (start >= text.length) return undefined;
  if (text[start] === '(') {
    const close = findMatchingParen(text, start);
    return close > start ? text.slice(start, close + 1).trim() : undefined;
  }
  let parenDepth = 0;
  let bracketDepth = 0;
  for (let index = start; index < text.length; index++) {
    const ch = text[index];
    if (ch === '(') parenDepth++;
    else if (ch === ')') {
      if (parenDepth === 0 && bracketDepth === 0) return text.slice(start, index).trim() || undefined;
      parenDepth--;
    } else if (ch === '[') bracketDepth++;
    else if (ch === ']') bracketDepth--;
    else if (parenDepth === 0 && bracketDepth === 0 && /[;,+\-*%<>=!&|?:{}]/.test(ch)) {
      return text.slice(start, index).trim() || undefined;
    }
  }
  return text.slice(start).trim() || undefined;
}

function arithmeticDenominatorUses(body: string): ArithmeticDenominatorUse[] {
  const uses: ArithmeticDenominatorUse[] = [];
  const mulDiv = /\b(?:[A-Za-z_][A-Za-z0-9_]*\.)*mulDiv\s*\(/g;
  let callMatch: RegExpExecArray | null;
  while ((callMatch = mulDiv.exec(body))) {
    const openIndex = body.indexOf('(', callMatch.index);
    const closeIndex = openIndex >= 0 ? findMatchingParen(body, openIndex) : -1;
    if (closeIndex < 0) continue;
    const args = splitTopLevelArguments(body.slice(openIndex + 1, closeIndex));
    if (args[2]?.trim()) uses.push({ offset: callMatch.index, expression: args[2].trim(), form: 'mulDiv' });
    mulDiv.lastIndex = closeIndex + 1;
  }
  const division = /\/(=)?/g;
  let divisionMatch: RegExpExecArray | null;
  while ((divisionMatch = division.exec(body))) {
    const expression = leadingDenominatorExpression(body.slice(divisionMatch.index + divisionMatch[0].length));
    if (!expression) continue;
    uses.push({
      offset: divisionMatch.index,
      expression,
      form: divisionMatch[1] ? 'division-assignment' : 'division',
    });
  }
  const seen = new Set<string>();
  return uses.filter((use) => {
    const key = `${use.offset}:${use.expression}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).sort((left, right) => left.offset - right.offset);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function normalizedExpressionPattern(expression: string): string {
  const normalized = expression.replace(/\s+/g, ' ').trim();
  let pattern = escapeRegExp(normalized).replace(/ /g, '\\s*');
  if (/^[A-Za-z0-9_]/.test(normalized)) pattern = `\\b${pattern}`;
  if (/[A-Za-z0-9_]$/.test(normalized)) pattern = `${pattern}\\b`;
  return pattern;
}

function denominatorRootIdentifiers(expression: string): string[] {
  const ignored = new Set(['address', 'bool', 'bytes', 'int', 'memory', 'payable', 'storage', 'uint']);
  return [...new Set(expression.match(/\b[A-Za-z_][A-Za-z0-9_]*\b/g) ?? [])]
    .filter((identifier) => !ignored.has(identifier) && !/^u?int\d*$/.test(identifier));
}

function capacityOrigin(prefix: string, denominator: string): CapacityOrigin | null {
  const capacityName = '(maxWithdraw|maxRedeem|maxDeposit|maxMint|previewWithdraw|previewRedeem|previewDeposit|previewMint)';
  const direct = [...denominator.matchAll(new RegExp(`(?:\\b|\\.)${capacityName}\\s*\\(`, 'g'))].map((match) => match[1]);
  if (direct.length > 0) {
    return { kind: 'direct-capacity-call', capacityFunctions: [...new Set(direct)] };
  }
  const recentPrefix = prefix.slice(-2_000);
  const roots = denominatorRootIdentifiers(denominator);
  const capacityFunctions = new Set<string>();
  for (const expression of [...new Set([denominator.trim(), ...roots])].filter(Boolean)) {
    const assigned = new RegExp(`${normalizedExpressionPattern(expression)}\\s*=\\s*[^;]{0,320}(?:\\b|\\.)${capacityName}\\s*\\(`, 'gs');
    for (const match of recentPrefix.matchAll(assigned)) capacityFunctions.add(match[1]);
  }
  return capacityFunctions.size > 0
    ? { kind: 'local-capacity-assignment', capacityFunctions: [...capacityFunctions] }
    : null;
}

function zeroGuard(prefix: string, denominator: string): string | undefined {
  const trimmed = denominator.trim();
  const unwrapped = trimmed.startsWith('(') && findMatchingParen(trimmed, 0) === trimmed.length - 1
    ? trimmed.slice(1, -1).trim()
    : trimmed;
  const expressions = [...new Set([trimmed, unwrapped])].map(normalizedExpressionPattern);
  const roots = denominatorRootIdentifiers(denominator);
  if (roots.length === 1) expressions.push(`\\b${escapeRegExp(roots[0])}\\b`);
  const braceDepthAt = (offset: number): number => countBraceDelta(prefix.slice(0, offset));
  for (const escaped of expressions) {
    const terminal = new RegExp(
      `\\bif\\s*\\([^;{}]*(?:${escaped}\\s*(?:==|<=)\\s*0\\b|\\b0\\s*==\\s*${escaped})[^;{}]*\\)\\s*(?:return\\b[^;]*;|revert\\b[^;]*;|\\{[^{}]*(?:return\\b[^;]*;|revert\\b[^;]*;)[^{}]*\\})`,
      'g',
    );
    let branch: RegExpExecArray | null;
    while ((branch = terminal.exec(prefix))) {
      if (braceDepthAt(branch.index) === 0) return branch[0].replace(/\s+/g, ' ').trim();
    }
    const assertion = new RegExp(
      `\\b(?:require|assert)\\s*\\([^;{}]*(?:${escaped}\\s*(?:!=|>)\\s*0\\b|\\b0\\s*<\\s*${escaped})[^;{}]*\\)`,
      'g',
    );
    let guard: RegExpExecArray | null;
    while ((guard = assertion.exec(prefix))) {
      if (braceDepthAt(guard.index) === 0) return guard[0].replace(/\s+/g, ' ').trim();
    }
  }
  return undefined;
}

function operationKind(form: ArithmeticDenominatorUse['form']): ArithmeticOperationKind {
  if (form === 'mulDiv') return 'muldiv-denominator';
  return form === 'division-assignment' ? 'division-assignment-denominator' : 'division-denominator';
}

function reachesFunction(
  root: ParsedSourceFunction,
  target: ParsedSourceFunction,
  functionsByName: ReadonlyMap<string, ParsedSourceFunction[]>,
): boolean {
  const pending = [root];
  const visited = new Set<ParsedSourceFunction>();
  while (pending.length > 0) {
    const current = pending.pop()!;
    if (current === target) return true;
    if (visited.has(current)) continue;
    visited.add(current);
    for (const call of current.calls) {
      const matches = functionsByName.get(call) ?? [];
      // Overloads are intentionally unresolved in this bounded tier.
      if (matches.length === 1 && !visited.has(matches[0])) pending.push(matches[0]);
    }
  }
  return false;
}

/**
 * Structured, bounded arithmetic analysis. It deliberately reports its
 * precision: syntax and local def-use are exact within the parsed function;
 * guard dominance is a bounded lexical/control-flow approximation and is
 * never represented as whole-program proof.
 */
export function analyzeArithmeticBoundaryFacts(files: readonly FileContent[]): ArithmeticBoundaryFact[] {
  const facts: ArithmeticBoundaryFact[] = [];
  for (const file of files) {
    if (!file.path.endsWith('.sol') || file.content.length > 1_000_000) continue;
    const functions = parseSolidityFunctions(file);
    const functionsByName = new Map<string, ParsedSourceFunction[]>();
    for (const fn of functions) functionsByName.set(fn.name, [...(functionsByName.get(fn.name) ?? []), fn]);
    const readOnlyEntrypoints = functions.filter(isReadOnlyOrPreviewFunction);
    const reachable = new Set(
      functions.filter((candidate) =>
        readOnlyEntrypoints.some((entrypoint) => reachesFunction(entrypoint, candidate, functionsByName)),
      ),
    );

    for (const fn of functions) {
      if (!reachable.has(fn)) continue;
      const entrypoints = readOnlyEntrypoints
        .filter((entrypoint) => reachesFunction(entrypoint, fn, functionsByName))
        .map((entrypoint) => entrypoint.name);
      for (const use of arithmeticDenominatorUses(fn.body)) {
        const prefix = fn.body.slice(0, use.offset);
        const origin = capacityOrigin(prefix, use.expression);
        if (!origin) continue;
        const guard = zeroGuard(prefix, use.expression);
        const line = fn.bodyStartLine + fn.body.slice(0, use.offset).split('\n').length - 1;
        const idInput = { file: file.path, function: fn.name, line, operation: use.form, denominator: use.expression };
        const id = stableId(idInput);
        facts.push({
          id,
          file: file.path,
          function: fn.name,
          line,
          operation: operationKind(use.form),
          denominator: use.expression,
          denominatorRoots: denominatorRootIdentifiers(use.expression),
          origin,
          reachability: {
            readOnlyPath: true,
            entrypoints: [...new Set(entrypoints)],
            resolver: 'unique-local-name',
          },
          analysisTier: origin.kind === 'direct-capacity-call' ? 'exact-syntax' : 'bounded-def-use',
          guardAnalysisTier: 'bounded-control-flow',
          guardStatus: guard ? 'guarded' : 'unguarded',
          confidence: origin.kind === 'direct-capacity-call' ? 0.92 : 0.82,
          actionable: !guard,
          evidence: { expression: use.expression, ...(guard ? { guard } : {}) },
          probeBinding: {
            targetFile: file.path,
            targetFunction: fn.name,
            targetLine: line,
            boundary: 'zero-denominator',
            assertionId: `ARGUS_ARITHMETIC_${id.slice(-12).toUpperCase()}`,
          },
        });
      }
    }
  }
  return facts.sort((left, right) =>
    left.file.localeCompare(right.file) || left.line - right.line || left.id.localeCompare(right.id),
  );
}
