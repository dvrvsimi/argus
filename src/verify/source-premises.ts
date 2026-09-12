import { createHash } from 'node:crypto';

import type { CallGraph } from '../context/deterministic.js';
import { sourceSnippetMatches } from './source-snippet.js';

export type SourcePremiseKind =
  | 'source-span'
  | 'guard-presence'
  | 'modifier-presence'
  | 'declaration-value'
  | 'call-edge'
  | 'state-access';

export type SourcePremiseExpectation = 'present' | 'absent' | 'equals' | 'read' | 'write';

export interface SourcePremise {
  kind: SourcePremiseKind;
  file: string;
  line: number;
  endLine: number;
  /** Function, declaration, guard token, state variable, or caller. */
  subject: string;
  expectation: SourcePremiseExpectation;
  /** Expected declaration value or callee for equality/call-edge checks. */
  expectedValue?: string;
  /** Exact bounded source text supporting the premise. */
  snippet?: string;
}

export type SourcePremiseVerdict = 'verified' | 'contradicted' | 'unresolved' | 'stale';

export interface SourcePremiseValidation {
  premise: SourcePremise;
  verdict: SourcePremiseVerdict;
  sourceHash?: string;
  reason: string;
}

export interface SourcePremiseValidationSummary {
  verdict: SourcePremiseVerdict;
  results: SourcePremiseValidation[];
}

function sha256(content: string): string {
  return createHash('sha256').update(content, 'utf8').digest('hex');
}

function escaped(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function boundedSource(content: string, line: number, endLine: number): string | null {
  const lines = content.split('\n');
  if (!Number.isInteger(line) || !Number.isInteger(endLine) || line < 1 || endLine < line || endLine > lines.length) {
    return null;
  }
  return lines.slice(line - 1, endLine).join('\n');
}

function sourceExpectation(actual: boolean, expectation: SourcePremiseExpectation): SourcePremiseVerdict {
  if (expectation === 'present') return actual ? 'verified' : 'contradicted';
  if (expectation === 'absent') return actual ? 'contradicted' : 'verified';
  return 'unresolved';
}

function validateOne(
  premise: SourcePremise,
  files: ReadonlyMap<string, string>,
  callGraph?: CallGraph,
  expectedHashes?: ReadonlyMap<string, string>,
): SourcePremiseValidation {
  const content = files.get(premise.file);
  if (content === undefined) {
    return { premise, verdict: 'unresolved', reason: `premise file is not in the sealed source map: ${premise.file}` };
  }
  const sourceHash = sha256(content);
  const expectedHash = expectedHashes?.get(premise.file);
  if (expectedHash && sourceHash !== expectedHash) {
    return { premise, verdict: 'stale', sourceHash, reason: 'loaded source hash does not match candidate provenance' };
  }
  const bounded = boundedSource(content, premise.line, premise.endLine);
  if (bounded === null) {
    return { premise, verdict: 'unresolved', sourceHash, reason: 'premise line range is outside the sealed source file' };
  }
  if (premise.snippet && !sourceSnippetMatches(bounded, premise.snippet)) {
    return { premise, verdict: 'contradicted', sourceHash, reason: 'premise snippet does not match its declared source span after whitespace normalization' };
  }

  let verdict: SourcePremiseVerdict = 'unresolved';
  let reason = 'premise kind could not be resolved';
  if (premise.kind === 'source-span') {
    verdict = premise.snippet?.trim() ? 'verified' : 'unresolved';
    reason = verdict === 'verified' ? 'exact source span and snippet are hash-bound' : 'source-span premise requires an exact snippet';
  } else if (premise.kind === 'guard-presence') {
    if (!premise.subject.trim()) {
      return { premise, verdict: 'unresolved', sourceHash, reason: 'guard-presence premise requires a concrete guard token' };
    }
    const boundedMatch = bounded.includes(premise.subject);
    const sourceLineCount = content.split('\n').length;
    const validGuardLine = (line: number) => Number.isInteger(line) && line >= 1 && line <= sourceLineCount;
    const enclosing = callGraph?.functions.filter((fn) => fn.file === premise.file &&
      fn.startLine <= premise.line && fn.endLine >= premise.endLine) ?? [];
    const matchingGuards = callGraph?.guards.filter((guard) => guard.file === premise.file &&
      guard.condition.includes(premise.subject) && enclosing.some((fn) => fn.name === guard.function &&
        (!validGuardLine(guard.line) || (guard.line >= fn.startLine && guard.line <= fn.endLine)))) ?? [];
    if (!boundedMatch && matchingGuards.length > 0 && (enclosing.length !== 1 || matchingGuards.some((guard) =>
      !validGuardLine(guard.line) || !Array.isArray(guard.protectedRange) || guard.protectedRange.length !== 2 ||
      !guard.protectedRange.every(Number.isInteger) || guard.protectedRange[0] > guard.protectedRange[1] ||
      guard.protectedRange[0] < guard.line || guard.protectedRange[1] > enclosing[0]!.endLine
    ))) {
      return { premise, verdict: 'unresolved', sourceHash, reason: 'guard inventory lacks an unambiguous function and protected range for the bounded premise' };
    }
    const fn = enclosing.length === 1 ? enclosing[0] : undefined;
    const graphMatch = fn !== undefined && matchingGuards.some((guard) =>
      Array.isArray(guard.protectedRange) && guard.protectedRange.length === 2 &&
      guard.protectedRange.every(Number.isInteger) &&
      Number.isInteger(guard.line) && guard.line >= fn.startLine && guard.line <= fn.endLine &&
      guard.protectedRange[0] >= guard.line && guard.protectedRange[1] <= fn.endLine &&
      guard.protectedRange[0] <= premise.line && guard.protectedRange[1] >= premise.endLine,
    );
    const actual = graphMatch || boundedMatch;
    verdict = sourceExpectation(actual, premise.expectation);
    reason = `guard token ${actual ? 'is' : 'is not'} present in the bounded source/guard inventory`;
  } else if (premise.kind === 'modifier-presence') {
    const actual = new RegExp(`\\b${escaped(premise.subject)}\\b`, 'u').test(bounded.split('{', 1)[0] ?? bounded);
    verdict = sourceExpectation(actual, premise.expectation);
    reason = `modifier token ${actual ? 'is' : 'is not'} present in the bounded function header`;
  } else if (premise.kind === 'declaration-value') {
    if (!premise.expectedValue) {
      verdict = 'unresolved';
      reason = 'declaration-value premise requires expectedValue';
    } else {
      const actual = new RegExp(`${escaped(premise.subject)}[^;=]*=\\s*${escaped(premise.expectedValue)}(?:\\s|;|$)`, 'u').test(bounded);
      verdict = premise.expectation === 'equals' ? (actual ? 'verified' : 'contradicted') : sourceExpectation(actual, premise.expectation);
      reason = `declaration value ${actual ? 'matches' : 'does not match'} the expected source value`;
    }
  } else if (premise.kind === 'call-edge') {
    if (!callGraph || !premise.expectedValue) {
      verdict = 'unresolved';
      reason = 'call-edge premise requires a relational call graph and expected callee';
    } else {
      const actual = callGraph.edges.some((edge) =>
        edge.caller.file === premise.file &&
        edge.caller.function === premise.subject &&
        edge.callee === premise.expectedValue,
      );
      verdict = actual
        ? (premise.expectation === 'absent' ? 'contradicted' : 'verified')
        : 'unresolved';
      reason = actual
        ? 'call edge exists in the sealed relational graph'
        : 'call edge is absent from an incomplete relational graph; absence is not disproof';
    }
  } else if (premise.kind === 'state-access') {
    if (!callGraph || !['read', 'write'].includes(premise.expectation)) {
      verdict = 'unresolved';
      reason = 'state-access premise requires a graph and read/write expectation';
    } else {
      const actual = callGraph.stateAccesses.some((access) =>
        access.file === premise.file &&
        access.state === premise.subject &&
        access.accessType === premise.expectation,
      );
      verdict = actual ? 'verified' : 'unresolved';
      reason = actual
        ? `state ${premise.expectation} exists in the sealed state-access inventory`
        : `state ${premise.expectation} is absent from an incomplete inventory; absence is not disproof`;
    }
  }
  return { premise, verdict, sourceHash, reason };
}

export function validateSourcePremises(
  premises: readonly SourcePremise[],
  files: ReadonlyMap<string, string>,
  callGraph?: CallGraph,
  expectedHashes?: ReadonlyMap<string, string>,
): SourcePremiseValidationSummary {
  const results = premises.map((premise) => validateOne(premise, files, callGraph, expectedHashes));
  const verdict: SourcePremiseVerdict = results.some((result) => result.verdict === 'contradicted')
    ? 'contradicted'
    : results.some((result) => result.verdict === 'stale')
      ? 'stale'
      : results.some((result) => result.verdict === 'unresolved')
        ? 'unresolved'
        : 'verified';
  return { verdict, results };
}
