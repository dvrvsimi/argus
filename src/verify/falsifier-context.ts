import { createHash } from 'node:crypto';
import type { FindingV2 } from '../types/index.js';
import type { FalsificationContext } from './falsifier.js';

const SOURCE_BUNDLE_BYTES = 24_000;
const SOURCE_WINDOW_LINES = 120;
const MAX_REFERENCE_RECORDS = 12;
const MAX_REFERENCE_CHARS = 512;
const MAX_INVARIANT_TARGETS = 3;
const MAX_PROBE_ARTIFACTS = 4;
const MAX_LEDGER_SIGNALS_PER_CLASS = 8;
const hash = (value: string) => createHash('sha256').update(value).digest('hex');

/** Current-finding projection only; selection does not narrow broker authority. */
export function buildFalsifierEvidenceBundle(finding: FindingV2, ctx: FalsificationContext) {
  const referenceText = JSON.stringify({ description: finding.description, snippet: finding.codeSnippet,
    scenario: finding.exploitScenario, path: finding.hunterExploitPath,
    supporting: finding.reasoning?.evidence_for, disconfirming: finding.reasoning?.evidence_against });
  const selected = new Set([finding.file]);
  const unresolved = new Set<string>();
  const referenceLines = new Map<string, number>();
  for (const match of referenceText.matchAll(/([\w/.-]+\.(?:sol|rs|vy|ts|js|move|cairo))(?::(\d+))?/gi)) {
    const reference = match[1];
    let resolved: string | undefined;
    if (ctx.fileContentMap.has(reference)) resolved = reference;
    else {
      const filename = reference.split('/').at(-1);
      const matches = [...ctx.fileContentMap.keys()].filter(path => path.split('/').at(-1) === filename);
      if (matches.length === 1) resolved = matches[0];
      else unresolved.add(reference);
    }
    if (resolved) {
      selected.add(resolved);
      const line = Number(match[2]);
      if (Number.isSafeInteger(line) && line > 0 && !referenceLines.has(resolved)) referenceLines.set(resolved, line);
    }
  }
  const paths = [finding.file, ...[...selected].filter(path => path !== finding.file).sort()];
  const sources: Array<{ file: string; sourceHash: string; startLine: number; endLine: number;
    partial: boolean; content: string }> = [];
  let remaining = SOURCE_BUNDLE_BYTES;
  for (const file of paths.slice(0, 3)) {
    const content = ctx.fileContentMap.get(file);
    if (content === undefined) { unresolved.add(file); continue; }
    const lines = content.split('\n');
    const primary = file === finding.file;
    const scope = ctx.callGraph?.functions?.find(fn => fn.file === file && (primary
      ? fn.startLine <= finding.lines[0] && fn.endLine >= finding.lines[0]
      : fn.name.length >= 3 && referenceText.includes(fn.name)));
    const anchor = primary ? finding.lines[0] : referenceLines.get(file) ?? scope?.startLine ?? 1;
    const validAnchor = Number.isSafeInteger(anchor) && anchor > 0 && anchor <= lines.length ? anchor : 1;
    const startLine = scope && scope.startLine <= validAnchor && scope.endLine >= validAnchor && scope.endLine - scope.startLine < SOURCE_WINDOW_LINES
      ? Math.max(1, scope.startLine) : Math.max(1, validAnchor - 12);
    const last = Math.min(lines.length, startLine + SOURCE_WINDOW_LINES - 1,
      scope && scope.endLine >= validAnchor ? Math.max(scope.endLine, validAnchor) : startLine + SOURCE_WINDOW_LINES - 1);
    const excerpt: string[] = [];
    for (let line = startLine; line <= last; line++) {
      const rendered = `${line}: ${lines[line - 1]}`;
      const bytes = Buffer.byteLength(rendered) + 1;
      if (bytes > remaining) break;
      excerpt.push(rendered);
      remaining -= bytes;
    }
    const endLine = startLine + excerpt.length - 1;
    sources.push({ file, sourceHash: hash(content), startLine, endLine,
      partial: startLine > 1 || endLine < lines.length, content: excerpt.join('\n') });
  }
  const targetIds = new Set([finding.invariantTargetId].filter((id): id is string => Boolean(id)));
  const assumption = finding.brokenAssumption?.trim().toLowerCase();
  const matchingInvariantTargets = (ctx.invariantTargets ?? []).filter(target => targetIds.has(target.id) ||
    Boolean(finding.invariantTarget && target.property === finding.invariantTarget) ||
    Boolean(assumption && assumption.length >= 24 && target.property.toLowerCase().includes(assumption)));
  for (const target of matchingInvariantTargets) targetIds.add(target.id);
  const invariantTargets = matchingInvariantTargets.slice(0, MAX_INVARIANT_TARGETS);
  const plansById = new Map((ctx.invariantProbePlans ?? []).map(plan => [plan.id, plan]));
  const matchingArtifacts = (ctx.materializedProbeSet?.artifacts ?? []).filter(artifact => {
    const findingIds = plansById.get(artifact.planId)?.binding?.findingIds ?? [];
    if (findingIds.length > 0) return findingIds.includes(finding.id);
    return artifact.targetIds.some(id => targetIds.has(id));
  });
  const artifacts = matchingArtifacts.slice(0, MAX_PROBE_ARTIFACTS);
  const inSource = (signal: { file: string; line: number }) => sources.some(source =>
    source.file === signal.file && signal.line >= source.startLine && signal.line <= source.endLine);
  const ledgerModel = ctx.ledgerModel ? {
    assets: ctx.ledgerModel.assets.filter(inSource).slice(0, MAX_LEDGER_SIGNALS_PER_CLASS),
    liabilities: ctx.ledgerModel.liabilities.filter(inSource).slice(0, MAX_LEDGER_SIGNALS_PER_CLASS),
    settlements: ctx.ledgerModel.settlements.filter(inSource).slice(0, MAX_LEDGER_SIGNALS_PER_CLASS),
    externalTransfers: ctx.ledgerModel.externalTransfers.filter(inSource).slice(0, MAX_LEDGER_SIGNALS_PER_CLASS),
    // Repository-wide heuristic warnings are not evidence about this finding.
    warnings: [],
  } : undefined;
  const claimSha256 = hash(JSON.stringify({ findingId: finding.id, auditId: finding.audit_id,
    file: finding.file, lines: finding.lines, function: finding.function, brokenAssumption: finding.brokenAssumption,
    referenceText, referenceHashes: finding.references.map(hash) }));
  const references = finding.references.slice(0, MAX_REFERENCE_RECORDS).map(value => ({
    sha256: hash(value), text: value.slice(0, MAX_REFERENCE_CHARS), truncated: value.length > MAX_REFERENCE_CHARS,
  }));
  const payload = { claimSha256, sources, invariantTargets, artifacts, ledgerModel, unresolvedReferences: [...unresolved].sort(),
    omittedReferencedFiles: Math.max(0, paths.length - 3), references,
    omittedReferenceRecords: Math.max(0, finding.references.length - references.length) };
  return { ...payload,
    diagnostics: { sha256: hash(JSON.stringify(payload)), sourceFiles: sources.length,
      sourceBytes: SOURCE_BUNDLE_BYTES - remaining, partialFiles: sources.filter(source => source.partial).length,
      invariantTargets: invariantTargets.length, artifacts: artifacts.length,
      omittedInvariantTargets: matchingInvariantTargets.length - invariantTargets.length,
      omittedArtifacts: matchingArtifacts.length - artifacts.length,
      unresolvedReferences: unresolved.size, omittedReferencedFiles: payload.omittedReferencedFiles,
      referenceRecords: references.length, omittedReferenceRecords: payload.omittedReferenceRecords },
  };
}
