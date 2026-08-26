import { existsSync } from 'fs';
import { isAbsolute, join, resolve, sep } from 'path';

import type { CallGraph } from '../context/deterministic.js';
import {
  classifyPolicyPath,
  type PolicyPathClass,
  type RepositoryAccessPolicy,
} from '../context/repository-access-policy.js';
import { isExplicitScopeKind } from '../context/scope-resolver.js';
import type {
  AuditedSnapshotStatus,
  DeploymentVerification,
  DeploymentStatus,
  FalsificationResult,
  FindingV2,
  RelationalGraph,
  Severity,
} from '../types/index.js';

const PLACEHOLDER_PATTERNS = [
  /\bsome amount\b/i,
  /\bany amount\b/i,
  /\bsome value\b/i,
  /\bany value\b/i,
  /\bsome address\b/i,
  /\bsome user\b/i,
  /\bsome token\b/i,
  /\bX amount\b/i,
  /\bN tokens?\b/i,
  /\bsome function\b/i,
  /\bcould potentially\b/i,
  /\bmay be vulnerable\b/i,
  /\bmight allow\b/i,
  /\btheoretically\b/i,
  /\bcould lead to\b/i,
  /\bmay result in\b/i,
  /\b(?:amount|value|param|arg)\s*[:=]\s*["']?(?:X|N|Y|Z|TBD|TODO|some|any|xxx)["']?\b/i,
  /\bplaceholder\b/i,
  /\bexample\s+value\b/i,
  /\bunknown\s+(?:amount|value|address)\b/i,
];

function severityRequiresExploitPath(severity: Severity): boolean {
  return severity === 'critical' || severity === 'high' || severity === 'medium';
}

/**
 * Path segments that are categorically out-of-scope regardless of whether
 * the cited file exists on disk. A finding pointing at any of these is
 * rejected with a categorical-exclusion blocker. Matched on path SEGMENTS
 * (not substrings) so e.g. "contracts/mocks/Foo.sol" matches but
 * "tests-utils.sol" (no segment "tests") does not.
 *
 * Mirrors the audit-time SCOPE_IGNORE list in scope-detector.ts — these
 * are dirs that never carry production-exploitable code (test fixtures,
 * mock contracts, vendored deps, build artifacts).
 */
const OUT_OF_SCOPE_PATH_SEGMENTS = new Set([
  'test', 'tests', 'spec', 'specs',
  'mock', 'mocks',
  'fixture', 'fixtures',
  'external',
  'node_modules',
  'lib', 'forge-std',
  // Compiled / generated output dirs — same set the scope resolver excludes.
  'build', 'artifacts', 'cache', 'cache_forge',
  'dist', '.next', 'out',
  'typechain', 'typechain-types',
]);

function pathSegments(path: string): string[] {
  return path.replace(/\\/g, '/').split('/').filter((s) => s.length > 0);
}

function isCategoricallyOutOfScope(path: string): boolean {
  return pathSegments(path).some((seg) => OUT_OF_SCOPE_PATH_SEGMENTS.has(seg.toLowerCase()));
}

/**
 * Resolve a finding-cited file path against the audit repo root and return
 * true iff the file actually exists on disk. Accepts:
 *   - Absolute paths (returned as-is if they live UNDER repoRoot)
 *   - Repo-relative paths (joined with repoRoot)
 * Refuses to climb outside the repo (defense against ".." traversal).
 * Returns false when repoRoot is unset OR the resolved path escapes the repo.
 */
function fileExistsRelativeToRepo(filePath: string, repoRoot: string | undefined): boolean {
  if (!repoRoot) return false;
  const repoRootResolved = resolve(repoRoot);
  const candidate = isAbsolute(filePath) ? resolve(filePath) : resolve(join(repoRootResolved, filePath));
  // Guard: candidate must stay inside the repo root.
  if (candidate !== repoRootResolved && !candidate.startsWith(repoRootResolved + sep)) {
    return false;
  }
  return existsSync(candidate);
}

function collectStrings(value: unknown, out: string[], depth = 0): void {
  if (depth > 10) return;
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out, depth + 1);
  } else if (value && typeof value === 'object') {
    for (const item of Object.values(value as Record<string, unknown>)) {
      collectStrings(item, out, depth + 1);
    }
  }
}

export interface DeploymentStatusResult {
  status: DeploymentStatus;
  auditedSnapshotStatus: AuditedSnapshotStatus;
  evidence: string;
}

/**
 * Deployment identity is independent from audit-snapshot inclusion. Loaded
 * source proves only that Argus audited those bytes. A deployed-code status
 * is emitted only from an explicit verified comparison; absent that evidence
 * the deployment status fails honestly to `unknown`.
 */
export function detectDeploymentStatus(
  finding: FindingV2,
  ctx: {
    fileContentMap: Map<string, string>;
    repoPath?: string;
    /**
     * Scoped repository access policy (roadmap §1.3). When present and
     * scoped, only PRIMARY-scoped files keep the `local-only`
     * pre-deployment-regression semantics; evidence-only and undeclared
     * citations are scope risk and are tagged `unknown` instead — they must
     * never be laundered through the pre-deployment-regression bucket.
     */
    accessPolicy?: RepositoryAccessPolicy | null;
    deploymentVerification?: DeploymentVerification;
  },
): DeploymentStatusResult {
  let auditedSnapshotStatus: AuditedSnapshotStatus = ctx.fileContentMap.has(finding.file)
    ? 'included'
    : 'unknown';
  let snapshotEvidence = auditedSnapshotStatus === 'included'
    ? `file is included in the audited source snapshot: ${finding.file}`
    : '';
  if (ctx.accessPolicy?.scoped) {
    const cls = classifyPolicyPath(ctx.accessPolicy, finding.file);
    if (cls !== 'primary') {
      return {
        status: 'unknown',
        auditedSnapshotStatus,
        evidence: `cited file is ${cls === 'evidence' ? 'supporting-evidence only' : `outside the declared audit scope (${cls})`} — not part of the reportable primary surface (file: ${finding.file})`,
      };
    }
    if (auditedSnapshotStatus !== 'included' && ctx.repoPath && fileExistsRelativeToRepo(finding.file, ctx.repoPath)) {
      auditedSnapshotStatus = 'repository-only';
      snapshotEvidence = `primary-scoped file exists in the repository but was not included in the audited snapshot: ${finding.file}`;
    }
  } else if (auditedSnapshotStatus !== 'included' && ctx.repoPath && fileExistsRelativeToRepo(finding.file, ctx.repoPath)) {
    auditedSnapshotStatus = 'repository-only';
    snapshotEvidence = `file exists in the repository but was not included in the audited snapshot: ${finding.file}`;
  }

  const verification = ctx.deploymentVerification ?? finding.deploymentVerification;
  if (verification?.status === 'verified-match') {
    return {
      status: auditedSnapshotStatus === 'included' ? 'both' : 'deployed',
      auditedSnapshotStatus,
      evidence: `${snapshotEvidence || `audit snapshot membership is unknown: ${finding.file}`}; deployed source verified as matching (${verification.evidence})`,
    };
  }
  if (verification?.status === 'verified-mismatch' && auditedSnapshotStatus !== 'unknown') {
    return {
      status: 'local-only',
      auditedSnapshotStatus,
      evidence: `${snapshotEvidence}; deployed source verified as different (${verification.evidence})`,
    };
  }
  return {
    status: 'unknown',
    auditedSnapshotStatus,
    evidence: `${snapshotEvidence || `audit snapshot membership could not be determined for ${finding.file}`}; deployed source identity was not verified`,
  };
}

function failedStaticResult(finding: FindingV2, traceId: string, reasons: string[]): FalsificationResult {
  return {
    finding_id: finding.id,
    trace_id: traceId,
    survived: false,
    status: 'failed-validation',
    proofLevel: 'none',
    reportabilityBlocker: reasons.join('; '),
    attempts: [{
      method: 'invariant_check',
      description: 'Deterministic evidence gate failed',
      result: 'inconclusive',
      evidence: reasons.join('; '),
    }],
  };
}

/**
 * Typed outcome for findings whose cited file is evidence-only, outside
 * the declared scope, or primary-declared but never loaded under a SCOPED
 * repository access policy (roadmap §1.3): NOT reportable, but not a
 * validation failure either — the finding survives as `needs-context` with
 * the scope classification recorded in the reportability blocker, so it
 * stays visible as scope risk instead of being laundered through the
 * pre-deployment-regression bucket or silently passing through the old
 * on-disk-existence warning.
 *
 * `primary-unloaded` (roadmap §1.3, primary-only promotion invariant): the
 * cited file IS declared primary, but its bytes were never loaded, so no
 * content-hashed provenance can exist. Without provenance the claim must
 * not proceed as reportable — this is the same typed outcome family as
 * evidence/undeclared citations, and it mirrors the candidate-promotion
 * gate so a claim cannot be blocked as a candidate yet accepted via
 * report_finding.
 */
function scopeCitationResult(
  finding: FindingV2,
  traceId: string,
  policyClass: PolicyPathClass | 'primary-unloaded',
  scopeSource: string,
): FalsificationResult {
  const blocker = policyClass === 'evidence'
    ? `cited file is supporting-evidence only under the declared scope ('${scopeSource}') — evidence can strengthen or disprove a primary claim but cannot originate a reportable primary finding: ${finding.file}`
    : policyClass === 'primary-unloaded'
      ? `cited file is declared primary under the declared scope ('${scopeSource}') but its bytes were never loaded — no content-hashed provenance exists, so the claim cannot proceed as reportable: ${finding.file}`
      : `cited file is outside the declared audit scope ('${scopeSource}', classification: ${policyClass}) — cannot originate a reportable primary finding: ${finding.file}`;
  return {
    finding_id: finding.id,
    trace_id: traceId,
    survived: true,
    status: 'needs-context',
    proofLevel: 'none',
    reportabilityBlocker: blocker,
    attempts: [{
      method: 'invariant_check',
      description: 'Deterministic scope-provenance gate',
      result: 'inconclusive',
      evidence: blocker,
    }],
  };
}

export function runStaticFindingChecks(
  finding: FindingV2,
  ctx: {
    fileContentMap: Map<string, string>;
    callGraph?: CallGraph;
    /**
     * Absolute path to the audited repo root. When provided, the file gate
     * accepts findings whose cited file exists on disk under this root,
     * even if the file wasn't in the pre-loaded fileContentMap — hunters
     * with file-system access (Read tool) routinely follow transitive
     * imports beyond the pre-loaded scope set, and rejecting their
     * findings on that basis throws away real cross-file bugs.
     */
    repoPath?: string;
    /**
     * Scoped repository access policy (roadmap §1.3). When present and
     * scoped, the on-disk-existence fail-open above NO LONGER applies:
     * evidence-only and undeclared/excluded citations become a typed
     * `needs-context` outcome ({@link scopeCitationResult}), and a
     * primary-declared file whose bytes were never loaded is routed to the
     * same typed family (`primary-unloaded`) because no content-hashed
     * provenance can exist for it.
     */
    accessPolicy?: RepositoryAccessPolicy | null;
  },
  traceId: string,
): FalsificationResult | null {
  const reasons: string[] = [];
  const warnings: string[] = [];
  const content = ctx.fileContentMap.get(finding.file);

  if (!content) {
    // Pre-loaded-set membership is a SOFT signal: hunters with the Read
    // tool follow imports across the repo, and the pre-loaded set is
    // necessarily a subset of the audit-relevant surface. The hard rejection
    // criteria are:
    //   (a) the cited path is categorically out-of-scope (test/, mocks/,
    //       node_modules/, build artifacts) — same set as scope-detector.ts;
    //   (b) the cited path doesn't exist on disk under the repo root at all.
    // Anything else is a warning, not a blocker — the finding still goes
    // through to the LLM falsifier, which can read the file itself.
    //
    // Roadmap §1.3 refinement: under a SCOPED access policy, (b)'s fail-open
    // is removed entirely. Evidence-only and undeclared/excluded citations
    // are a typed needs-context outcome, and a PRIMARY-declared file whose
    // bytes were never loaded can never carry content-hashed provenance —
    // it is routed to the same typed needs-context family rather than
    // proceeding as reportable on a bare on-disk-existence check. (The
    // explicit lib/-style declaration override only decides whether the
    // categorical rejection applies; it does NOT resurrect the fail-open.)
    const policyClass = ctx.accessPolicy?.scoped
      ? classifyPolicyPath(ctx.accessPolicy, finding.file)
      : null;
    // Fix (explicit lib/ override): an EXPLICIT operator/authoritative scope
    // declaration (caller globs, scope file, contest.json, manifest,
    // Immunefi) that names the file as primary — even a lib/ or test-like
    // path — is the operator's statement of authorization and overrides the
    // categorical build-artifact/test-path rejection. Auto-detected scopes
    // and undeclared citations keep the categorical rejection.
    const explicitPrimary =
      policyClass === 'primary' && isExplicitScopeKind(ctx.accessPolicy?.scopeKind);
    if (!explicitPrimary && isCategoricallyOutOfScope(finding.file)) {
      reasons.push(`finding references file in categorically out-of-scope path: ${finding.file} (test/mock/external/build artifact)`);
    } else {
      if (policyClass === 'primary') {
        return scopeCitationResult(finding, traceId, 'primary-unloaded', ctx.accessPolicy!.scopeSource);
      }
      if (policyClass) {
        return scopeCitationResult(finding, traceId, policyClass, ctx.accessPolicy!.scopeSource);
      }
      if (ctx.repoPath) {
        // We have a repoPath — verify the file is on disk. Missing-on-disk is
        // a hard reject (hunter cited a path that doesn't exist).
        if (!fileExistsRelativeToRepo(finding.file, ctx.repoPath)) {
          reasons.push(`finding references file not present on disk: ${finding.file}`);
        } else {
          warnings.push(`finding references file outside pre-loaded scope set (${finding.file}) — file exists on disk; hunter likely followed a transitive import`);
        }
      } else {
        // No repoPath — preserve legacy behavior so old call sites stay safe.
        // The orchestrator threads repoPath through; only fixtures / unit
        // tests hit this branch.
        reasons.push(`finding references file not loaded in audit scope: ${finding.file}`);
      }
    }
  }

  if (!finding.codeSnippet || finding.codeSnippet.trim().length < 8) {
    reasons.push('finding is missing a concrete code snippet');
  } else if (content && !content.includes(finding.codeSnippet.trim())) {
    if (finding.provenance) {
      reasons.push('code snippet is not an exact substring of the sealed loaded file');
    } else {
      warnings.push('code snippet is not an exact substring of the loaded file (legacy unbound finding)');
    }
  }

  if (!finding.brokenAssumption || finding.brokenAssumption.trim().length < 10) {
    reasons.push('brokenAssumption is missing or too short');
  }

  if (content && finding.lines) {
    const lineCount = content.split('\n').length;
    if (!Number.isInteger(finding.lines[0]) || !Number.isInteger(finding.lines[1])) {
      reasons.push(`finding line range must use integer line numbers: ${finding.lines[0]}-${finding.lines[1]}`);
    }
    if (finding.lines[0] < 1 || finding.lines[0] > lineCount) {
      reasons.push(`finding start line ${finding.lines[0]} is outside ${finding.file} (${lineCount} lines)`);
    }
    if (finding.lines[1] > lineCount) {
      reasons.push(`finding end line ${finding.lines[1]} is outside ${finding.file} (${lineCount} lines)`);
    }
    if (finding.lines[1] < finding.lines[0]) {
      reasons.push(`finding end line ${finding.lines[1]} is before start line ${finding.lines[0]}`);
    }
  }

  const strings: string[] = [];
  collectStrings({
    type: finding.type,
    description: finding.description,
    brokenAssumption: finding.brokenAssumption,
    exploitScenario: finding.exploitScenario,
    // NOTE: `codeSnippet` and `prerequisites` are intentionally OMITTED.
    // codeSnippet is verbatim Solidity (NatSpec docstrings legitimately use
    // phrases like "the unlock function can be called by any address" — that
    // is protocol documentation, not hunter hedging). prerequisites describe
    // attacker capabilities, where "any caller" / "any address" is a
    // concrete precondition, not vague hand-waving. Including either field
    // produced false rejections on permissionless-by-design entrypoints.
    hunterExploitPath: finding.hunterExploitPath,
  }, strings);

  for (const str of strings) {
    const matched = PLACEHOLDER_PATTERNS.find((pattern) => pattern.test(str));
    if (matched) {
      reasons.push(`placeholder/hedging language detected: "${str.slice(0, 100)}" matched ${matched}`);
      break;
    }
  }

  if (severityRequiresExploitPath(finding.severity)) {
    const hasStructuredPath =
      finding.hunterExploitPath?.entryPoint &&
      finding.hunterExploitPath?.sinkOperation &&
      finding.hunterExploitPath?.attackerControlAtSink;
    const hasScenario = Array.isArray(finding.exploitScenario) && finding.exploitScenario.length > 0;
    const hasSourceSink = Boolean(finding.source && finding.sink);
    const hasDataFlow = Array.isArray(finding.dataFlow) && finding.dataFlow.length > 0;
    if (!hasStructuredPath && !hasScenario && !hasSourceSink && !hasDataFlow) {
      reasons.push(`${finding.severity} finding lacks exploit path, exploit scenario, source/sink, or data-flow evidence`);
    } else if (!hasStructuredPath && hasScenario && finding.exploitScenario!.length < 2) {
      warnings.push(`${finding.severity} finding has only a single exploit scenario step; validator must confirm it is a complete single-transaction exploit`);
    }
  }

  if (finding.hunterExploitPath) {
    const path = finding.hunterExploitPath;
    if (!path.entryPoint.includes(finding.file) && finding.function && !path.entryPoint.includes(finding.function)) {
      warnings.push('structured exploit entry point does not mention the reported file or function');
    }
    if (path.attackerControlAtSink !== 'full' && path.attackerControlAtSink !== 'partial') {
      reasons.push('structured exploit path does not establish attacker control at sink');
    }
  }

  if (ctx.callGraph?.functions && finding.function) {
    const exists = ctx.callGraph.functions.some((fn) =>
      fn.file === finding.file && fn.name.toLowerCase() === finding.function!.toLowerCase(),
    );
    if (!exists) {
      warnings.push(`reported function ${finding.function} was not found in deterministic call graph`);
    }
  }

  if (reasons.length > 0) {
    if (warnings.length > 0) reasons.push(...warnings);
    return failedStaticResult(finding, traceId, reasons);
  }

  return null;
}

// ─── Graph-citation validator (chain-hunter / path-hunter only) ─────────────

/**
 * Parse finding text for graph node-id citations matching the pattern
 * `<file>::<contract>::<sig>` (the chain-hunter prompt's required citation
 * format) AND qualified `Contract.function` references. Assert each cited
 * identifier resolves to a real RelationalNode. Returns a failure result if
 * any citation is invented; null if all citations resolve (or none exist).
 *
 * Rationale: the chain-hunter prompt at src/prompts/hunters/chain-hunter.md
 * requires every step in a chain finding to "cite a graph edge that exists
 * in <relational_context>" — but nothing enforces this. Without validation,
 * the model can hallucinate edges and the report ships. This validator
 * makes the prompt constraint mandatory.
 *
 * Scope: applied only to findings whose `perspective` starts with
 * 'chain-hunter' or 'path-hunter'. Other hunters don't claim to cite graph
 * edges, so applying this to them would cause false rejections.
 */
export function validateGraphCitations(
  finding: FindingV2,
  graph: RelationalGraph | undefined,
  traceId: string,
): FalsificationResult | null {
  if (!graph || graph.nodes.size === 0) return null;
  const perspective = (finding.perspective ?? '').toLowerCase();
  if (!perspective.includes('chain-hunter') && !perspective.includes('path-hunter')) {
    return null;
  }

  // Collect all citation-bearing text fields.
  const text = textForCitationScan(finding);

  // (1) Full graph-id citations: `<file>::<contract>::<sig>`. The chain-hunter
  // prompt requires this exact format. Match must resolve to a known node.
  const idMatches = new Set<string>();
  const idRe = /([\w./_-]+\.sol)::([A-Z][A-Za-z0-9_]*)::([A-Za-z_][\w]*\([^)]*\))/g;
  let m: RegExpExecArray | null;
  while ((m = idRe.exec(text)) !== null) {
    idMatches.add(`${m[1]}::${m[2]}::${m[3]}`);
  }

  const invalidIds: string[] = [];
  for (const id of idMatches) {
    if (!graph.nodes.has(id)) invalidIds.push(id);
  }

  // (2) Qualified `Contract.function` references in chain-hunter findings.
  // We don't require these to resolve (the prompt allows brevity), but if
  // they're present we sanity-check that the contract+function pair exists
  // SOMEWHERE in the graph. Unknown pairs are a soft warning, not a hard
  // reject — too easy to false-positive on naming variants.
  const contractIndex = new Map<string, Set<string>>();
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'function' || !node.contract) continue;
    const set = contractIndex.get(node.contract) ?? new Set<string>();
    set.add(node.name);
    contractIndex.set(node.contract, set);
  }
  const cfRe = /\b([A-Z][A-Za-z0-9_]{2,})\.([a-z_][\w]{2,})\b/g;
  const unknownPairs: string[] = [];
  while ((m = cfRe.exec(text)) !== null) {
    const [, contract, fn] = m;
    // Skip very common false-positive prefixes (camelCase fields, etc.).
    if (/^(Math|Address|String|Strings|SafeERC|SafeMath|MerkleProof|ECDSA|Counters|Arrays|Bits|EnumerableSet|EnumerableMap)$/.test(contract)) continue;
    const fnSet = contractIndex.get(contract);
    if (!fnSet) continue; // unknown contract — skip (likely external lib or noise)
    if (!fnSet.has(fn)) unknownPairs.push(`${contract}.${fn}`);
  }

  if (invalidIds.length > 0) {
    return failedStaticResult(finding, traceId, [
      `chain-hunter finding cites graph node id(s) that do not exist: ${invalidIds.slice(0, 3).join(', ')}${invalidIds.length > 3 ? `, +${invalidIds.length - 3} more` : ''}`,
      'failed-validation: invented-graph-citation',
    ]);
  }
  // Unknown pairs are soft — don't fail.
  void unknownPairs;
  return null;
}

/**
 * Count distinct graph-node-id citations that resolve to nodes in
 * `includedNodes` (the per-hunter slice). Used by the chain-hunter
 * citation-telemetry log: how many of the nodes we injected actually got
 * cited back in the model's findings.
 *
 * Recognizes the same `<file>::<contract>::<sig>` pattern as
 * `validateGraphCitations`. Returns the count of UNIQUE matched node ids
 * across all supplied findings (deduped at the caller level).
 *
 * `includedNodeIds` is the authoritative pool — only ids in that set
 * count as "cited a graph node we gave the hunter". Unknown ids (which
 * `validateGraphCitations` would flag as invented) are ignored here.
 */
export function citedGraphNodes(
  findings: FindingV2[],
  includedNodeIds: ReadonlySet<string>,
): { uniqueCitedIds: Set<string>; perFindingCounts: number[] } {
  const uniqueCitedIds = new Set<string>();
  const perFindingCounts: number[] = [];
  const idRe = /([\w./_-]+\.sol)::([A-Z][A-Za-z0-9_]*)::([A-Za-z_][\w]*\([^)]*\))/g;
  for (const finding of findings) {
    const text = textForCitationScan(finding);
    const local = new Set<string>();
    idRe.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = idRe.exec(text)) !== null) {
      const id = `${m[1]}::${m[2]}::${m[3]}`;
      if (includedNodeIds.has(id)) {
        local.add(id);
        uniqueCitedIds.add(id);
      }
    }
    perFindingCounts.push(local.size);
  }
  return { uniqueCitedIds, perFindingCounts };
}

function textForCitationScan(finding: FindingV2): string {
  const parts: string[] = [
    finding.description ?? '',
    finding.brokenAssumption ?? '',
    finding.codeSnippet ?? '',
  ];
  if (Array.isArray(finding.exploitScenario)) parts.push(...finding.exploitScenario);
  else if (typeof finding.exploitScenario === 'string') parts.push(finding.exploitScenario);
  if (Array.isArray(finding.prerequisites)) parts.push(...finding.prerequisites);
  else if (typeof finding.prerequisites === 'string') parts.push(finding.prerequisites);
  if (finding.hunterExploitPath) {
    parts.push(finding.hunterExploitPath.entryPoint);
    parts.push(finding.hunterExploitPath.sinkOperation);
  }
  return parts.join(' ');
}
