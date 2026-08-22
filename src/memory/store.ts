import { mkdir, readFile } from 'fs/promises';
import { existsSync } from 'fs';
import { basename, join } from 'path';

import type { VerdictStore } from '../feedback/store.js';
import type { Verdict, VerdictStatus } from '../feedback/verdicts.js';
import { TP_STATUSES } from '../feedback/verdicts.js';
import { topKByRelevance } from './relevance-scorer.js';
import { classifyEvidenceClass, inferFileSurfaceFamilies } from '../context/surface-context.js';
import type { MemoryPolicy, Severity } from '../types/index.js';
import type { AuditBankCase } from '../knowledge/audit-bank.js';
import { retrieveAuditBankCases } from '../knowledge/audit-bank.js';
import { AttackMemoryStore } from './attack-memory.js';
import { listKnownReportJsonPaths } from '../report/registry.js';
import { writeFileAtomically } from '../utils/atomic-file.js';
import { memoryDir, repoRoot } from '../runtime/paths.js';

export interface MemoryFindingRecord {
  record_id: string;
  audit_id: string;
  finding_id: string;
  trace_id?: string;
  timestamp: string;
  target: string;
  protocol_id: string;
  protocol_type: string;
  chain: string;
  type: string;
  severity: string;
  description: string;
  file: string;
  perspective?: string;
  hunter?: string;
  root_cause_key?: string;
  variant_types?: string[];
  source_perspectives?: string[];
  surface_families: string[];
  evidence_classes: string[];
  falsification_status?: string;
  excluded: boolean;
  exclusion_reason?: string;
  verdict_status?: VerdictStatus;
  verdict_reason?: string;
  bounty_amount?: number;
}

export type MemoryLessonKind =
  | 'false_positive_pattern'
  | 'real_bug_pattern'
  | 'routing_hint'
  | 'validation_rule';

export interface MemoryLesson {
  lesson_id: string;
  kind: MemoryLessonKind;
  scope: {
    chain?: string;
    protocol_id?: string;
    protocol_type?: string;
    surface_family?: string;
    evidence_class?: string;
    hunter?: string;
    finding_type?: string;
  };
  rule_text: string;
  support_count: number;
  contradiction_count: number;
  weight: number;
  last_seen_at: string;
  sources: string[];
}

export interface HunterMemoryStat {
  hunter: string;
  chain: string;
  protocol_type: string;
  surface_family: string;
  evidence_class: string;
  audits: number;
  protocols: number;
  total_findings: number;
  survived: number;
  disproved: number;
  excluded: number;
  scope_mismatch: number;
  intended_behavior: number;
  artifact_only: number;
  validator_issues: number;
  true_positives: number;
  false_positives: number;
}

export interface ContextMemoryStat {
  chain: string;
  protocol_type: string;
  surface_family: string;
  evidence_class: string;
  audits: number;
  protocols: number;
  findings: number;
  survived: number;
  disproved: number;
  excluded: number;
  scope_mismatch: number;
  intended_behavior: number;
  artifact_only: number;
  validator_issues: number;
}

type MemoryOutcomeClass =
  | 'true_positive'
  | 'false_positive'
  | 'scope_mismatch'
  | 'intended_behavior'
  | 'artifact_only'
  | 'validator_issue'
  | 'survived'
  | 'unknown';

export interface MemoryQuery {
  chain?: string;
  protocolId?: string;
  protocolType?: string;
  surfaceFamilies?: string[];
  evidenceClasses?: string[];
  hunterTypes?: string[];
  findingType?: string;
  rootCauseKey?: string;
  filePath?: string;
  functionName?: string;
}

export interface MemorySnapshot {
  findings: MemoryFindingRecord[];
  lessons: MemoryLesson[];
  hunterStats: HunterMemoryStat[];
  contextStats: ContextMemoryStat[];
}

export interface MemoryRetrieval {
  lessons: MemoryLesson[];
  findings: MemoryFindingRecord[];
  hunterStats: HunterMemoryStat[];
  auditBankCases: {
    exploitPatterns: AuditBankCase[];
    falsePositiveFilters: AuditBankCase[];
  };
}

export interface MemoryPolicyAdjustment {
  policy: MemoryPolicy;
  reasons: string[];
}

function normalizeProtocolId(target: string): string {
  if (!target) return 'unknown';
  const leaf = basename(target).toLowerCase();
  return leaf.replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'unknown';
}

function normalizeIdentifier(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
}

function normalizeHunter(perspective?: string): string | undefined {
  if (!perspective) return undefined;
  const idx = perspective.indexOf('_');
  return idx > 0 ? perspective.slice(0, idx) : perspective;
}

function isValidatorIssue(status?: string): boolean {
  // 'unassessed' (roadmap §2.4 — provider refusal/failure) is grouped with
  // validator issues: the finding was never meaningfully evaluated, so memory
  // must not treat it as positive OR negative outcome evidence.
  return status === 'validator-error' || status === 'validator-parse-error' || status === 'validator-inconclusive' || status === 'unassessed';
}

function normalizedRootCause(record: MemoryFindingRecord): string {
  if (record.root_cause_key) return record.root_cause_key;
  return [
    record.type,
    record.surface_families[0] ?? 'unknown',
    basename(record.file || 'unknown'),
  ].join('::');
}

function classifyMemoryOutcome(record: MemoryFindingRecord): MemoryOutcomeClass {
  if (record.verdict_status && TP_STATUSES.includes(record.verdict_status)) return 'true_positive';
  if (isValidatorIssue(record.falsification_status)) return 'validator_issue';

  const reasonBlob = [
    record.verdict_reason ?? '',
    record.exclusion_reason ?? '',
    record.description ?? '',
  ].join(' ').toLowerCase();

  if (record.verdict_status === 'not_applicable') return 'scope_mismatch';
  if (/(out of scope|not applicable|scope mismatch|dead code|undeployed|admin-only|privileged actor)/.test(reasonBlob)) {
    return 'scope_mismatch';
  }
  if (/(intended|design decision|by design|expected behavior)/.test(reasonBlob)) {
    return 'intended_behavior';
  }
  if (record.excluded && /(artifact|abi|subgraph|config|docs|needs implementation proof)/.test(reasonBlob)) {
    return 'artifact_only';
  }
  if (record.verdict_status === 'false_positive' || record.falsification_status === 'disproved') {
    return 'false_positive';
  }
  if (record.falsification_status === 'confirmed' || record.falsification_status === 'needs-context') {
    return 'survived';
  }
  return 'unknown';
}

function inferMemorySurfaceFamilies(
  file: string,
  type: string,
  description: string,
  rootCauseKey?: string,
): string[] {
  const surfaces = new Set<string>(inferFileSurfaceFamilies(file));
  const blob = [file, type, description, rootCauseKey ?? ''].join(' ').toLowerCase();
  const push = (surface: string): void => { surfaces.add(surface); };
  if (/(silo|cooldown|unstake|stakedusde)/.test(blob)) push('cooldown');
  if (/(stablecoin|usde|mint|redeem)/.test(blob)) push('stablecoin');
  if (/(reward|rewarder|stakingrewardsdistributor|emission)/.test(blob)) push('rewards-distributor');
  if (/(lpstaking|lp-staking|liquidity pool)/.test(blob)) push('lp-staking');
  if (/(governance-token|ena\b)/.test(blob)) push('governance-token');
  if (/(subgraph|indexer|graphql|startblock|schema)/.test(blob)) push('subgraph');
  if (/(bridge|lightbridge|teleportasset|disburseasset)/.test(blob)) push('lightbridge');
  if (/(proxy|implementation|upgrade)/.test(blob)) push('proxy');
  return [...surfaces];
}

function inferMemoryEvidenceClasses(
  file: string,
  description: string,
  exclusionReason?: string,
): string[] {
  const classes = new Set<string>([classifyEvidenceClass(file)]);
  const blob = [file, description, exclusionReason ?? ''].join(' ').toLowerCase();
  if (/(subgraph|indexer|graphql|schema|startblock)/.test(blob)) classes.add('subgraph');
  if (/(config|address mismatch|networks.json|yaml|json)/.test(blob)) classes.add('config');
  if (/(test|spec|blacklist.t.sol)/.test(blob)) classes.add('tests');
  if (/(audit|code4rena|spearbit|zellic|quantstamp)/.test(blob)) classes.add('audit-history');
  return [...classes];
}

async function parseLearningsLessons(): Promise<MemoryLesson[]> {
  const learningsPath = join(repoRoot(), '.superstack', 'learnings.md');
  if (!existsSync(learningsPath)) return [];
  const content = await readFile(learningsPath, 'utf-8');
  const lines = content.split('\n');
  const lessons: MemoryLesson[] = [];
  let currentSection = '';
  let currentKey = '';
  let currentInsight = '';
  let currentConfidence = 6;
  let currentFiles = '';
  let currentDate = '';

  const flush = (): void => {
    if (!currentKey || !currentInsight) return;
    const kind: MemoryLessonKind =
      currentSection === 'Pitfalls'
        ? 'validation_rule'
        : currentSection === 'Patterns'
          ? 'real_bug_pattern'
          : currentSection === 'Architecture'
            ? 'routing_hint'
            : 'validation_rule';
    lessons.push({
      lesson_id: `learning:${normalizeIdentifier(currentKey)}`,
      kind,
      scope: {},
      rule_text: currentInsight,
      support_count: 1,
      contradiction_count: 0,
      weight: clampWeight(currentConfidence / 10),
      last_seen_at: currentDate || new Date().toISOString(),
      sources: currentFiles ? currentFiles.split(',').map((f) => f.trim()).filter(Boolean) : [],
    });
  };

  for (const line of lines) {
    const sectionMatch = line.match(/^##\s+(.+)$/);
    if (sectionMatch) {
      flush();
      currentSection = sectionMatch[1].trim();
      currentKey = '';
      currentInsight = '';
      currentConfidence = 6;
      currentFiles = '';
      currentDate = '';
      continue;
    }
    const keyMatch = line.match(/^###\s+(.+)$/);
    if (keyMatch) {
      flush();
      currentKey = keyMatch[1].trim();
      currentInsight = '';
      currentConfidence = 6;
      currentFiles = '';
      currentDate = '';
      continue;
    }
    const insightMatch = line.match(/^- \*\*Insight:\*\*\s*(.+)$/);
    if (insightMatch) currentInsight = insightMatch[1].trim();
    const confidenceMatch = line.match(/^- \*\*Confidence:\*\*\s*(\d+)\/10$/);
    if (confidenceMatch) currentConfidence = Number(confidenceMatch[1]);
    const filesMatch = line.match(/^- \*\*Files:\*\*\s*(.+)$/);
    if (filesMatch) currentFiles = filesMatch[1].trim();
    const dateMatch = line.match(/^- \*\*Date:\*\*\s*(.+)$/);
    if (dateMatch) currentDate = dateMatch[1].trim();
  }
  flush();
  return lessons;
}

function countArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

function readNdjsonLines<T>(text: string): T[] {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => JSON.parse(line) as T);
}

function toNdjson(records: unknown[]): string {
  return records.map((record) => JSON.stringify(record)).join('\n') + (records.length > 0 ? '\n' : '');
}

function safeRatio(numerator: number, denominator: number): number {
  return denominator > 0 ? numerator / denominator : 0;
}

function clampWeight(weight: number): number {
  return Math.max(0.05, Math.min(1, Number(weight.toFixed(3))));
}

function latestTimestamp(records: Array<{ timestamp?: string; last_seen_at?: string }>): string {
  const values = records
    .map((record) => record.timestamp ?? record.last_seen_at)
    .filter((value): value is string => Boolean(value))
    .sort();
  return values[values.length - 1] ?? new Date(0).toISOString();
}

function verdictMapKey(auditId: string, findingId: string): string {
  return `${auditId}::${findingId}`;
}

function inferProtocolType(data: Record<string, unknown>): string {
  const protocolMatch = data.protocolMatch;
  if (protocolMatch && typeof protocolMatch === 'object') {
    const directType = (protocolMatch as Record<string, unknown>).type;
    if (typeof directType === 'string' && directType) return directType;
    const entry = (protocolMatch as Record<string, unknown>).entry;
    if (entry && typeof entry === 'object') {
      const entryType = (entry as Record<string, unknown>).type;
      if (typeof entryType === 'string' && entryType) return entryType;
    }
  }
  const target = typeof data.target === 'string' ? data.target : '';
  return normalizeProtocolId(target);
}

function normalizeFindingRecord(
  report: Record<string, unknown>,
  finding: Record<string, unknown>,
  verdicts: Map<string, Verdict>,
): MemoryFindingRecord | null {
  const auditId = typeof report.audit_id === 'string' ? report.audit_id : '';
  const findingId = typeof finding.id === 'string' ? finding.id : '';
  const type = typeof finding.type === 'string' ? finding.type : '';
  if (!auditId || !findingId || !type) return null;

  const target = typeof report.target === 'string' ? report.target : '';
  const protocolId = normalizeProtocolId(target);
  const protocolType = inferProtocolType(report);
  const file = typeof finding.file === 'string' ? finding.file : '';
  const chain = typeof finding.chain === 'string' ? finding.chain : 'unknown';
  const perspective = typeof finding.perspective === 'string' ? finding.perspective : undefined;
  const falsification = finding.falsification && typeof finding.falsification === 'object'
    ? finding.falsification as Record<string, unknown>
    : null;
  const rootCauseKey = typeof finding.rootCauseKey === 'string' ? finding.rootCauseKey : undefined;
  const verdict = verdicts.get(verdictMapKey(auditId, findingId));
    const surfaceFamilies = inferMemorySurfaceFamilies(file, type, typeof finding.description === 'string' ? finding.description : '', rootCauseKey);
    const evidenceClasses = inferMemoryEvidenceClasses(file, typeof finding.description === 'string' ? finding.description : '', typeof finding.exclusionReason === 'string' ? finding.exclusionReason : undefined);

  return {
    record_id: `${auditId}:${findingId}`,
    audit_id: auditId,
    finding_id: findingId,
    trace_id: typeof finding.trace_id === 'string' ? finding.trace_id : undefined,
    timestamp: typeof report.timestamp === 'string' ? report.timestamp : new Date(0).toISOString(),
    target,
    protocol_id: protocolId,
    protocol_type: protocolType || 'unknown',
    chain,
    type,
    severity: typeof finding.severity === 'string' ? finding.severity : 'unknown',
    description:
      typeof finding.description === 'string'
        ? finding.description
        : typeof finding.brokenAssumption === 'string'
          ? finding.brokenAssumption
          : '',
    file,
    perspective,
    hunter: normalizeHunter(perspective),
    root_cause_key: rootCauseKey,
    variant_types: countArray(finding.variantTypes),
    source_perspectives: countArray(finding.sourcePerspectives),
    surface_families: surfaceFamilies,
    evidence_classes: evidenceClasses,
    falsification_status: typeof falsification?.status === 'string' ? String(falsification.status) : undefined,
    excluded: finding.excluded === true,
    exclusion_reason: typeof finding.exclusionReason === 'string' ? finding.exclusionReason : undefined,
    verdict_status: verdict?.status,
    verdict_reason: verdict?.reason,
    bounty_amount: verdict?.bounty_amount,
  };
}

function buildFindingGroups(records: MemoryFindingRecord[]): Map<string, MemoryFindingRecord[]> {
  const groups = new Map<string, MemoryFindingRecord[]>();
  for (const record of records) {
    const surface = record.surface_families[0] ?? 'unknown';
    const evidence = record.evidence_classes[0] ?? 'unknown';
    const key = [
      record.chain,
      record.protocol_type,
      surface,
      evidence,
      record.type,
      record.root_cause_key ?? 'no-root-cause',
    ].join('::');
    const group = groups.get(key) ?? [];
    group.push(record);
    groups.set(key, group);
  }
  return groups;
}

function extractLessons(records: MemoryFindingRecord[], hunterStats: HunterMemoryStat[]): MemoryLesson[] {
  const lessons: MemoryLesson[] = [];
  const groups = buildFindingGroups(records);

  for (const [key, group] of groups) {
    const first = group[0];
    const verdictSupport = group.filter((record) =>
      record.verdict_status ? TP_STATUSES.includes(record.verdict_status) : false,
    ).length;
    const confirmedWithoutVerdict = group.filter((record) =>
      !record.verdict_status && record.falsification_status === 'confirmed',
    ).length;
    const support = verdictSupport + confirmedWithoutVerdict;
    const contradictions = group.filter((record) => classifyMemoryOutcome(record) === 'false_positive').length;
    const artifactExcluded = group.filter((record) => classifyMemoryOutcome(record) === 'artifact_only').length;
    const validatorIssues = group.filter((record) => isValidatorIssue(record.falsification_status)).length;
    const surface = first.surface_families[0] ?? 'unknown';
    const evidence = first.evidence_classes[0] ?? 'unknown';
    const sourceIds = group.map((record) => record.record_id);
    const baseScope = {
      chain: first.chain,
      protocol_id: first.protocol_id,
      protocol_type: first.protocol_type,
      surface_family: surface,
      evidence_class: evidence,
      finding_type: first.type,
    };

    if (artifactExcluded >= 2) {
      lessons.push({
        lesson_id: `validation:${key}`,
        kind: 'validation_rule',
        scope: baseScope,
        rule_text: `On ${first.protocol_id}/${surface}, ${first.type} findings backed mainly by ${evidence} evidence tended to require implementation proof and often degraded into artifact/context-only results.`,
        support_count: artifactExcluded,
        contradiction_count: support,
        weight: clampWeight(artifactExcluded / group.length),
        last_seen_at: latestTimestamp(group),
        sources: sourceIds,
      });
    }

    if (contradictions >= 2) {
      lessons.push({
        lesson_id: `fp:${key}`,
        kind: 'false_positive_pattern',
        scope: baseScope,
        rule_text: `Past Argus runs frequently disproved ${first.type} on ${surface}/${evidence} in ${first.protocol_type}-style targets. Require stronger concrete exploit evidence before escalating it.`,
        support_count: contradictions,
        contradiction_count: support,
        weight: clampWeight(contradictions / group.length),
        last_seen_at: latestTimestamp(group),
        sources: sourceIds,
      });
    }

    if (verdictSupport >= 1 || (verdictSupport === 0 && confirmedWithoutVerdict >= 2)) {
      lessons.push({
        lesson_id: `tp:${key}`,
        kind: 'real_bug_pattern',
        scope: baseScope,
        rule_text:
          verdictSupport >= 1
            ? `${first.type} on ${surface}/${evidence} has previously received true-positive style verdicts. Do not over-prune this pattern when the same surface reappears.`
            : `${first.type} on ${surface}/${evidence} has repeatedly survived falsification in prior runs, but still lacks human verdict confirmation. Treat it as a live pattern worth checking without assuming it is already proven.`,
        support_count: support,
        contradiction_count: contradictions,
        weight: clampWeight(support / group.length + 0.15),
        last_seen_at: latestTimestamp(group),
        sources: sourceIds,
      });
    }

    if (validatorIssues >= 2) {
      lessons.push({
        lesson_id: `validator:${key}`,
        kind: 'validation_rule',
        scope: baseScope,
        rule_text: `This pattern has multiple validator transport/parse failures in memory. Treat those as inconclusive infrastructure outcomes, not evidence that the underlying finding class is wrong.`,
        support_count: validatorIssues,
        contradiction_count: contradictions,
        weight: clampWeight(validatorIssues / group.length),
        last_seen_at: latestTimestamp(group),
        sources: sourceIds,
      });
    }
  }

  const hunterGroups = new Map<string, HunterMemoryStat[]>();
  for (const stat of hunterStats) {
    const key = [stat.hunter, stat.chain, stat.protocol_type, stat.surface_family, stat.evidence_class].join('::');
    const group = hunterGroups.get(key) ?? [];
    group.push(stat);
    hunterGroups.set(key, group);
  }

  for (const [key, group] of hunterGroups) {
    const first = group[0];
    const total = group.reduce((sum, item) => sum + item.total_findings, 0);
    const noisy = group.reduce((sum, item) => sum + item.disproved + item.false_positives + item.intended_behavior, 0);
    const truePositive = group.reduce((sum, item) => sum + item.true_positives, 0);
    const audits = group.reduce((sum, item) => sum + item.audits, 0);
    const protocols = group.reduce((sum, item) => sum + item.protocols, 0);
    if (total >= 6 && audits >= 3 && protocols >= 2 && safeRatio(noisy, total) >= 0.75) {
      lessons.push({
        lesson_id: `routing:${key}`,
        kind: 'routing_hint',
        scope: {
          chain: first.chain,
          protocol_type: first.protocol_type,
          surface_family: first.surface_family,
          evidence_class: first.evidence_class,
          hunter: first.hunter,
        },
        rule_text: `${first.hunter} has been broadly noisy across multiple audits and protocols on ${first.surface_family}/${first.evidence_class} surfaces in ${first.protocol_type}-style targets. Treat this as a generic skepticism hint, not a protocol-specific ban, and only gate harder when the current context matches the same surface/evidence profile.`,
        support_count: noisy,
        contradiction_count: truePositive,
        weight: clampWeight(safeRatio(noisy, total)),
        last_seen_at: new Date().toISOString(),
        sources: [],
      });
    }
  }

  return lessons.sort((a, b) => b.weight - a.weight);
}

function buildHunterStats(records: MemoryFindingRecord[]): HunterMemoryStat[] {
  const groups = new Map<string, HunterMemoryStat & { auditIds: Set<string>; protocolIds: Set<string> }>();
  for (const record of records) {
    const hunter = record.hunter ?? 'unknown';
    const surfaces = record.surface_families.length > 0 ? record.surface_families : ['unknown'];
    const evidences = record.evidence_classes.length > 0 ? record.evidence_classes : ['unknown'];
    for (const surface of surfaces) {
      for (const evidence of evidences) {
        const key = [hunter, record.chain, record.protocol_type, surface, evidence].join('::');
        const stat = groups.get(key) ?? {
          hunter,
          chain: record.chain,
          protocol_type: record.protocol_type,
          surface_family: surface,
          evidence_class: evidence,
          audits: 0,
          protocols: 0,
          total_findings: 0,
          survived: 0,
          disproved: 0,
          excluded: 0,
          scope_mismatch: 0,
          intended_behavior: 0,
          artifact_only: 0,
          validator_issues: 0,
          true_positives: 0,
          false_positives: 0,
          auditIds: new Set<string>(),
          protocolIds: new Set<string>(),
        };
        stat.auditIds.add(record.audit_id);
        stat.protocolIds.add(record.protocol_id);
        stat.total_findings++;
        const outcome = classifyMemoryOutcome(record);
        if (record.falsification_status === 'confirmed' || record.falsification_status === 'needs-context') stat.survived++;
        if (record.falsification_status === 'disproved') stat.disproved++;
        if (record.excluded) stat.excluded++;
        if (outcome === 'scope_mismatch') stat.scope_mismatch++;
        if (outcome === 'intended_behavior') stat.intended_behavior++;
        if (outcome === 'artifact_only') stat.artifact_only++;
        if (isValidatorIssue(record.falsification_status)) stat.validator_issues++;
        if (record.verdict_status && TP_STATUSES.includes(record.verdict_status)) stat.true_positives++;
        if (record.verdict_status === 'false_positive') stat.false_positives++;
        groups.set(key, stat);
      }
    }
  }
  return [...groups.values()].map((stat) => ({
    hunter: stat.hunter,
    chain: stat.chain,
    protocol_type: stat.protocol_type,
    surface_family: stat.surface_family,
    evidence_class: stat.evidence_class,
    audits: stat.auditIds.size,
    protocols: stat.protocolIds.size,
    total_findings: stat.total_findings,
    survived: stat.survived,
    disproved: stat.disproved,
    excluded: stat.excluded,
    scope_mismatch: stat.scope_mismatch,
    intended_behavior: stat.intended_behavior,
    artifact_only: stat.artifact_only,
    validator_issues: stat.validator_issues,
    true_positives: stat.true_positives,
    false_positives: stat.false_positives,
  }));
}

function buildContextStats(records: MemoryFindingRecord[]): ContextMemoryStat[] {
  const groups = new Map<string, ContextMemoryStat & { auditIds: Set<string>; protocolIds: Set<string> }>();
  for (const record of records) {
    const surfaces = record.surface_families.length > 0 ? record.surface_families : ['unknown'];
    const evidences = record.evidence_classes.length > 0 ? record.evidence_classes : ['unknown'];
    for (const surface of surfaces) {
      for (const evidence of evidences) {
        const key = [record.chain, record.protocol_type, surface, evidence].join('::');
        const stat = groups.get(key) ?? {
          chain: record.chain,
          protocol_type: record.protocol_type,
          surface_family: surface,
          evidence_class: evidence,
          audits: 0,
          protocols: 0,
          findings: 0,
          survived: 0,
          disproved: 0,
          excluded: 0,
          scope_mismatch: 0,
          intended_behavior: 0,
          artifact_only: 0,
          validator_issues: 0,
          auditIds: new Set<string>(),
          protocolIds: new Set<string>(),
        };
        stat.auditIds.add(record.audit_id);
        stat.protocolIds.add(record.protocol_id);
        stat.findings++;
        const outcome = classifyMemoryOutcome(record);
        if (record.falsification_status === 'confirmed' || record.falsification_status === 'needs-context') stat.survived++;
        if (record.falsification_status === 'disproved') stat.disproved++;
        if (record.excluded) stat.excluded++;
        if (outcome === 'scope_mismatch') stat.scope_mismatch++;
        if (outcome === 'intended_behavior') stat.intended_behavior++;
        if (outcome === 'artifact_only') stat.artifact_only++;
        if (isValidatorIssue(record.falsification_status)) stat.validator_issues++;
        groups.set(key, stat);
      }
    }
  }

  return [...groups.values()].map((stat) => ({
    chain: stat.chain,
    protocol_type: stat.protocol_type,
    surface_family: stat.surface_family,
    evidence_class: stat.evidence_class,
    audits: stat.auditIds.size,
    protocols: stat.protocolIds.size,
    findings: stat.findings,
    survived: stat.survived,
    disproved: stat.disproved,
    excluded: stat.excluded,
    scope_mismatch: stat.scope_mismatch,
    intended_behavior: stat.intended_behavior,
    artifact_only: stat.artifact_only,
    validator_issues: stat.validator_issues,
  }));
}

function scoreLesson(lesson: MemoryLesson, query: MemoryQuery): number {
  let score = lesson.weight;
  if (query.chain && lesson.scope.chain === query.chain) score += 0.5;
  if (query.protocolId && lesson.scope.protocol_id === query.protocolId) score += 0.9;
  if (query.protocolType && lesson.scope.protocol_type === query.protocolType) score += 0.7;
  if (query.findingType && lesson.scope.finding_type === query.findingType) score += 0.7;
  if (query.rootCauseKey && lesson.sources.some((source) => source.includes(query.rootCauseKey!))) score += 1.2;
  if (query.surfaceFamilies?.some((surface) => lesson.scope.surface_family === surface)) score += 0.6;
  if (query.evidenceClasses?.some((evidence) => lesson.scope.evidence_class === evidence)) score += 0.4;
  if (query.hunterTypes?.some((hunter) => lesson.scope.hunter === hunter)) score += 0.3;
  return score;
}

function scoreFinding(record: MemoryFindingRecord, query: MemoryQuery): number {
  let score = 0;
  if (query.chain && record.chain === query.chain) score += 0.5;
  if (query.protocolId && record.protocol_id === query.protocolId) score += 1.0;
  if (query.protocolType && record.protocol_type === query.protocolType) score += 0.8;
  if (query.findingType && record.type === query.findingType) score += 0.9;
  if (query.rootCauseKey && record.root_cause_key === query.rootCauseKey) score += 1.1;
  if (query.filePath && record.file === query.filePath) score += 0.9;
  if (query.filePath && basename(record.file) === basename(query.filePath)) score += 0.5;
  if (query.functionName && record.description.toLowerCase().includes(query.functionName.toLowerCase())) score += 0.25;
  if (query.surfaceFamilies?.some((surface) => record.surface_families.includes(surface))) score += 0.6;
  if (query.evidenceClasses?.some((evidence) => record.evidence_classes.includes(evidence))) score += 0.4;
  if (query.hunterTypes?.some((hunter) => record.hunter === hunter)) score += 0.2;
  if (record.verdict_status && TP_STATUSES.includes(record.verdict_status)) score += 0.3;
  if (record.falsification_status === 'confirmed') score += 0.2;
  return score;
}

function scoreHunterStat(stat: HunterMemoryStat, query: MemoryQuery): number {
  let score = 0;
  if (query.chain && stat.chain === query.chain) score += 0.4;
  if (query.protocolType && stat.protocol_type === query.protocolType) score += 0.6;
  if (query.surfaceFamilies?.includes(stat.surface_family)) score += 0.6;
  if (query.evidenceClasses?.includes(stat.evidence_class)) score += 0.4;
  if (query.hunterTypes?.includes(stat.hunter)) score += 0.8;
  return score;
}

function severityRank(severity: Severity): number {
  return { info: 0, low: 1, medium: 2, high: 3, critical: 4 }[severity];
}

export function capSeverity(input: Severity, cap?: Severity): Severity {
  if (!cap) return input;
  return severityRank(input) <= severityRank(cap) ? input : cap;
}

export function formatHuntMemoryContext(bundle: MemoryRetrieval): string {
  const parts: string[] = [];

  if (bundle.auditBankCases.exploitPatterns.length > 0) {
    parts.push('<attack_memory priority="high" source="public_casebook">');
    for (const entry of bundle.auditBankCases.exploitPatterns.slice(0, 4)) {
      parts.push(`- [${entry.hunters[0]}] ${entry.title}: ${entry.summary}`);
      if (entry.exploit_shape) parts.push(`  exploit shape: ${entry.exploit_shape}`);
      parts.push(`  prove with: ${entry.validation_hint}`);
      parts.push(`  skepticism: ${entry.skeptical_checks.join(' | ')}`);
    }
    parts.push('</attack_memory>');
  }

  const attackLessons = bundle.lessons.filter(lesson => lesson.kind === 'real_bug_pattern');
  if (attackLessons.length > 0) {
    parts.push('<attack_memory priority="high" source="learned_real_bug_patterns">');
    for (const lesson of attackLessons.slice(0, 5)) {
      parts.push(`- ${lesson.rule_text}`);
    }
    parts.push('</attack_memory>');
  }

  if (bundle.auditBankCases.falsePositiveFilters.length > 0) {
    parts.push('<public_noise_filters>');
    for (const entry of bundle.auditBankCases.falsePositiveFilters.slice(0, 4)) {
      parts.push(`- [${entry.hunters[0]}] ${entry.title}: ${entry.summary}`);
      if (entry.false_positive_shape) parts.push(`  common failure mode: ${entry.false_positive_shape}`);
      parts.push(`  reject unless: ${entry.skeptical_checks.join(' | ')}`);
    }
    parts.push('</public_noise_filters>');
  }

  const otherLessons = bundle.lessons.filter(lesson => lesson.kind !== 'real_bug_pattern');
  if (otherLessons.length > 0) {
    parts.push('<lessons>');
    for (const lesson of otherLessons.slice(0, 5)) {
      parts.push(`- [${lesson.kind}] ${lesson.rule_text}`);
    }
    parts.push('</lessons>');
  }

  if (bundle.findings.length > 0) {
    parts.push('<similar_findings>');
    for (const finding of bundle.findings.slice(0, 4)) {
      const status = finding.verdict_status ?? finding.falsification_status ?? 'unknown';
      parts.push(`- ${finding.type} on ${finding.protocol_id}/${finding.file} -> ${status}`);
    }
    parts.push('</similar_findings>');
  }

  if (bundle.hunterStats.length > 0) {
    parts.push('<hunter_biases>');
    for (const stat of bundle.hunterStats.slice(0, 4)) {
      parts.push(`- ${stat.hunter} on ${stat.surface_family}/${stat.evidence_class}: ${stat.total_findings} findings, ${stat.true_positives} TPs, ${stat.false_positives + stat.disproved} disproved/FP, ${stat.scope_mismatch + stat.artifact_only} scope-or-evidence mismatches, ${stat.validator_issues} validator issues`);
    }
    parts.push('</hunter_biases>');
  }

  return parts.join('\n');
}

export function formatValidationMemoryContext(bundle: MemoryRetrieval): string {
  const parts: string[] = [];

  if (bundle.auditBankCases.falsePositiveFilters.length > 0) {
    parts.push('<public_noise_filters>');
    for (const entry of bundle.auditBankCases.falsePositiveFilters.slice(0, 4)) {
      parts.push(`- ${entry.title}: ${entry.summary}`);
      if (entry.false_positive_shape) parts.push(`  common failure mode: ${entry.false_positive_shape}`);
      parts.push(`  reject unless: ${entry.skeptical_checks.join(' | ')}`);
    }
    parts.push('</public_noise_filters>');
  }

  if (bundle.auditBankCases.exploitPatterns.length > 0) {
    parts.push('<public_casebook>');
    for (const entry of bundle.auditBankCases.exploitPatterns.slice(0, 3)) {
      parts.push(`- ${entry.title}: ${entry.root_cause_family}`);
      if (entry.exploit_shape) parts.push(`  exploit shape: ${entry.exploit_shape}`);
      parts.push(`  prove with: ${entry.validation_hint}`);
      parts.push(`  checks: ${entry.skeptical_checks.join(' | ')}`);
    }
    parts.push('</public_casebook>');
  }

  if (bundle.lessons.length > 0) {
    parts.push('<validation_lessons>');
    for (const lesson of bundle.lessons.slice(0, 4)) {
      parts.push(`- ${lesson.rule_text}`);
    }
    parts.push('</validation_lessons>');
  }

  if (bundle.findings.length > 0) {
    parts.push('<similar_prior_findings>');
    for (const finding of bundle.findings.slice(0, 3)) {
      const status = finding.verdict_status ?? finding.falsification_status ?? 'unknown';
      parts.push(`- ${finding.type} @ ${finding.file} -> ${status}; rootCause=${finding.root_cause_key ?? 'none'}`);
    }
    parts.push('</similar_prior_findings>');
  }

  return parts.join('\n');
}

export class MemoryStore {
  private dir = memoryDir();

  constructor(
    private readonly enabled = true,
    private readonly includeBundledContext = true,
  ) {}

  private emptySnapshot(): MemorySnapshot {
    return { findings: [], lessons: [], hunterStats: [], contextStats: [] };
  }

  private cleanRoomRetrieval(
    query: MemoryQuery,
    limits: { exploit?: number; filters?: number } = {},
  ): MemoryRetrieval {
    return {
      lessons: [],
      findings: [],
      hunterStats: [],
      // The bundled public casebook is static product knowledge, not
      // target-specific history. Preserve it in clean-room mode while
      // excluding prior reports, verdicts, and learned routing.
      auditBankCases: this.includeBundledContext
        ? retrieveAuditBankCases(query, limits)
        : { exploitPatterns: [], falsePositiveFilters: [] },
    };
  }

  private findingsPath(): string { return join(this.dir, 'findings.ndjson'); }
  private lessonsPath(): string { return join(this.dir, 'lessons.ndjson'); }
  private hunterStatsPath(): string { return join(this.dir, 'hunter-stats.json'); }
  private contextStatsPath(): string { return join(this.dir, 'context-stats.json'); }

  async syncFromReports(verdictStore?: VerdictStore): Promise<MemorySnapshot> {
    if (!this.enabled) return this.emptySnapshot();
    await mkdir(this.dir, { recursive: true });

    const verdictEntries = verdictStore ? await verdictStore.getVerdicts() : [];
    const verdicts = new Map<string, Verdict>();
    for (const verdict of verdictEntries) {
      verdicts.set(verdictMapKey(verdict.audit_id, verdict.finding_id), verdict);
    }

    const findings: MemoryFindingRecord[] = [];
    for (const jsonPath of await listKnownReportJsonPaths()) {
      try {
        const report = JSON.parse(await readFile(jsonPath, 'utf-8')) as Record<string, unknown>;
        if (!Array.isArray(report.findings)) continue;
        for (const finding of report.findings) {
          if (!finding || typeof finding !== 'object') continue;
          const normalized = normalizeFindingRecord(report, finding as Record<string, unknown>, verdicts);
          if (normalized) findings.push(normalized);
        }
      } catch {
        continue;
      }
    }

    const deduped = new Map<string, MemoryFindingRecord>();
    for (const record of findings) deduped.set(record.record_id, record);
    const normalizedFindings = [...deduped.values()].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
    const hunterStats = buildHunterStats(normalizedFindings);
    const contextStats = buildContextStats(normalizedFindings);
    const extractedLessons = extractLessons(normalizedFindings, hunterStats);
    const manualLessons = await parseLearningsLessons();
    const lessons = [...extractedLessons, ...manualLessons].sort((a, b) => b.weight - a.weight);

    await writeFileAtomically(this.findingsPath(), toNdjson(normalizedFindings));
    await writeFileAtomically(this.lessonsPath(), toNdjson(lessons));
    await writeFileAtomically(this.hunterStatsPath(), JSON.stringify(hunterStats, null, 2));
    await writeFileAtomically(this.contextStatsPath(), JSON.stringify(contextStats, null, 2));
    await new AttackMemoryStore().sync();

    return {
      findings: normalizedFindings,
      lessons,
      hunterStats,
      contextStats,
    };
  }

  private async loadSnapshot(): Promise<MemorySnapshot> {
    if (!this.enabled) return this.emptySnapshot();
    await mkdir(this.dir, { recursive: true });
    const findings = existsSync(this.findingsPath())
      ? readNdjsonLines<MemoryFindingRecord>(await readFile(this.findingsPath(), 'utf-8'))
      : [];
    const lessons = existsSync(this.lessonsPath())
      ? readNdjsonLines<MemoryLesson>(await readFile(this.lessonsPath(), 'utf-8'))
      : [];
    const hunterStats = existsSync(this.hunterStatsPath())
      ? JSON.parse(await readFile(this.hunterStatsPath(), 'utf-8')) as HunterMemoryStat[]
      : [];
    const contextStats = existsSync(this.contextStatsPath())
      ? JSON.parse(await readFile(this.contextStatsPath(), 'utf-8')) as ContextMemoryStat[]
      : [];
    return { findings, lessons, hunterStats, contextStats };
  }

  /**
   * Return every memory finding record whose `target` matches the given
   * audit target. Used by the relational map's memory-seed builder to
   * lift PageRank seeds at locations the previous audit produced findings
   * (confirmed → boost) or rejected (false_positive / disproved → suppress).
   * Returns an empty list if the snapshot file doesn't exist yet.
   */
  async findingsForTarget(target: string): Promise<MemoryFindingRecord[]> {
    const snapshot = await this.loadSnapshot();
    return snapshot.findings.filter((f) => f.target === target);
  }

  async retrieveForHunt(query: MemoryQuery): Promise<MemoryRetrieval> {
    if (!this.enabled) return this.cleanRoomRetrieval(query);
    const snapshot = await this.loadSnapshot();
    const auditBankCases = retrieveAuditBankCases(query, {}, {
      hunterStats: snapshot.hunterStats,
      contextStats: snapshot.contextStats,
    });
    const lessons = snapshot.lessons
      .map((lesson) => ({ lesson, score: scoreLesson(lesson, query) }))
      .filter((entry) => entry.score > 0.7)
      .sort((a, b) => b.score - a.score)
      .slice(0, 6)
      .map((entry) => entry.lesson);

    // Top-K relevance-scored findings. No hard-exclude (per 2026-06-02
    // design review): disproved / false-positive / failed-validation
    // findings flow through as NEGATIVE-SIGNAL evidence and the
    // formatter shows the status to differentiate them. Cap at top-K
    // (default 70 from ARGUS_MEMORY_TOP_K).
    const scoredFindings = topKByRelevance(
      snapshot.findings,
      {
        protocolId: query.protocolId,
        protocolType: query.protocolType,
        surfaceFamilies: query.surfaceFamilies ?? [],
        invariantTargetTypes: query.findingType ? [query.findingType] : [],
        invariantTargetDescriptions: [
          query.functionName ?? '',
          query.rootCauseKey ?? '',
        ].filter((s) => s.length > 0),
      },
    );
    const findings = scoredFindings
      // Keep a small floor so utterly-unrelated memories don't get pulled in
      // when the K window has slack. With weights summing to 1.0 and
      // severity-quality at 0.15 always contributing, a memory with zero
      // protocol/type/surface/attack-class/keyword overlap caps at
      // ~0.15 * severityTier <= 0.15. Anything below 0.08 has
      // essentially zero overlap signal.
      .filter((s) => s.score >= 0.08)
      .map((s) => s.record);
    const hunterStats = snapshot.hunterStats
      .map((stat) => ({ stat, score: scoreHunterStat(stat, query) }))
      .filter((entry) => entry.score > 0.8)
      .sort((a, b) => b.score - a.score)
      .slice(0, 6)
      .map((entry) => entry.stat);
    return { lessons, findings, hunterStats, auditBankCases };
  }

  async retrieveForFalsification(query: MemoryQuery): Promise<MemoryRetrieval> {
    if (!this.enabled) return this.cleanRoomRetrieval(query, { exploit: 3, filters: 4 });
    const snapshot = await this.loadSnapshot();
    const auditBankCases = retrieveAuditBankCases(query, { exploit: 3, filters: 4 }, {
      hunterStats: snapshot.hunterStats,
      contextStats: snapshot.contextStats,
    });
    const lessons = snapshot.lessons
      .filter((lesson) => lesson.kind !== 'routing_hint')
      .map((lesson) => ({ lesson, score: scoreLesson(lesson, query) }))
      .filter((entry) => entry.score > 0.8)
      .sort((a, b) => b.score - a.score)
      .slice(0, 5)
      .map((entry) => entry.lesson);
    const findings = snapshot.findings
      .filter((finding) => {
        const status = finding.verdict_status ?? finding.falsification_status;
        return status !== 'failed-validation' && !isValidatorIssue(status);
      })
      .map((finding) => ({ finding, score: scoreFinding(finding, query) }))
      .filter((entry) => entry.score > 1.1)
      .sort((a, b) => b.score - a.score || b.finding.timestamp.localeCompare(a.finding.timestamp))
      .slice(0, 4)
      .map((entry) => entry.finding);
    return { lessons, findings, hunterStats: [], auditBankCases };
  }

  async derivePolicy(query: MemoryQuery): Promise<MemoryPolicyAdjustment> {
    if (!this.enabled) {
      return {
        policy: {
          suppressedHunters: [],
          boostedHunters: [],
          cappedHunters: [],
          disabledMetaHunters: [],
          hunterSeverityCaps: {},
        },
        reasons: [],
      };
    }
    const snapshot = await this.loadSnapshot();
    const candidateRecords = snapshot.findings.filter((record) =>
      (!query.chain || record.chain === query.chain) &&
      (!query.protocolType || record.protocol_type === query.protocolType) &&
      (!query.surfaceFamilies || query.surfaceFamilies.some((surface) => record.surface_families.includes(surface))) &&
      (!query.evidenceClasses || query.evidenceClasses.some((evidence) => record.evidence_classes.includes(evidence))),
    );
    const candidateStats = snapshot.hunterStats
      .filter((stat) => scoreHunterStat(stat, query) > 0.8);
    const policy: MemoryPolicy = {
      suppressedHunters: [],
      boostedHunters: [],
      cappedHunters: [],
      disabledMetaHunters: [],
      hunterSeverityCaps: {},
    };
    const reasons: string[] = [];
    const implementationBearing = query.evidenceClasses?.includes('implementation') ?? false;

    const rootCauseGroups = new Map<string, MemoryFindingRecord[]>();
    for (const record of candidateRecords) {
      const key = [
        record.chain,
        record.protocol_type,
        record.surface_families[0] ?? 'unknown',
        record.evidence_classes[0] ?? 'unknown',
        normalizedRootCause(record),
      ].join('::');
      const group = rootCauseGroups.get(key) ?? [];
      group.push(record);
      rootCauseGroups.set(key, group);
    }

    let repeatedRootCauseFalsePositives = 0;
    let repeatedRootCauseApplicabilityMismatches = 0;
    for (const group of rootCauseGroups.values()) {
      if (group.length < 2) continue;
      const falsePositives = group.filter((record) => classifyMemoryOutcome(record) === 'false_positive').length;
      const applicability = group.filter((record) => {
        const outcome = classifyMemoryOutcome(record);
        return outcome === 'scope_mismatch' || outcome === 'artifact_only' || outcome === 'intended_behavior';
      }).length;
      const tps = group.filter((record) => classifyMemoryOutcome(record) === 'true_positive').length;
      if (falsePositives >= 2 && tps === 0) repeatedRootCauseFalsePositives++;
      if (applicability >= 2 && tps === 0) repeatedRootCauseApplicabilityMismatches++;
    }

    const byHunter = new Map<string, {
      total: number;
      hardNoise: number;
      applicabilityNoise: number;
      truePositives: number;
      falsePositives: number;
      audits: Set<number>;
      protocols: Set<number>;
      surfaces: Set<string>;
      evidences: Set<string>;
    }>();

    for (const stat of candidateStats) {
      const aggregate = byHunter.get(stat.hunter) ?? {
        total: 0,
        hardNoise: 0,
        applicabilityNoise: 0,
        truePositives: 0,
        falsePositives: 0,
        audits: new Set<number>(),
        protocols: new Set<number>(),
        surfaces: new Set<string>(),
        evidences: new Set<string>(),
      };
      aggregate.total += stat.total_findings;
      aggregate.hardNoise += stat.disproved + stat.false_positives;
      aggregate.applicabilityNoise += stat.scope_mismatch + stat.artifact_only + stat.intended_behavior;
      aggregate.truePositives += stat.true_positives;
      aggregate.falsePositives += stat.false_positives;
      aggregate.audits.add(stat.audits);
      aggregate.protocols.add(stat.protocols);
      aggregate.surfaces.add(stat.surface_family);
      aggregate.evidences.add(stat.evidence_class);
      byHunter.set(stat.hunter, aggregate);
    }

    for (const [hunter, aggregate] of byHunter) {
      const hardNoiseRatio = safeRatio(aggregate.hardNoise, aggregate.total);
      const applicabilityRatio = safeRatio(aggregate.applicabilityNoise, aggregate.total);
      const tpRatio = safeRatio(aggregate.truePositives, aggregate.total);
      const protocolBreadth = Math.max(...aggregate.protocols, 0);
      const auditBreadth = Math.max(...aggregate.audits, 0);
      const evidenceSummary = [...aggregate.evidences].join('/');
      const surfaceSummary = [...aggregate.surfaces].join('/');

      if (
        !implementationBearing &&
        aggregate.total >= 8 &&
        auditBreadth >= 4 &&
        protocolBreadth >= 2 &&
        hardNoiseRatio >= 0.9 &&
        aggregate.truePositives === 0
      ) {
        if (!policy.suppressedHunters!.includes(hunter)) policy.suppressedHunters!.push(hunter);
        if (!policy.cappedHunters!.includes(hunter)) policy.cappedHunters!.push(hunter);
        policy.hunterSeverityCaps![hunter] = 'low';
        reasons.push(`Suppress ${hunter}: broadly noisy across ${protocolBreadth} protocols / ${auditBreadth} audits on ${surfaceSummary} with ${evidenceSummary} evidence.`);
        continue;
      }

      if (
        aggregate.total >= 5 &&
        auditBreadth >= 3 &&
        (
          (hardNoiseRatio >= 0.7 && aggregate.truePositives === 0) ||
          applicabilityRatio >= 0.75
        )
      ) {
        if (!policy.cappedHunters!.includes(hunter)) policy.cappedHunters!.push(hunter);
        policy.hunterSeverityCaps![hunter] = implementationBearing ? 'medium' : 'low';
        reasons.push(
          applicabilityRatio >= 0.75
            ? `Cap ${hunter}: this context is often not applicable on ${surfaceSummary} with ${evidenceSummary} evidence; treat it as a routing mismatch, not generic hunter failure.`
            : `Cap ${hunter}: repeated false-positive history across ${auditBreadth} audits on ${surfaceSummary} with ${evidenceSummary} evidence.`
        );
      }

      if (
        aggregate.total >= 3 &&
        auditBreadth >= 2 &&
        protocolBreadth >= 2 &&
        (aggregate.truePositives >= 1 || tpRatio >= 0.34)
      ) {
        if (!policy.boostedHunters!.includes(hunter)) policy.boostedHunters!.push(hunter);
        reasons.push(`Boost ${hunter}: productive across ${protocolBreadth} protocols / ${auditBreadth} audits on ${surfaceSummary} with ${evidenceSummary} evidence.`);
      }
    }

    const contextStats = snapshot.contextStats.filter((stat) =>
      (!query.chain || stat.chain === query.chain) &&
      (!query.protocolType || stat.protocol_type === query.protocolType) &&
      (!query.surfaceFamilies || query.surfaceFamilies.includes(stat.surface_family)) &&
      (!query.evidenceClasses || query.evidenceClasses.includes(stat.evidence_class)),
    );
    const totalContextFindings = contextStats.reduce((sum, stat) => sum + stat.findings, 0);
    const totalContextNoisy = contextStats.reduce((sum, stat) => sum + stat.disproved + stat.excluded + stat.validator_issues, 0);
    const totalContextProtocols = Math.max(...contextStats.map((stat) => stat.protocols), 0);
    const totalContextAudits = Math.max(...contextStats.map((stat) => stat.audits), 0);
    if (
      !implementationBearing &&
      totalContextFindings >= 8 &&
      totalContextProtocols >= 2 &&
      totalContextAudits >= 4 &&
      safeRatio(totalContextNoisy, totalContextFindings) >= 0.75
    ) {
      // chain-hunter is the V2 graph-driven replacement for path-hunter; the
      // legacy 'path-hunter' string is still accepted by resolveHunters but
      // routed to the chain-hunter prompt. Include both so the disable
      // policy works regardless of which name the caller used.
      policy.disabledMetaHunters = ['adversarial', 'path-hunter', 'chain-hunter'];
      reasons.push('Disable meta-hunters: non-implementation contexts with similar cross-protocol history have mostly produced noise in memory.');
    }

    if (repeatedRootCauseFalsePositives > 0) {
      reasons.push(`Root-cause memory: ${repeatedRootCauseFalsePositives} repeated false-positive root-cause cluster(s) matched this surface/evidence context.`);
    }
    if (repeatedRootCauseApplicabilityMismatches > 0) {
      reasons.push(`Root-cause memory: ${repeatedRootCauseApplicabilityMismatches} repeated scope/evidence mismatch cluster(s) matched this context; prefer skepticism over blanket hunter suppression.`);
    }

    return { policy, reasons };
  }
}

/** Narrow post-run capability: deliberately exposes no retrieval or policy API. */
export interface PostRunMemoryWriter {
  syncFromReports(verdictStore?: VerdictStore): Promise<MemorySnapshot>;
}

export function createPostRunMemoryWriter(enabled: boolean): PostRunMemoryWriter {
  const store = new MemoryStore(enabled, false);
  return Object.freeze({
    syncFromReports: (verdictStore?: VerdictStore) => store.syncFromReports(verdictStore),
  });
}
