import { mkdir, readdir, readFile } from 'fs/promises';
import { existsSync } from 'fs';
import { basename, join } from 'path';

import type { ChainType } from '../types/index.js';
import { listKnownReportJsonPaths } from '../report/registry.js';
import { manualRunDir, memoryDir } from '../runtime/paths.js';
import { writeFileAtomically } from '../utils/atomic-file.js';

function normalizeIdentifier(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'unknown';
}

function normalizeTarget(target: string): string {
  return normalizeIdentifier(basename(target || 'unknown'));
}

function truncate(value: string, max = 700): string {
  const text = value.trim().replace(/\s+/g, ' ');
  return text.length <= max ? text : `${text.slice(0, max - 3)}...`;
}

function esc(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function toArray(value: unknown): string[] {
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

function extractConcepts(...parts: Array<string | undefined>): string[] {
  const blob = parts.filter(Boolean).join(' ').toLowerCase();
  const concepts = new Set<string>();
  const addIf = (pattern: RegExp, concept: string): void => {
    if (pattern.test(blob)) concepts.add(concept);
  };
  addIf(/\b(total|accounting|recorded|book|ledger)\b.*\b(balance|amount|funds)\b|\bbalance\b.*\b(total|available|free|held|usable)\b/, 'usable-balance');
  addIf(/\b(held|hold|reserved|locked|available|free)\b/, 'held-vs-free');
  addIf(/\b(spot|perp|supplied|vault|class|domain)\b/, 'cross-domain-class');
  addIf(/\b(bridge|cross-chain|l1|l2|message|async|queue|delivery|settlement|precompile)\b/, 'async-bridge');
  addIf(/\b(debit|decrement|burn|settle|mark).*before|\bbefore\b.*\b(delivery|final|success|settle)\b/, 'debit-before-finality');
  addIf(/\b(oracle|rate|quote|preview|slippage|twap|price)\b/, 'quote-oracle');
  addIf(/\b(caller|msg\.sender|context|block|timestamp|block-sensitive)\b/, 'context-drift');
  addIf(/\b(factory|hook|callback|poolmanager|pool manager|provenance)\b/, 'factory-hook');
  addIf(/\b(donation|stranded|idle|unsolicited|dust)\b/, 'donation-stranded');
  addIf(/\b(multi-user|shared|global|pooled|escrow|claim|request|fifo|priority)\b/, 'shared-accounting');
  addIf(/\b(rounding|precision|decimal|cycle|imbalance|fee)\b/, 'precision-boundary');
  addIf(/\b(admin|governor|emergency|raw action|owner|operator|trusted)\b/, 'trusted-role-boundary');
  addIf(/\b(duplicate|known|overlap|v12|prior report|already reported)\b/, 'duplicate-risk');
  addIf(/\b(fuzz|invariant|property|ghost)\b/, 'fuzz-invariant');
  return [...concepts];
}

function inferProbeType(text: string): ProbeType | undefined {
  const blob = text.toLowerCase();
  if (/\blive|testnet|mainnet|runtime|funded|external\b/.test(blob)) return 'live-runtime';
  if (/\bfork\b/.test(blob)) return 'fork';
  if (/\binvariant|ghost\b/.test(blob)) return 'invariant';
  if (/\bfuzz|boundary|random\b/.test(blob)) return 'fuzz';
  if (/\bunit|test\b/.test(blob)) return 'unit';
  if (/\bmanual|inspect|review\b/.test(blob)) return 'manual';
  return undefined;
}

export type ProbeType = 'unit' | 'fuzz' | 'invariant' | 'fork' | 'live-runtime' | 'manual' | 'static';

export interface AttackPattern {
  pattern_id: string;
  title: string;
  root_cause_shape: string;
  concepts: string[];
  surfaces: string[];
  chains: string[];
  required_conditions: string[];
  failure_invariant: string;
  example_probes: string[];
  severity_notes: string;
  sources: string[];
  weight: number;
  last_seen_at: string;
}

export interface ProbeRecipe {
  recipe_id: string;
  pattern_id?: string;
  concepts: string[];
  goal: string;
  setup: string;
  actions: string[];
  assertions: string[];
  fuzz_dimensions: string[];
  live_runtime_required: boolean;
  strengthens_if: string;
  falsifies_if: string;
  sources: string[];
  weight: number;
  last_seen_at: string;
}

export interface CandidateLedgerEntry {
  candidate_id: string;
  target: string;
  protocol_id: string;
  audit_ids: string[];
  type: string;
  status: string;
  severity_guess?: string;
  file: string;
  function?: string;
  concepts: string[];
  hypothesis: string;
  root_cause?: string;
  invariant?: string;
  actor?: string;
  controlled_variables: string[];
  evidence: string;
  poc_status: string;
  fuzz_status: string;
  runtime_status: string;
  severity_risk?: string;
  duplicate_risk?: string;
  next_probe: string;
  blocker?: string;
  falsification_condition?: string;
  sources: string[];
  history: Array<{ audit_id: string; status: string; timestamp: string }>;
  last_seen_at: string;
}

export interface FalsificationRecord {
  falsification_id: string;
  target: string;
  protocol_id: string;
  candidate_or_finding_id: string;
  type: string;
  file: string;
  function?: string;
  concepts: string[];
  reason: string;
  invariant_that_held: string;
  assumptions_checked: string[];
  remaining_untested: string;
  mutation_guidance: string;
  sources: string[];
  last_seen_at: string;
}

export interface RuntimeAssumption {
  runtime_id: string;
  target: string;
  system: string;
  assumption: string;
  concepts: string[];
  local_evidence: string;
  live_probe_required: string;
  required_assets: string[];
  strengthens_if: string;
  falsifies_if: string;
  status: 'needs-live-validation' | 'validated' | 'falsified' | 'unknown';
  sources: string[];
  last_seen_at: string;
}

export interface SeverityRule {
  rule_id: string;
  platform: string;
  impact_class: string;
  concepts: string[];
  severity_floor?: string;
  severity_cap?: string;
  must_have: string[];
  downgrade_if: string[];
  sources: string[];
  weight: number;
  last_seen_at: string;
}

export interface StillSmellsEntry {
  smell_id: string;
  target: string;
  protocol_id: string;
  surface: string;
  concepts: string[];
  hypothesis: string;
  why_it_still_smells: string;
  last_probe: string;
  next_probe: string;
  status: string;
  priority: number;
  sources: string[];
  last_seen_at: string;
}

export interface DuplicateRisk {
  risk_id: string;
  target_or_family: string;
  concepts: string[];
  known_report: string;
  overlap_shape: string;
  distinguishing_requirement: string;
  status: string;
  sources: string[];
  last_seen_at: string;
}

export interface AttackBlackboard {
  target: string;
  last_audit_ids: string[];
  survivors: string[];
  still_smells: string[];
  falsified: string[];
  runtime_dependencies: string[];
  severity_risks: string[];
  duplicate_risks: string[];
  next_run_focus: string[];
  updated_at: string;
}

export interface AttackMemorySnapshot {
  attackPatterns: AttackPattern[];
  probeRecipes: ProbeRecipe[];
  candidateLedger: CandidateLedgerEntry[];
  falsifications: FalsificationRecord[];
  runtimeAssumptions: RuntimeAssumption[];
  severityRules: SeverityRule[];
  stillSmells: StillSmellsEntry[];
  duplicateRisks: DuplicateRisk[];
}

export interface AttackMemoryQuery {
  target?: string;
  protocolId?: string;
  protocolType?: string;
  chain?: ChainType | string;
  surfaceFamilies?: string[];
  evidenceClasses?: string[];
  hunterTypes?: string[];
  concepts?: string[];
  text?: string;
}

export interface AttackMemoryRetrieval {
  attackPatterns: AttackPattern[];
  probeRecipes: ProbeRecipe[];
  candidateLedger: CandidateLedgerEntry[];
  falsifications: FalsificationRecord[];
  runtimeAssumptions: RuntimeAssumption[];
  severityRules: SeverityRule[];
  stillSmells: StillSmellsEntry[];
  duplicateRisks: DuplicateRisk[];
  blackboard?: AttackBlackboard;
}

interface ReportCandidateLike {
  id?: string;
  type?: string;
  status?: string;
  severityGuess?: string;
  file?: string;
  function?: string;
  hypothesis?: string;
  evidence?: string;
  nextProbe?: string;
  blocker?: string;
  rootCause?: string;
  invariant?: string;
  actor?: string;
  controlledVariables?: string[];
  impactAsset?: string;
  falsificationCondition?: string;
  probeType?: ProbeType;
  runtimeDependency?: string;
  severityRationale?: string;
  duplicateRisk?: string;
  location?: { file?: string; function?: string };
}

function candidateFromReport(report: Record<string, unknown>, raw: ReportCandidateLike, source: string): CandidateLedgerEntry | null {
  const auditId = typeof report.audit_id === 'string' ? report.audit_id : '';
  const target = typeof report.target === 'string' ? report.target : '';
  const timestamp = typeof report.timestamp === 'string' ? report.timestamp : new Date(0).toISOString();
  const file = raw.file ?? raw.location?.file ?? '';
  const hypothesis = raw.hypothesis ?? '';
  if (!auditId || !target || !hypothesis) return null;
  const type = raw.type ?? 'candidate';
  const status = raw.status ?? 'unproven';
  const text = [type, hypothesis, raw.evidence, raw.nextProbe, raw.rootCause, raw.invariant, raw.runtimeDependency].join(' ');
  const concepts = extractConcepts(text);
  const idBase = normalizeIdentifier(`${normalizeTarget(target)}-${type}-${file}-${hypothesis.slice(0, 120)}`);
  const probeType = raw.probeType ?? inferProbeType(raw.nextProbe ?? '');
  const runtimeStatus =
    raw.runtimeDependency || probeType === 'live-runtime' || /live|runtime|testnet|mainnet|precompile|bridge/i.test([raw.nextProbe, raw.blocker, raw.evidence].join(' '))
      ? 'needs-live-validation'
      : 'not-required';
  return {
    candidate_id: idBase,
    target,
    protocol_id: normalizeTarget(target),
    audit_ids: [auditId],
    type,
    status,
    severity_guess: raw.severityGuess,
    file,
    function: raw.function ?? raw.location?.function,
    concepts,
    hypothesis,
    root_cause: raw.rootCause,
    invariant: raw.invariant,
    actor: raw.actor,
    controlled_variables: toArray(raw.controlledVariables),
    evidence: raw.evidence ?? '',
    poc_status: status === 'needs-poc' ? 'needed' : status === 'falsified' ? 'falsified' : 'unknown',
    fuzz_status: /\bfuzz|invariant\b/i.test([raw.nextProbe, raw.evidence].join(' ')) ? 'needed-or-partial' : 'unknown',
    runtime_status: runtimeStatus,
    severity_risk: raw.severityRationale ?? raw.impactAsset,
    duplicate_risk: raw.duplicateRisk,
    next_probe: raw.nextProbe ?? '',
    blocker: raw.blocker,
    falsification_condition: raw.falsificationCondition,
    sources: [source],
    history: [{ audit_id: auditId, status, timestamp }],
    last_seen_at: timestamp,
  };
}

function falsificationFromFinding(report: Record<string, unknown>, raw: Record<string, unknown>, source: string): FalsificationRecord | null {
  const auditId = typeof report.audit_id === 'string' ? report.audit_id : '';
  const target = typeof report.target === 'string' ? report.target : '';
  const timestamp = typeof report.timestamp === 'string' ? report.timestamp : new Date(0).toISOString();
  const falsification = raw.falsification && typeof raw.falsification === 'object' ? raw.falsification as Record<string, unknown> : null;
  const status = typeof falsification?.status === 'string' ? falsification.status : '';
  if (status !== 'disproved') return null;
  const attempts = Array.isArray(falsification?.attempts) ? falsification!.attempts as Record<string, unknown>[] : [];
  const reason = attempts
    .filter((attempt) => attempt.result === 'disproved')
    .map((attempt) => String(attempt.description ?? ''))
    .filter(Boolean)
    .join('; ') || String(raw.exclusionReason ?? 'disproved');
  const type = String(raw.type ?? 'finding');
  const file = String(raw.file ?? '');
  const functionName = typeof raw.function === 'string' ? raw.function : undefined;
  const description = String(raw.description ?? raw.brokenAssumption ?? '');
  const concepts = extractConcepts(type, file, description, reason);
  return {
    falsification_id: normalizeIdentifier(`${normalizeTarget(target)}-${auditId}-${String(raw.id ?? '')}-falsified`),
    target,
    protocol_id: normalizeTarget(target),
    candidate_or_finding_id: String(raw.id ?? ''),
    type,
    file,
    function: functionName,
    concepts,
    reason,
    invariant_that_held: truncate(reason || description, 360),
    assumptions_checked: attempts.map((attempt) => String(attempt.method ?? '')).filter(Boolean),
    remaining_untested: 'Not specified by validator; mutate the root-cause shape before reusing this path.',
    mutation_guidance: 'Do not suppress nearby variants blindly. Challenge the exact assumption that falsified this path or move to a different state transition/caller/runtime condition.',
    sources: [source],
    last_seen_at: timestamp,
  };
}

function smellFromCandidate(candidate: CandidateLedgerEntry): StillSmellsEntry | null {
  if (candidate.status === 'falsified') return null;
  if (candidate.status === 'likely-qa' && !/stronger|impact|principal|runtime|poc/i.test(candidate.next_probe + candidate.blocker)) return null;
  return {
    smell_id: `smell:${candidate.candidate_id}`,
    target: candidate.target,
    protocol_id: candidate.protocol_id,
    surface: candidate.file,
    concepts: candidate.concepts,
    hypothesis: candidate.hypothesis,
    why_it_still_smells: candidate.blocker || candidate.evidence || 'Candidate preserved without full validation.',
    last_probe: candidate.evidence,
    next_probe: candidate.next_probe,
    status: candidate.status,
    priority: candidate.runtime_status === 'needs-live-validation' ? 0.9 : candidate.severity_guess === 'high' ? 0.85 : 0.65,
    sources: candidate.sources,
    last_seen_at: candidate.last_seen_at,
  };
}

function runtimeFromCandidate(candidate: CandidateLedgerEntry): RuntimeAssumption | null {
  if (candidate.runtime_status !== 'needs-live-validation') return null;
  return {
    runtime_id: `runtime:${candidate.candidate_id}`,
    target: candidate.target,
    system: candidate.blocker?.match(/hyper|bridge|oracle|precompile|testnet|mainnet/i)?.[0] ?? 'external-runtime',
    assumption: candidate.runtime_status,
    concepts: candidate.concepts,
    local_evidence: candidate.evidence,
    live_probe_required: candidate.next_probe,
    required_assets: /fund|wallet|hype|gas|usdc|token/i.test(candidate.next_probe + candidate.blocker)
      ? ['funded account or runtime-specific assets']
      : [],
    strengthens_if: candidate.falsification_condition
      ? `Any result opposite the falsification condition: ${candidate.falsification_condition}`
      : 'Live runtime reproduces the simulator/local state transition.',
    falsifies_if: candidate.falsification_condition ?? 'Live runtime rejects the assumed state transition or proves the normal path succeeds.',
    status: 'needs-live-validation',
    sources: candidate.sources,
    last_seen_at: candidate.last_seen_at,
  };
}

function duplicateFromCandidate(candidate: CandidateLedgerEntry): DuplicateRisk | null {
  if (!candidate.duplicate_risk && !/duplicate|known|overlap|v12|already reported/i.test(candidate.blocker ?? '')) return null;
  return {
    risk_id: `duplicate:${candidate.candidate_id}`,
    target_or_family: candidate.protocol_id,
    concepts: candidate.concepts,
    known_report: candidate.duplicate_risk ?? candidate.blocker ?? 'known-report overlap risk',
    overlap_shape: candidate.root_cause ?? candidate.hypothesis,
    distinguishing_requirement: 'Show a distinct root cause, code path, impacted asset, or exploit condition before submission.',
    status: 'needs-distinction',
    sources: candidate.sources,
    last_seen_at: candidate.last_seen_at,
  };
}

function manualSections(content: string): Array<{ heading: string; body: string }> {
  const sections: Array<{ heading: string; body: string }> = [];
  const matches = [...content.matchAll(/^#{1,4}\s+(.+)$/gm)];
  for (let i = 0; i < matches.length; i++) {
    const match = matches[i];
    const next = matches[i + 1];
    const start = (match.index ?? 0) + match[0].length;
    const end = next?.index ?? content.length;
    sections.push({ heading: match[1].trim(), body: content.slice(start, end).trim() });
  }
  return sections;
}

function extractManualTarget(path: string, content: string): string {
  const targetMatch = content.match(/^Target:\s*`?([^`\n]+)`?/im);
  if (targetMatch?.[1]) return targetMatch[1].trim();
  const targetProxyMatch = content.match(/^Target proxy:\s*`?([^`\n]+)`?/im);
  if (targetProxyMatch?.[1]) return targetProxyMatch[1].trim();
  return `manual-run/${basename(path)}`;
}

function harvestManualFile(path: string, content: string): Partial<AttackMemorySnapshot> {
  const sections = manualSections(content);
  const source = `manual-run/${basename(path)}`;
  const target = extractManualTarget(path, content);
  const protocolId = normalizeTarget(target);
  const candidates: CandidateLedgerEntry[] = [];
  const falsifications: FalsificationRecord[] = [];
  const patterns: AttackPattern[] = [];
  const recipes: ProbeRecipe[] = [];
  const severityRules: SeverityRule[] = [];
  const duplicateRisks: DuplicateRisk[] = [];
  const now = new Date().toISOString();

  for (const section of sections) {
    const heading = section.heading;
    const body = section.body;
    const blob = `${heading}\n${body}`;
    const concepts = extractConcepts(blob);
    const headingNorm = heading.toLowerCase();

    if (/(candidate|smell|needs live|runtime|path)/i.test(heading) && body.length > 40) {
      const status = /falsified|not a report|kills|blocked/i.test(body)
        ? 'falsified'
        : /low|qa/i.test(body)
          ? 'likely-qa'
          : /live|runtime|needs/i.test(body)
            ? 'needs-context'
            : 'unproven';
      const idBase = normalizeIdentifier(`${source}-${heading}`);
      candidates.push({
        candidate_id: idBase,
        target,
        protocol_id: protocolId,
        audit_ids: ['manual'],
        type: normalizeIdentifier(heading).slice(0, 80),
        status,
        file: source,
        concepts,
        hypothesis: truncate(heading, 260),
        evidence: truncate(body, 900),
        controlled_variables: [],
        poc_status: /poc|test|forge|fuzz/i.test(body) ? 'partial-or-present' : 'unknown',
        fuzz_status: /fuzz|invariant/i.test(body) ? 'partial-or-needed' : 'unknown',
        runtime_status: /live|runtime|testnet|mainnet|precompile|external/i.test(body) ? 'needs-live-validation' : 'unknown',
        next_probe: extractNextProbe(body),
        blocker: extractBlocker(body),
        duplicate_risk: /duplicate|known|overlap|v12|reported/i.test(body) ? truncate(body, 300) : undefined,
        sources: [source],
        history: [{ audit_id: 'manual', status, timestamp: now }],
        last_seen_at: now,
      });
    }

    if (/falsified|disproved|not exploitable|not a report/i.test(heading) && body.length > 40) {
      falsifications.push({
        falsification_id: normalizeIdentifier(`manual-${source}-${heading}-falsified`),
        target,
        protocol_id: protocolId,
        candidate_or_finding_id: normalizeIdentifier(heading),
        type: normalizeIdentifier(heading).slice(0, 80),
        file: source,
        concepts,
        reason: truncate(body, 700),
        invariant_that_held: truncate(body, 360),
        assumptions_checked: [],
        remaining_untested: 'Manual ledger did not provide a machine-checked remaining-gap list.',
        mutation_guidance: 'Treat as negative knowledge for this exact path only; mutate state, actor, timing, or runtime assumptions before retrying.',
        sources: [source],
        last_seen_at: now,
      });
    }

    if (/pattern|lesson|attack profile|what still smells|pitfall/i.test(heading) && body.length > 80) {
      patterns.push({
        pattern_id: normalizeIdentifier(`manual-pattern-${source}-${heading}`),
        title: truncate(heading, 160),
        root_cause_shape: truncate(body, 420),
        concepts,
        surfaces: [],
        chains: [],
        required_conditions: [],
        failure_invariant: truncate(body, 260),
        example_probes: [extractNextProbe(body)].filter(Boolean),
        severity_notes: /severity|impact|high|medium|low|qa/i.test(body) ? truncate(body, 260) : '',
        sources: [source],
        weight: headingNorm.includes('what still smells') ? 0.9 : 0.65,
        last_seen_at: now,
      });
    }

    if (/poc|probe|fuzz|test|validation/i.test(heading) && body.length > 40) {
      recipes.push({
        recipe_id: normalizeIdentifier(`manual-recipe-${source}-${heading}`),
        concepts,
        goal: truncate(heading, 180),
        setup: truncate(body, 360),
        actions: splitActionLines(body).slice(0, 8),
        assertions: splitAssertionLines(body).slice(0, 8),
        fuzz_dimensions: /fuzz/i.test(body) ? concepts : [],
        live_runtime_required: /live|runtime|testnet|mainnet|external/i.test(body),
        strengthens_if: 'Probe reproduces the suspected invariant break with current-code evidence.',
        falsifies_if: 'Probe shows the normal path succeeds or the suspected state cannot be reached.',
        sources: [source],
        weight: 0.7,
        last_seen_at: now,
      });
    }

    if (/severity|impact|submit|cantina|code4rena|immunefi|c4/i.test(heading) && body.length > 50) {
      severityRules.push({
        rule_id: normalizeIdentifier(`manual-severity-${source}-${heading}`),
        platform: /cantina/i.test(body) ? 'cantina' : /code4rena|c4/i.test(body) ? 'code4rena' : /immunefi/i.test(body) ? 'immunefi' : 'generic',
        impact_class: truncate(heading, 120),
        concepts,
        must_have: extractMustHave(body),
        downgrade_if: extractDowngrade(body),
        sources: [source],
        weight: 0.7,
        last_seen_at: now,
      });
    }

    if (/duplicate|known|overlap|v12|reported/i.test(blob) && body.length > 40) {
      duplicateRisks.push({
        risk_id: normalizeIdentifier(`manual-duplicate-${source}-${heading}`),
        target_or_family: normalizeIdentifier(source),
        concepts,
        known_report: truncate(heading, 180),
        overlap_shape: truncate(body, 360),
        distinguishing_requirement: 'Require a distinct root cause, code path, impacted asset, or exploit condition.',
        status: 'needs-distinction',
        sources: [source],
        last_seen_at: now,
      });
    }
  }

  return {
    candidateLedger: candidates,
    falsifications,
    attackPatterns: patterns,
    probeRecipes: recipes,
    severityRules,
    duplicateRisks,
  };
}

function extractNextProbe(body: string): string {
  const line = body.split('\n').find((item) => /next probe|next action|verify|validate|run|test|fuzz|probe/i.test(item));
  return truncate(line ?? 'Define a concrete PoC/fuzz/runtime probe for this unresolved path.', 360);
}

function extractBlocker(body: string): string | undefined {
  const line = body.split('\n').find((item) => /blocker|needs|cannot|missing|not yet|runtime|severity|scope/i.test(item));
  return line ? truncate(line, 300) : undefined;
}

function splitActionLines(body: string): string[] {
  return body
    .split('\n')
    .map((line) => line.replace(/^[-*\d.\s]+/, '').trim())
    .filter((line) => /call|run|deposit|withdraw|swap|bridge|claim|mint|burn|update|transfer|simulate|force|set/i.test(line))
    .map((line) => truncate(line, 220));
}

function splitAssertionLines(body: string): string[] {
  return body
    .split('\n')
    .map((line) => line.replace(/^[-*\d.\s]+/, '').trim())
    .filter((line) => /assert|expect|revert|pass|fail|should|balance|invariant|claim|freeze|profit|loss/i.test(line))
    .map((line) => truncate(line, 220));
}

function extractMustHave(body: string): string[] {
  return body
    .split(/[.\n]/)
    .map((part) => part.trim())
    .filter((part) => /must|requires|principal|normal path|impact|claimable|loss|freeze/i.test(part))
    .slice(0, 5);
}

function extractDowngrade(body: string): string[] {
  return body
    .split(/[.\n]/)
    .map((part) => part.trim())
    .filter((part) => /downgrade|low|qa|toxic|trusted|admin|governor|known|duplicate|yield|returns/i.test(part))
    .slice(0, 5);
}

function seedAttackPatterns(now: string): AttackPattern[] {
  const seeds: Array<[string, string, string, string[], string[], string]> = [
    [
      'cross-domain-usable-balance-mismatch',
      'Accounting balance used as spendable balance across domains',
      'Protocol checks broad accounting balance instead of the exact free/usable balance consumed by the next action.',
      ['usable-balance', 'held-vs-free', 'cross-domain-class'],
      ['Compare total/free/held/supplied/spot/perp balances before the guarded action.', 'Force non-usable balance class, then call the normal withdrawal/bridge/redemption path.'],
      'Guards must measure the balance class actually consumed by the sink.',
    ],
    [
      'async-debit-before-finality',
      'Local liability debited before external finality',
      'Protocol decrements a local obligation before a bridge, queue, precompile, or offchain runtime has finalized delivery.',
      ['async-bridge', 'debit-before-finality'],
      ['Make the external delivery fail or remain pending after local debit.', 'Assert the user obligation cannot be retried or restored through normal paths.'],
      'Local liabilities should not be irreversibly reduced before external success is final.',
    ],
    [
      'quote-execution-context-drift',
      'Quote and execution observe different context',
      'Quote path reads rate/oracle/caller/block state under conditions that can differ from execution.',
      ['quote-oracle', 'context-drift', 'factory-hook'],
      ['Use caller-sensitive or block-sensitive oracle/hook behavior.', 'Assert quoted minimums diverge from execution outputs.'],
      'Quote and execution must price the same state under the same relevant context.',
    ],
    [
      'factory-provenance-not-economic-sanity',
      'Factory-valid components can still be economically hostile',
      'Factory validates deployment provenance but not all economically relevant parameters or callback behavior.',
      ['factory-hook', 'quote-oracle', 'trusted-role-boundary'],
      ['Deploy a factory-valid hostile oracle/hook/token configuration.', 'Separate true protocol promise violations from toxic configuration scope risk.'],
      'Provenance is not a substitute for economic invariant validation.',
    ],
    [
      'shared-obligation-priority-drift',
      'Pooled obligations lose request-level guarantees',
      'Shared escrow/claim/accounting pool lets later or different users consume liquidity or accounting state intended for earlier requests.',
      ['shared-accounting'],
      ['Interleave multiple users with partial funding, partial withdrawal, and claims.', 'Assert request-scoped obligations remain claimable in intended order.'],
      'Global solvency does not prove request-scoped liveness or fairness.',
    ],
  ];
  return seeds.map(([id, title, shape, concepts, probes, invariant]) => ({
    pattern_id: `seed:${id}`,
    title,
    root_cause_shape: shape,
    concepts,
    surfaces: [],
    chains: [],
    required_conditions: [],
    failure_invariant: invariant,
    example_probes: probes,
    severity_notes: 'Classify by affected asset, normal-path recoverability, trusted-role assumptions, and known-report overlap.',
    sources: ['seed:manual-run-generalized'],
    weight: 0.85,
    last_seen_at: now,
  }));
}

function seedProbeRecipes(now: string): ProbeRecipe[] {
  const recipes: Array<[string, string[], string, string, string[], string[], boolean]> = [
    [
      'total-vs-available-balance',
      ['usable-balance', 'held-vs-free'],
      'Prove whether a guard uses total/accounting balance instead of free/available balance.',
      'Seed or identify non-free balance that is included in total but cannot be spent by the sink.',
      ['Set held/reserved/supplied/perp balance without free spot/wallet balance.', 'Call the normal bridge/withdraw/redeem path.'],
      ['The guarded action should revert before debiting local state if free balance is insufficient.', 'If local obligations debit or claims freeze, preserve as candidate.'],
      false,
    ],
    [
      'quote-execution-context-mutation',
      ['quote-oracle', 'context-drift'],
      'Test whether quote and execution read equivalent oracle/rate context.',
      'Use a caller-sensitive, block-sensitive, or state-mutating oracle/hook in a factory-valid configuration.',
      ['Ask the protocol for a quote or preview.', 'Execute through the normal path from a different caller/context/block.'],
      ['Execution output should satisfy quoted minimums or revert safely.', 'Attacker-forced reverts may still be griefing/liveness candidates.'],
      false,
    ],
    [
      'multi-user-accounting-invariant',
      ['shared-accounting', 'fuzz-invariant'],
      'Stress shared accounting with interleaved users and partial operations.',
      'Create at least two users with distinct balances/requests and a ghost model of total obligations.',
      ['Randomize deposits, withdrawals, claims, fee updates, partial funding, and failed operations.', 'Check global and per-request obligations after every step.'],
      ['Global balances must cover claimable obligations.', 'Per-user/request accounting must not depend on unrelated user ordering.'],
      false,
    ],
    [
      'async-delivery-failure-probe',
      ['async-bridge', 'debit-before-finality'],
      'Validate whether local accounting can be debited before external delivery succeeds.',
      'Use fork/live runtime or a harness that can make external delivery fail after acceptance.',
      ['Trigger the normal action that sends an async message.', 'Prevent, drop, delay, or fail delivery if the runtime permits.', 'Attempt retry and user claim.'],
      ['Local liability must remain retryable or restorable.', 'A non-retryable principal freeze strengthens severity.'],
      true,
    ],
    [
      'donation-grief-capture',
      ['donation-stranded', 'shared-accounting'],
      'Test whether unsolicited balances can be captured or used to grief a victim operation.',
      'Donate imbalanced or unexpected tokens before a victim action.',
      ['Donate before add-liquidity/zap/deposit/claim.', 'Execute victim operation with realistic slippage/min-out.', 'Try donor extraction if relevant.'],
      ['Donor should not gain shares/claims from unsolicited balances.', 'Victim should not absorb unwanted ratio changes without protection.'],
      false,
    ],
  ];
  return recipes.map(([id, concepts, goal, setup, actions, assertions, live]) => ({
    recipe_id: `seed:${id}`,
    concepts,
    goal,
    setup,
    actions,
    assertions,
    fuzz_dimensions: concepts.includes('fuzz-invariant') ? concepts : [],
    live_runtime_required: live,
    strengthens_if: 'The probe demonstrates a current-code invariant break or unrecoverable normal-path failure.',
    falsifies_if: 'The probe shows the suspected state cannot be reached or the normal path preserves the invariant.',
    sources: ['seed:manual-run-generalized'],
    weight: 0.85,
    last_seen_at: now,
  }));
}

function seedSeverityRules(now: string): SeverityRule[] {
  const rules: Array<[string, string, string[], string[], string[]]> = [
    [
      'principal-normal-path-freeze',
      'Temporary or permanent principal freeze through normal protocol path failure.',
      ['async-bridge', 'usable-balance', 'shared-accounting'],
      ['Affected asset is user principal or claimable funds.', 'A correct normal actor sequence cannot restore claimability.'],
      ['Only yield/promised returns are affected.', 'Admin/governor emergency action quickly and reliably restores state.', 'Impact depends on trusted role inaction.'],
    ],
    [
      'toxic-configuration-scope-risk',
      'Findings requiring malicious oracle/hook/token/pool configuration.',
      ['factory-hook', 'quote-oracle'],
      ['Protocol or contest scope promises safety for factory-valid deployments or arbitrary integrations.'],
      ['Instance is permissionless toxic configuration with no victim expectation.', 'Only the deployer of the hostile instance is harmed.'],
    ],
    [
      'duplicate-overlap-discipline',
      'Known-report overlap must be distinguished before escalation.',
      ['duplicate-risk'],
      ['New root cause, new code path, new affected asset, or new exploit condition is identified.'],
      ['Candidate only renames a previously reported issue class.'],
    ],
  ];
  return rules.map(([id, impact, concepts, must, down]) => ({
    rule_id: `seed:${id}`,
    platform: 'generic',
    impact_class: impact,
    concepts,
    must_have: must,
    downgrade_if: down,
    sources: ['seed:manual-run-generalized'],
    weight: 0.9,
    last_seen_at: now,
  }));
}

function mergeById<T>(items: T[], idOf: (item: T) => string, scoreOf: (item: T) => number = () => 0): T[] {
  const seen = new Map<string, T>();
  for (const item of items) {
    const id = idOf(item);
    const existing = seen.get(id);
    if (!existing || scoreOf(item) >= scoreOf(existing)) seen.set(id, item);
  }
  return [...seen.values()];
}

function latestByTimestamp<T extends { last_seen_at: string }>(a: T, b: T): T {
  return a.last_seen_at.localeCompare(b.last_seen_at) >= 0 ? a : b;
}

function mergeCandidateLedger(items: CandidateLedgerEntry[]): CandidateLedgerEntry[] {
  const seen = new Map<string, CandidateLedgerEntry>();
  for (const item of items) {
    const existing = seen.get(item.candidate_id);
    if (!existing) {
      seen.set(item.candidate_id, item);
      continue;
    }
    const latest = latestByTimestamp(existing, item);
    seen.set(item.candidate_id, {
      ...latest,
      audit_ids: [...new Set([...existing.audit_ids, ...item.audit_ids])],
      controlled_variables: [...new Set([...existing.controlled_variables, ...item.controlled_variables])],
      concepts: [...new Set([...existing.concepts, ...item.concepts])],
      sources: [...new Set([...existing.sources, ...item.sources])],
      history: [...existing.history, ...item.history]
        .filter((entry, idx, arr) => arr.findIndex((other) =>
          other.audit_id === entry.audit_id &&
          other.status === entry.status &&
          other.timestamp === entry.timestamp
        ) === idx)
        .sort((a, b) => a.timestamp.localeCompare(b.timestamp)),
      last_seen_at: latest.last_seen_at,
    });
  }
  return [...seen.values()];
}

function mergeRuntimeAssumptions(generated: RuntimeAssumption[], existing: RuntimeAssumption[]): RuntimeAssumption[] {
  const byId = new Map<string, RuntimeAssumption>();
  for (const item of existing) byId.set(item.runtime_id, item);
  for (const item of generated) {
    const old = byId.get(item.runtime_id);
    byId.set(item.runtime_id, old && old.status !== 'needs-live-validation'
      ? {
          ...item,
          status: old.status,
          strengthens_if: old.strengthens_if || item.strengthens_if,
          falsifies_if: old.falsifies_if || item.falsifies_if,
          sources: [...new Set([...old.sources, ...item.sources])],
          last_seen_at: latestByTimestamp(old, item).last_seen_at,
        }
      : item);
  }
  return [...byId.values()];
}

function scoreConceptOverlap(itemConcepts: string[], queryConcepts: string[]): number {
  if (queryConcepts.length === 0) return 0;
  return itemConcepts.filter((concept) => queryConcepts.includes(concept)).length / Math.max(queryConcepts.length, 1);
}

function scoreText(itemText: string, queryText: string): number {
  if (!queryText) return 0;
  const itemTokens = new Set(normalizeIdentifier(itemText).split('-').filter((token) => token.length > 3));
  const queryTokens = normalizeIdentifier(queryText).split('-').filter((token) => token.length > 3);
  if (queryTokens.length === 0) return 0;
  const hits = queryTokens.filter((token) => itemTokens.has(token)).length;
  return hits / queryTokens.length;
}

export class AttackMemoryStore {
  private dir = memoryDir();
  private blackboardDir = join(memoryDir(), 'blackboards');

  constructor(private readonly enabled = true) {}

  private emptySnapshot(): AttackMemorySnapshot {
    return {
      attackPatterns: [], probeRecipes: [], candidateLedger: [], falsifications: [],
      runtimeAssumptions: [], severityRules: [], stillSmells: [], duplicateRisks: [],
    };
  }

  private cleanRoomSnapshot(): AttackMemorySnapshot {
    const timestamp = new Date(0).toISOString();
    return {
      ...this.emptySnapshot(),
      // These seeds ship with Argus and do not contain prior target data.
      attackPatterns: seedAttackPatterns(timestamp),
      probeRecipes: seedProbeRecipes(timestamp),
      severityRules: seedSeverityRules(timestamp),
    };
  }

  private path(name: string): string { return join(this.dir, name); }

  private async readNdjson<T>(name: string): Promise<T[]> {
    const path = this.path(name);
    return existsSync(path) ? readNdjsonLines<T>(await readFile(path, 'utf-8')) : [];
  }

  private async writeNdjson(name: string, records: unknown[]): Promise<void> {
    await mkdir(this.dir, { recursive: true });
    await writeFileAtomically(this.path(name), toNdjson(records));
  }

  async sync(): Promise<AttackMemorySnapshot> {
    if (!this.enabled) return this.cleanRoomSnapshot();
    await mkdir(this.dir, { recursive: true });
    const now = new Date().toISOString();

    let attackPatterns: AttackPattern[] = seedAttackPatterns(now);
    let probeRecipes: ProbeRecipe[] = seedProbeRecipes(now);
    let severityRules: SeverityRule[] = seedSeverityRules(now);
    let candidateLedger: CandidateLedgerEntry[] = [];
    let falsifications: FalsificationRecord[] = [];
    let stillSmells: StillSmellsEntry[] = [];
    let runtimeAssumptions: RuntimeAssumption[] = [];
    let duplicateRisks: DuplicateRisk[] = [];

    for (const jsonPath of await listKnownReportJsonPaths()) {
      const source = jsonPath;
      try {
        const report = JSON.parse(await readFile(jsonPath, 'utf-8')) as Record<string, unknown>;
        const candidates = Array.isArray(report.candidates) ? report.candidates as ReportCandidateLike[] : [];
        for (const raw of candidates) {
          const candidate = candidateFromReport(report, raw, source);
          if (!candidate) continue;
          candidateLedger.push(candidate);
          const smell = smellFromCandidate(candidate);
          if (smell) stillSmells.push(smell);
          const runtime = runtimeFromCandidate(candidate);
          if (runtime) runtimeAssumptions.push(runtime);
          const duplicate = duplicateFromCandidate(candidate);
          if (duplicate) duplicateRisks.push(duplicate);
        }
        const findings = Array.isArray(report.findings) ? report.findings as Record<string, unknown>[] : [];
        for (const raw of findings) {
          const falsification = falsificationFromFinding(report, raw, source);
          if (falsification) falsifications.push(falsification);
        }
      } catch {
        continue;
      }
    }

    const manual = manualRunDir();
    if (existsSync(manual)) {
      for (const file of await readdir(manual)) {
        if (!/\.(md|txt)$/i.test(file)) continue;
        try {
          const harvested = harvestManualFile(join(manual, file), await readFile(join(manual, file), 'utf-8'));
          attackPatterns.push(...(harvested.attackPatterns ?? []));
          probeRecipes.push(...(harvested.probeRecipes ?? []));
          candidateLedger.push(...(harvested.candidateLedger ?? []));
          falsifications.push(...(harvested.falsifications ?? []));
          severityRules.push(...(harvested.severityRules ?? []));
          duplicateRisks.push(...(harvested.duplicateRisks ?? []));
        } catch {
          continue;
        }
      }
    }

    for (const candidate of candidateLedger) {
      const smell = smellFromCandidate(candidate);
      if (smell) stillSmells.push(smell);
      const runtime = runtimeFromCandidate(candidate);
      if (runtime) runtimeAssumptions.push(runtime);
      const duplicate = duplicateFromCandidate(candidate);
      if (duplicate) duplicateRisks.push(duplicate);
    }

    const existingRuntimeAssumptions = await this.readNdjson<RuntimeAssumption>('runtime-assumptions.ndjson');

    attackPatterns = mergeById(attackPatterns, (item) => item.pattern_id, (item) => item.weight);
    probeRecipes = mergeById(probeRecipes, (item) => item.recipe_id, (item) => item.weight);
    candidateLedger = mergeCandidateLedger(candidateLedger);
    falsifications = mergeById(falsifications, (item) => item.falsification_id);
    runtimeAssumptions = mergeRuntimeAssumptions(
      mergeById(runtimeAssumptions, (item) => item.runtime_id),
      existingRuntimeAssumptions,
    );
    severityRules = mergeById(severityRules, (item) => item.rule_id, (item) => item.weight);
    stillSmells = mergeById(stillSmells, (item) => item.smell_id, (item) => item.priority);
    duplicateRisks = mergeById(duplicateRisks, (item) => item.risk_id);

    await this.writeNdjson('attack-patterns.ndjson', attackPatterns);
    await this.writeNdjson('probe-recipes.ndjson', probeRecipes);
    await this.writeNdjson('candidate-ledger.ndjson', candidateLedger);
    await this.writeNdjson('falsifications.ndjson', falsifications);
    await this.writeNdjson('runtime-assumptions.ndjson', runtimeAssumptions);
    await this.writeNdjson('severity-rules.ndjson', severityRules);
    await this.writeNdjson('still-smells.ndjson', stillSmells);
    await this.writeNdjson('duplicate-risks.ndjson', duplicateRisks);

    return {
      attackPatterns,
      probeRecipes,
      candidateLedger,
      falsifications,
      runtimeAssumptions,
      severityRules,
      stillSmells,
      duplicateRisks,
    };
  }

  async loadSnapshot(): Promise<AttackMemorySnapshot> {
    if (!this.enabled) return this.cleanRoomSnapshot();
    await mkdir(this.dir, { recursive: true });
    return {
      attackPatterns: await this.readNdjson<AttackPattern>('attack-patterns.ndjson'),
      probeRecipes: await this.readNdjson<ProbeRecipe>('probe-recipes.ndjson'),
      candidateLedger: await this.readNdjson<CandidateLedgerEntry>('candidate-ledger.ndjson'),
      falsifications: await this.readNdjson<FalsificationRecord>('falsifications.ndjson'),
      runtimeAssumptions: await this.readNdjson<RuntimeAssumption>('runtime-assumptions.ndjson'),
      severityRules: await this.readNdjson<SeverityRule>('severity-rules.ndjson'),
      stillSmells: await this.readNdjson<StillSmellsEntry>('still-smells.ndjson'),
      duplicateRisks: await this.readNdjson<DuplicateRisk>('duplicate-risks.ndjson'),
    };
  }

  async retrieve(query: AttackMemoryQuery): Promise<AttackMemoryRetrieval> {
    const snapshot = await this.loadSnapshot();
    const queryText = [query.text, query.protocolType, ...(query.surfaceFamilies ?? [])].filter(Boolean).join(' ');
    const queryConcepts = [...new Set([...(query.concepts ?? []), ...extractConcepts(queryText)])];
    const targetId = query.target ? normalizeTarget(query.target) : undefined;

    const score = (concepts: string[], text: string, target?: string, protocolId?: string, base = 0): number => {
      let total = base;
      total += scoreConceptOverlap(concepts, queryConcepts) * 1.5;
      total += scoreText(text, queryText) * 0.8;
      if (targetId && target && normalizeTarget(target) === targetId) total += 2.5;
      if (query.protocolId && protocolId === query.protocolId) total += 1.2;
      return total;
    };

    const blackboard = query.target ? await this.loadBlackboard(query.target) : undefined;

    const stillSmells = snapshot.stillSmells
      .map((item) => ({ item, score: score(item.concepts, `${item.hypothesis} ${item.why_it_still_smells} ${item.next_probe}`, item.target, item.protocol_id, item.priority) }))
      .filter((entry) => entry.score > 0.5)
      .sort((a, b) => b.score - a.score)
      .slice(0, 5)
      .map((entry) => entry.item);
    const attackPatterns = snapshot.attackPatterns
      .map((item) => ({ item, score: score(item.concepts, `${item.title} ${item.root_cause_shape} ${item.failure_invariant}`, undefined, undefined, item.weight) }))
      .filter((entry) => entry.score > 0.45)
      .sort((a, b) => b.score - a.score)
      .slice(0, 3)
      .map((entry) => entry.item);
    const probeRecipes = snapshot.probeRecipes
      .map((item) => ({ item, score: score(item.concepts, `${item.goal} ${item.setup} ${item.actions.join(' ')} ${item.assertions.join(' ')}`, undefined, undefined, item.weight) }))
      .filter((entry) => entry.score > 0.45)
      .sort((a, b) => b.score - a.score)
      .slice(0, 5)
      .map((entry) => entry.item);
    const candidateLedger = snapshot.candidateLedger
      .map((item) => ({ item, score: score(item.concepts, `${item.hypothesis} ${item.root_cause ?? ''} ${item.evidence} ${item.next_probe}`, item.target, item.protocol_id) }))
      .filter((entry) => entry.score > 0.8)
      .sort((a, b) => b.score - a.score)
      .slice(0, 5)
      .map((entry) => entry.item);
    const falsifications = snapshot.falsifications
      .map((item) => ({ item, score: score(item.concepts, `${item.reason} ${item.mutation_guidance}`, item.target, item.protocol_id) }))
      .filter((entry) => entry.score > 0.6)
      .sort((a, b) => b.score - a.score)
      .slice(0, 4)
      .map((entry) => entry.item);
    const runtimeAssumptions = snapshot.runtimeAssumptions
      .map((item) => ({ item, score: score(item.concepts, `${item.assumption} ${item.live_probe_required} ${item.local_evidence}`, item.target, undefined, item.status === 'needs-live-validation' ? 0.8 : 0) }))
      .filter((entry) => entry.score > 0.7)
      .sort((a, b) => b.score - a.score)
      .slice(0, 3)
      .map((entry) => entry.item);
    const severityRules = snapshot.severityRules
      .map((item) => ({ item, score: score(item.concepts, `${item.impact_class} ${item.must_have.join(' ')} ${item.downgrade_if.join(' ')}`, undefined, undefined, item.weight) }))
      .filter((entry) => entry.score > 0.45)
      .sort((a, b) => b.score - a.score)
      .slice(0, 3)
      .map((entry) => entry.item);
    const duplicateRisks = snapshot.duplicateRisks
      .map((item) => ({ item, score: score(item.concepts, `${item.known_report} ${item.overlap_shape} ${item.distinguishing_requirement}`, item.target_or_family, undefined) }))
      .filter((entry) => entry.score > 0.6)
      .sort((a, b) => b.score - a.score)
      .slice(0, 3)
      .map((entry) => entry.item);

    return {
      attackPatterns,
      probeRecipes,
      candidateLedger,
      falsifications,
      runtimeAssumptions,
      severityRules,
      stillSmells,
      duplicateRisks,
      blackboard,
    };
  }

  private blackboardPath(target: string): string {
    return join(this.blackboardDir, `${normalizeTarget(target)}.json`);
  }

  async loadBlackboard(target: string): Promise<AttackBlackboard | undefined> {
    if (!this.enabled) return undefined;
    const path = this.blackboardPath(target);
    if (!existsSync(path)) return undefined;
    try {
      return JSON.parse(await readFile(path, 'utf-8')) as AttackBlackboard;
    } catch {
      return undefined;
    }
  }

  async updateBlackboardFromAudit(input: {
    auditId: string;
    target: string;
    candidates: Array<{
      id: string;
      status: string;
      severityGuess?: string;
      hypothesis: string;
      nextProbe: string;
      blocker?: string;
      runtimeDependency?: string;
      duplicateRisk?: string;
    }>;
    findings: Array<{
      id: string;
      type: string;
      severity: string;
      falsification?: { status: string };
      excluded?: boolean;
      exclusionReason?: string;
    }>;
  }): Promise<AttackBlackboard> {
    if (!this.enabled) {
      return {
        target: input.target,
        last_audit_ids: [], survivors: [], still_smells: [], falsified: [],
        runtime_dependencies: [], severity_risks: [], duplicate_risks: [],
        next_run_focus: [], updated_at: new Date().toISOString(),
      };
    }
    await mkdir(this.blackboardDir, { recursive: true });
    const existing = await this.loadBlackboard(input.target);
    const now = new Date().toISOString();
    const blackboard: AttackBlackboard = existing ?? {
      target: input.target,
      last_audit_ids: [],
      survivors: [],
      still_smells: [],
      falsified: [],
      runtime_dependencies: [],
      severity_risks: [],
      duplicate_risks: [],
      next_run_focus: [],
      updated_at: now,
    };

    const removeById = (id: string): void => {
      const notThis = (item: string): boolean => !item.startsWith(`${id}:`);
      blackboard.still_smells = blackboard.still_smells.filter(notThis);
      blackboard.runtime_dependencies = blackboard.runtime_dependencies.filter(notThis);
      blackboard.severity_risks = blackboard.severity_risks.filter(notThis);
      blackboard.duplicate_risks = blackboard.duplicate_risks.filter(notThis);
      blackboard.next_run_focus = blackboard.next_run_focus.filter(notThis);
    };

    blackboard.last_audit_ids = [input.auditId, ...blackboard.last_audit_ids.filter((id) => id !== input.auditId)].slice(0, 10);
    for (const finding of input.findings) {
      if (finding.falsification?.status === 'disproved') {
        removeById(finding.id);
        blackboard.falsified.push(`${finding.id}: ${finding.type}`);
      } else if (!finding.excluded && (finding.falsification?.status === 'confirmed' || finding.falsification?.status === 'needs-context')) {
        removeById(finding.id);
        blackboard.survivors.push(`${finding.id}: ${finding.type} (${finding.severity})`);
      }
    }
    for (const candidate of input.candidates) {
      if (candidate.status === 'falsified') {
        removeById(candidate.id);
        blackboard.falsified.push(`${candidate.id}: ${candidate.hypothesis}`);
        continue;
      }
      removeById(candidate.id);
      blackboard.still_smells.push(`${candidate.id}: ${candidate.hypothesis}`);
      if (candidate.runtimeDependency || /live|runtime|testnet|mainnet|precompile|bridge/i.test(candidate.nextProbe + candidate.blocker)) {
        blackboard.runtime_dependencies.push(`${candidate.id}: ${candidate.runtimeDependency ?? candidate.nextProbe}`);
      }
      if (candidate.severityGuess && /high|medium/i.test(candidate.severityGuess)) {
        blackboard.severity_risks.push(`${candidate.id}: ${candidate.severityGuess}`);
      }
      if (candidate.duplicateRisk || /duplicate|known|overlap|reported/i.test(candidate.blocker ?? '')) {
        blackboard.duplicate_risks.push(`${candidate.id}: ${candidate.duplicateRisk ?? candidate.blocker}`);
      }
      blackboard.next_run_focus.push(`${candidate.id}: ${candidate.nextProbe}`);
    }

    const uniq = (items: string[]): string[] => [...new Set(items)].slice(0, 30);
    blackboard.survivors = uniq(blackboard.survivors);
    blackboard.still_smells = uniq(blackboard.still_smells);
    blackboard.falsified = uniq(blackboard.falsified);
    blackboard.runtime_dependencies = uniq(blackboard.runtime_dependencies);
    blackboard.severity_risks = uniq(blackboard.severity_risks);
    blackboard.duplicate_risks = uniq(blackboard.duplicate_risks);
    blackboard.next_run_focus = uniq(blackboard.next_run_focus);
    blackboard.updated_at = now;
    await writeFileAtomically(this.blackboardPath(input.target), JSON.stringify(blackboard, null, 2));
    return blackboard;
  }
}

export function formatAttackMemoryContext(bundle: AttackMemoryRetrieval): string {
  const parts: string[] = [];

  if (bundle.blackboard) {
    const b = bundle.blackboard;
    parts.push('<target_blackboard>');
    if (b.still_smells.length > 0) parts.push(`  <still_smells>${esc(b.still_smells.slice(0, 8).join(' | '))}</still_smells>`);
    if (b.runtime_dependencies.length > 0) parts.push(`  <runtime_dependencies>${esc(b.runtime_dependencies.slice(0, 5).join(' | '))}</runtime_dependencies>`);
    if (b.next_run_focus.length > 0) parts.push(`  <next_run_focus>${esc(b.next_run_focus.slice(0, 6).join(' | '))}</next_run_focus>`);
    if (b.falsified.length > 0) parts.push(`  <falsified>${esc(b.falsified.slice(0, 6).join(' | '))}</falsified>`);
    parts.push('</target_blackboard>');
  }

  if (bundle.stillSmells.length > 0) {
    parts.push('<must_continue_smells>');
    for (const smell of bundle.stillSmells) {
      parts.push(`- ${esc(smell.hypothesis)} | status=${esc(smell.status)} | next=${esc(smell.next_probe)}`);
    }
    parts.push('</must_continue_smells>');
  }

  if (bundle.candidateLedger.length > 0) {
    parts.push('<candidate_ledger>');
    for (const candidate of bundle.candidateLedger) {
      parts.push(`- ${esc(candidate.candidate_id)} ${esc(candidate.type)} status=${esc(candidate.status)} hypothesis=${esc(candidate.hypothesis)} next=${esc(candidate.next_probe)} blocker=${esc(candidate.blocker ?? '')}`);
    }
    parts.push('</candidate_ledger>');
  }

  if (bundle.attackPatterns.length > 0) {
    parts.push('<attack_patterns>');
    for (const pattern of bundle.attackPatterns) {
      parts.push(`- ${esc(pattern.title)}: ${esc(pattern.root_cause_shape)} | invariant=${esc(pattern.failure_invariant)}`);
    }
    parts.push('</attack_patterns>');
  }

  if (bundle.probeRecipes.length > 0) {
    parts.push('<probe_recipes>');
    for (const recipe of bundle.probeRecipes) {
      parts.push(`- ${esc(recipe.goal)} | setup=${esc(recipe.setup)} | assertions=${esc(recipe.assertions.join(' ; '))}`);
    }
    parts.push('</probe_recipes>');
  }

  if (bundle.falsifications.length > 0) {
    parts.push('<nearby_falsifications>');
    for (const falsification of bundle.falsifications) {
      parts.push(`- ${esc(falsification.type)} @ ${esc(falsification.file)} was falsified because ${esc(falsification.reason)} | mutate=${esc(falsification.mutation_guidance)}`);
    }
    parts.push('</nearby_falsifications>');
  }

  if (bundle.runtimeAssumptions.length > 0) {
    parts.push('<runtime_dependencies>');
    for (const runtime of bundle.runtimeAssumptions) {
      parts.push(`- ${esc(runtime.system)}: ${esc(runtime.live_probe_required)} | strengthens=${esc(runtime.strengthens_if)} | falsifies=${esc(runtime.falsifies_if)}`);
    }
    parts.push('</runtime_dependencies>');
  }

  if (bundle.severityRules.length > 0 || bundle.duplicateRisks.length > 0) {
    parts.push('<severity_and_duplicate_warnings>');
    for (const rule of bundle.severityRules) {
      parts.push(`- severity ${esc(rule.platform)}: ${esc(rule.impact_class)} | must_have=${esc(rule.must_have.join(' ; '))} | downgrade_if=${esc(rule.downgrade_if.join(' ; '))}`);
    }
    for (const duplicate of bundle.duplicateRisks) {
      parts.push(`- duplicate risk: ${esc(duplicate.overlap_shape)} | distinguish=${esc(duplicate.distinguishing_requirement)}`);
    }
    parts.push('</severity_and_duplicate_warnings>');
  }

  if (parts.length === 0) return '';

  parts.push(`<required_candidate_output>
Every unresolved path must preserve rootCause, invariant, actor, controlledVariables, impactAsset, falsificationCondition, nextProbe, blocker, severityRationale, and runtimeDependency when applicable. Promote, falsify, or sharpen high-priority smells; do not silently drop them.
</required_candidate_output>`);
  return `<argus_attack_memory>\n${parts.join('\n')}\n</argus_attack_memory>`;
}
