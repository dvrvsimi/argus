/**
 * Structural regression runner.
 *
 * Iterates the corpus, runs each fixture through the same deterministic
 * gate sequence the falsifier uses in production (minus the LLM call), and
 * evaluates the `assertions` in `expected.json`.
 *
 * Scope (v0.1): direct gate function calls in the falsifier's order. No
 * relational graph yet (passes undefined to `validateGraphCitations`),
 * no LLM. v0.2 will integrate the full falsifier with a stubbed LLM.
 *
 * The runner is exported as a pure function so that `runner.test.ts` and
 * `_meta.test.ts` can both invoke it.
 */

import { readFile, readdir } from 'fs/promises';
import type { Dirent } from 'node:fs';
import { dirname, join, resolve, relative } from 'path';
import { fileURLToPath } from 'url';

import type { FindingV2 } from '../../../src/types/index.js';
import type { ProtocolEntry } from '../../../src/context/protocol-context.js';
import {
  buildFindingFromCandidate,
  type CorpusEntry,
  type CorpusFile,
  type FixtureCandidate,
  type FixtureExpected,
  type FixtureResult,
  type GateOutcome,
} from '../../../src/types/regression-corpus.js';
import {
  detectDeploymentStatus,
  runStaticFindingChecks,
  validateGraphCitations,
} from '../../../src/verify/static-checks.js';
import { runSourceReadGate } from '../../../src/verify/source-read-gate.js';
import {
  canAutoDisproveNotABug,
  matchNotABugRules,
  matchesNotABug,
  pickActiveMatch,
} from '../../../src/verify/notabug-matcher.js';
import { matchesExcludedAttackClass, type ExcludedAttackClass } from '../../../src/context/scope-detector.js';

/** Mirror of falsifier.ts:textForDeploymentChecks for canAutoDisprove input. */
function deploymentCheckText(finding: FindingV2): string {
  const scenario = Array.isArray(finding.exploitScenario)
    ? finding.exploitScenario.join(' ')
    : typeof finding.exploitScenario === 'string'
      ? finding.exploitScenario
      : '';
  const prereq = Array.isArray(finding.prerequisites)
    ? finding.prerequisites.join(' ')
    : typeof finding.prerequisites === 'string'
      ? finding.prerequisites
      : '';
  return [
    finding.type,
    finding.description,
    finding.brokenAssumption ?? '',
    finding.codeSnippet ?? '',
    scenario,
    prereq,
  ].join(' ').toLowerCase();
}

const __filename = fileURLToPath(import.meta.url);
const __dirnameLocal = dirname(__filename);

// ─── Public API ─────────────────────────────────────────────────────────────

export interface RunnerOptions {
  /** Override the corpus root (defaults to this file's directory). */
  corpusRoot?: string;
  /** Optionally restrict to a subset of fixture ids. */
  only?: string[];
  /** Inject a custom protocol entry loader (used by the meta-test). */
  loadProtocolEntry?: (protocolId: string) => Promise<ProtocolEntry>;
}

export interface RunnerSummary {
  results: FixtureResult[];
  passed: number;
  failed: number;
}

export async function runRegressionSuite(options: RunnerOptions = {}): Promise<RunnerSummary> {
  const corpusRoot = options.corpusRoot ?? __dirnameLocal;
  const corpus = await loadCorpus(corpusRoot);
  const loadEntry = options.loadProtocolEntry ?? defaultLoadProtocolEntry;

  const results: FixtureResult[] = [];
  for (const entry of corpus.fixtures) {
    if (options.only && !options.only.includes(entry.id)) continue;
    const result = await runFixture(corpusRoot, entry, loadEntry);
    results.push(result);
  }

  const passed = results.filter((r) => r.assertions.every((a) => a.passed)).length;
  return { results, passed, failed: results.length - passed };
}

// ─── Corpus loading ─────────────────────────────────────────────────────────

async function loadCorpus(corpusRoot: string): Promise<CorpusFile> {
  const raw = await readFile(join(corpusRoot, 'corpus.json'), 'utf-8');
  return JSON.parse(raw) as CorpusFile;
}

async function loadExpected(fixtureDir: string): Promise<FixtureExpected> {
  const raw = await readFile(join(fixtureDir, 'expected.json'), 'utf-8');
  return JSON.parse(raw) as FixtureExpected;
}

async function loadFixtureFiles(fixtureDir: string): Promise<Map<string, string>> {
  const filesDir = join(fixtureDir, 'files');
  const out = new Map<string, string>();
  await walk(filesDir, async (abs) => {
    const rel = relative(filesDir, abs).split('\\').join('/');
    out.set(rel, await readFile(abs, 'utf-8'));
  });
  return out;
}

async function walk(dir: string, visit: (absPath: string) => Promise<void>): Promise<void> {
  let entries: Dirent<string>[];
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return; // missing `files/` is allowed; fixture may rely on inline content only
  }
  for (const entry of entries) {
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) await walk(abs, visit);
    else if (entry.isFile()) await visit(abs);
  }
}

async function defaultLoadProtocolEntry(protocolId: string): Promise<ProtocolEntry> {
  const projectRoot = resolve(__dirnameLocal, '../../..');
  const path = join(projectRoot, 'src/knowledge/protocols', `${protocolId}.json`);
  const raw = await readFile(path, 'utf-8');
  const parsed = JSON.parse(raw);
  // Ensure the canonical id matches the requested id (defensive — some
  // profiles have suffixed ids during synthesis).
  return parsed as ProtocolEntry;
}

// ─── Fixture execution ──────────────────────────────────────────────────────

async function runFixture(
  corpusRoot: string,
  entry: CorpusEntry,
  loadEntry: (id: string) => Promise<ProtocolEntry>,
): Promise<FixtureResult> {
  const fixtureDir = resolve(corpusRoot, entry.path);
  const expected = await loadExpected(fixtureDir);
  const fileContentMap = await loadFixtureFiles(fixtureDir);
  const protocolEntry = await loadEntry(expected.protocol);

  const outcomes: GateOutcome[] = [];
  for (const candidate of expected.candidates) {
    const finding = buildFindingFromCandidate(candidate, expected.id);
    outcomes.push(runGates(finding, candidate, fileContentMap, protocolEntry));
  }

  const assertions = expected.assertions.map((a) => evaluateAssertion(a, outcomes));

  return { fixture: expected, outcomes, assertions };
}

/**
 * Run the deterministic gate sequence in the same order as
 * `falsifier.ts:falsifyFinding`. Returns the first kill/downgrade as the
 * authoritative outcome. The typed-rule matcher records an `activeTypedRule`
 * even when no kill happens — typed rules currently downgrade-to-context
 * (do not kill), so the runner records the match separately for assertions.
 */
function runGates(
  finding: FindingV2,
  candidate: FixtureCandidate,
  fileContentMap: Map<string, string>,
  protocolEntry: ProtocolEntry,
  excludedClasses: ExcludedAttackClass[] = [],
): GateOutcome {
  const traceId = `fixture-${candidate.id}`;

  // (0) deployment-status is observational, not killing — skip in v0.1.
  void detectDeploymentStatus(finding, { fileContentMap });

  // (1) static checks
  const staticFailure = runStaticFindingChecks(finding, { fileContentMap }, traceId);
  if (staticFailure) {
    return {
      candidateId: candidate.id,
      killedByGate: 'static',
      gateMessage: staticFailure.attempts[0]?.evidence ?? 'static gate failed',
    };
  }

  // (2) graph citations — no graph in v0.1, gate is a no-op for non-chain-hunter
  const citationFailure = validateGraphCitations(finding, undefined, traceId);
  if (citationFailure) {
    return {
      candidateId: candidate.id,
      killedByGate: 'graph-citation',
      gateMessage: citationFailure.attempts[0]?.evidence ?? 'graph-citation failed',
    };
  }

  // (3) source-read gate — HARD KILL
  const sourceRead = runSourceReadGate(finding, { fileContentMap }, traceId);
  if (sourceRead) {
    return {
      candidateId: candidate.id,
      killedByGate: extractSourceReadGateId(sourceRead.attempts[0]?.description ?? ''),
      gateMessage: sourceRead.attempts[0]?.evidence ?? 'source-read gate fired',
    };
  }

  // (4) excluded attack classes — HARD KILL
  if (excludedClasses.length > 0) {
    const text = [
      finding.type,
      finding.description,
      finding.brokenAssumption ?? '',
      Array.isArray(finding.exploitScenario) ? finding.exploitScenario.join(' ') : '',
    ].join(' ');
    const excluded = matchesExcludedAttackClass(text, excludedClasses);
    if (excluded) {
      return {
        candidateId: candidate.id,
        killedByGate: 'excluded-attack-class',
        gateMessage: `Excluded class: ${excluded.label}`,
      };
    }
  }

  // (5) typed notABug — DOWNGRADE under current policy.
  const typedMatches = matchNotABugRules(
    finding,
    protocolEntry.notABugRules ?? [],
    { protocolId: protocolEntry.id },
  );
  const activeTyped = pickActiveMatch(typedMatches.filter((m) => m.score >= 0.6), 'medium');

  // (6) prose notABug — kill if low/info + canAutoDisprove (mirrors falsifier),
  // otherwise downgrade (high/critical or material impact).
  const proseRule = matchesNotABug(finding, protocolEntry.notABug ?? []);
  if (proseRule) {
    const canAutoKill = canAutoDisproveNotABug(
      finding.severity,
      deploymentCheckText(finding),
      proseRule,
    );
    if (canAutoKill) {
      return {
        candidateId: candidate.id,
        killedByGate: 'prose-notabug',
        gateMessage: proseRule.slice(0, 240),
      };
    }
    return {
      candidateId: candidate.id,
      downgradedByGate: 'prose-notabug',
      gateMessage: proseRule.slice(0, 240),
      activeTypedRuleId: activeTyped?.rule.id,
      activeTypedRuleScore: activeTyped?.score,
    };
  }

  // No prose match. Active typed rule (if any) is a downgrade.
  if (activeTyped) {
    return {
      candidateId: candidate.id,
      downgradedByGate: `typed-notabug:${activeTyped.rule.id}`,
      gateMessage: activeTyped.rule.killReason.slice(0, 240),
      activeTypedRuleId: activeTyped.rule.id,
      activeTypedRuleScore: activeTyped.score,
    };
  }

  // No gate killed or downgraded.
  return {
    candidateId: candidate.id,
  };
}

/**
 * Pull the source-read gate sub-id out of the attempt description so the
 * fixture's `gate` field can be specific (e.g. `source-read:missing-
 * initializer-guard`).
 */
function extractSourceReadGateId(description: string): string {
  const m = description.match(/Source-read[^:]*:\s*([\w-]+)/);
  if (m) return `source-read:${m[1]}`;
  if (/self-acknowledg/i.test(description)) return 'source-read:self-acknowledgment';
  return 'source-read';
}

function evaluateAssertion(
  assertion: FixtureResult['assertions'][number]['assertion'],
  outcomes: GateOutcome[],
): FixtureResult['assertions'][number] {
  const outcome = outcomes.find((o) => o.candidateId === assertion.candidateId);
  if (!outcome) {
    return {
      assertion,
      passed: false,
      detail: `no outcome found for candidate ${assertion.candidateId}`,
    };
  }

  switch (assertion.kind) {
    case 'must-survive-all-gates':
      if (!outcome.killedByGate) {
        return {
          assertion,
          passed: true,
          detail: outcome.downgradedByGate
            ? `no hard kill (downgraded by ${outcome.downgradedByGate} — survival preserved)`
            : 'no gate fired',
        };
      }
      return {
        assertion,
        passed: false,
        detail: `gate ${outcome.killedByGate} fired: ${outcome.gateMessage?.slice(0, 200) ?? ''}`,
      };

    case 'must-be-killed-by-gate':
      if (outcome.killedByGate === assertion.gate) {
        return { assertion, passed: true, detail: `gate ${assertion.gate} fired as expected` };
      }
      return {
        assertion,
        passed: false,
        detail: outcome.killedByGate
          ? `expected gate ${assertion.gate}, got ${outcome.killedByGate}`
          : outcome.downgradedByGate
            ? `expected gate ${assertion.gate}, but only got downgrade ${outcome.downgradedByGate}`
            : `expected gate ${assertion.gate}, but no gate fired`,
      };

    case 'must-match-typed-rule':
      if (outcome.activeTypedRuleId === assertion.ruleId) {
        return {
          assertion,
          passed: true,
          detail: `typed rule ${assertion.ruleId} matched (score=${outcome.activeTypedRuleScore?.toFixed(2)})`,
        };
      }
      return {
        assertion,
        passed: false,
        detail: outcome.activeTypedRuleId
          ? `expected typed rule ${assertion.ruleId}, got ${outcome.activeTypedRuleId}`
          : `expected typed rule ${assertion.ruleId}, but no typed rule matched (score≥0.6, confidence≥medium)`,
      };
  }
}

// Exported for the meta-test.
export const __test = {
  runGates,
  extractSourceReadGateId,
  evaluateAssertion,
  loadCorpus,
  loadExpected,
};
