import { existsSync } from 'fs';
import { isAbsolute, join, posix } from 'path';
import type { ExecutableProbeEntry, ProtocolMatch } from '../context/protocol-context.js';
import { classifyEvidenceClass } from '../context/surface-context.js';
import type { ChainType, FileContent, Framework } from '../types/index.js';
import type { InvariantTarget } from './targets.js';
import { selectGenericProbeRecipe, type GenericProbeRecipe } from './probe-recipes.js';
import {
  isPolicyReadAllowed,
  type RepositoryAccessPolicy,
} from '../context/repository-access-policy.js';
import { normalizeContainedRepoPath } from '../context/scope-resolver.js';
import {
  hasExplicitVerdictBinding,
  type ProbeBinding,
} from './probe-binding.js';

export type { ProbeBinding } from './probe-binding.js';

export type ProbePlanKind =
  | 'profile-provided'
  | 'existing-test'
  | 'generated-unit-test'
  | 'generated-invariant-test'
  | 'generated-fuzz-test'
  | 'generated-fork-test'
  | 'static-only';

export type ProbeRunner = 'hardhat' | 'foundry' | 'cargo' | 'anchor' | 'npm' | 'unknown';

export type ProbeProofPolarity = 'failure-proves-violation' | 'diagnostic-only';
export type ProbeArtifactKind = 'executable-test' | 'non-executable-blueprint';

/**
 * Verdict-grade probe identity. A plan is proof-capable only when every
 * required identity is explicit; target/path similarity is discovery context,
 * not an evidence binding.
 */
export interface InvariantProbePlan {
  id: string;
  kind: ProbePlanKind;
  runner: ProbeRunner;
  command: string[];
  targetIds: string[];
  confidence: number;
  reason: string;
  source: 'profile' | 'existing-tests' | 'generic-recipe';
  recipe?: GenericProbeRecipe;
  executable: boolean;
  timeoutMs?: number;
  leadIds?: string[];
  priorityScore?: number;
  scoreBreakdown?: Record<string, number>;
  nonExecutableReason?: string;
  proofObligations?: InvariantTarget['proofObligations'];
  probeExecutableHint?: string;
  /** Whether execution is proven path-bounded for the active audit scope. */
  scopeStatus?: 'bounded' | 'unbounded' | 'needs-context';
  /** Exact repository-relative paths that authorize this command. */
  authorizedPaths?: string[];
  artifactKind: ProbeArtifactKind;
  binding: ProbeBinding;
}

export interface PlanInvariantProbesInput {
  repoPath: string;
  chain: ChainType;
  framework?: Framework | string | null;
  files?: FileContent[];
  allRepoFiles?: string[];
  targets: InvariantTarget[];
  protocolMatch?: ProtocolMatch | null;
  maxPlans?: number;
  accessPolicy?: RepositoryAccessPolicy | null;
  /** Exact independently-authored paths sealed by the execution manifest. */
  sealedHarnessFiles?: readonly string[];
}

function exactCommandPath(plan: InvariantProbePlan): string | null {
  let candidate: string | undefined;
  if (plan.runner === 'foundry') {
    const index = plan.command.indexOf('--match-path');
    candidate = index >= 0 ? plan.command[index + 1] : undefined;
  } else if (plan.runner === 'hardhat') {
    const testIndex = plan.command.indexOf('test');
    candidate = testIndex >= 0 ? plan.command[testIndex + 1] : undefined;
  } else if (plan.runner === 'npm') {
    const separator = plan.command.indexOf('--');
    candidate = separator >= 0 ? plan.command[separator + 1] : undefined;
  }
  if (!candidate || /[*?{}[\]]/u.test(candidate)) return null;
  const slashPath = candidate.replace(/\\/gu, '/').replace(/^\.\//u, '');
  if (isAbsolute(slashPath)) return null;
  const normalized = posix.normalize(slashPath);
  if (!normalized || normalized === '.' || normalized === '..' || normalized.startsWith('../')) return null;
  return normalized;
}

function exactAuthorizedCommandPath(
  plan: InvariantProbePlan,
  policy: RepositoryAccessPolicy,
): string | null {
  const candidate = exactCommandPath(plan);
  if (!candidate) return null;
  const normalized = normalizeContainedRepoPath(policy.root, candidate);
  if (!normalized || !isPolicyReadAllowed(policy, normalized)) return null;
  return normalized;
}

function bindPlanToScope(
  plan: InvariantProbePlan,
  policy?: RepositoryAccessPolicy | null,
  sealedHarnessFiles: readonly string[] = [],
): InvariantProbePlan {
  const exactPath = exactCommandPath(plan);
  const harnessPaths = new Set(sealedHarnessFiles.map((path) => path.replace(/^\.\//u, '')));
  const targetBindingsAuthorized = !policy?.scoped || (
    plan.binding.targetFiles.length > 0 &&
    plan.binding.targetFiles.every((path) => {
      const normalized = normalizeContainedRepoPath(policy.root, path);
      return Boolean(normalized && isPolicyReadAllowed(policy, normalized));
    })
  );
  if (
    plan.kind === 'profile-provided' && exactPath && harnessPaths.has(exactPath) &&
    targetBindingsAuthorized
  ) {
    return {
      ...plan,
      scopeStatus: 'bounded',
      authorizedPaths: [exactPath],
    };
  }
  if (!policy?.scoped) {
    return {
      ...plan,
      scopeStatus: plan.executable ? 'unbounded' : 'needs-context',
      authorizedPaths: [],
      artifactKind: plan.executable ? plan.artifactKind : 'non-executable-blueprint',
    };
  }
  if (!plan.executable || plan.command.length === 0) {
    return {
      ...plan,
      scopeStatus: 'needs-context',
      authorizedPaths: [],
      artifactKind: 'non-executable-blueprint',
    };
  }
  const authorizedPath = exactAuthorizedCommandPath(plan, policy);
  if (!authorizedPath) {
    return {
      ...plan,
      executable: false,
      artifactKind: 'non-executable-blueprint',
      scopeStatus: 'needs-context',
      authorizedPaths: [],
      nonExecutableReason:
        'Scoped execution requires an exact authorized test path; broad profile/package commands are recommendations only.',
    };
  }
  return {
    ...plan,
    scopeStatus: 'bounded',
    authorizedPaths: [authorizedPath],
  };
}

function slugify(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'probe';
}

function tokenize(value: string): Set<string> {
  const stop = new Set(['test', 'tests', 'spec', 'should', 'when', 'with', 'from', 'that', 'this', 'must']);
  return new Set(value
    .toLowerCase()
    .split(/[^a-z0-9_]+/u)
    .filter((token) => token.length >= 3 && !stop.has(token)));
}

function overlap(left: string, right: string): number {
  const a = tokenize(left);
  const b = tokenize(right);
  if (a.size === 0 || b.size === 0) return 0;
  let hits = 0;
  for (const token of a) {
    if (b.has(token)) hits++;
  }
  return hits / Math.min(a.size, b.size);
}

export function detectProbeRunners(repoPath: string, files: FileContent[] = []): ProbeRunner[] {
  const paths = new Set(files.map((file) => file.path));
  const has = (path: string): boolean => existsSync(join(repoPath, path)) || paths.has(path);
  const packageJson = files.find((file) => file.path === 'package.json')?.content;
  const runners = new Set<ProbeRunner>();

  if (has('hardhat.config.ts') || has('hardhat.config.js') || /hardhat/i.test(packageJson ?? '')) runners.add('hardhat');
  if (has('foundry.toml') || has('remappings.txt')) runners.add('foundry');
  if (has('Anchor.toml') || /anchor-lang/i.test(files.find((file) => file.path.endsWith('Cargo.toml'))?.content ?? '')) runners.add('anchor');
  if (has('Cargo.toml')) runners.add('cargo');
  if (/\b(vitest|jest|mocha)\b/i.test(packageJson ?? '')) runners.add('npm');

  return runners.size > 0 ? [...runners] : ['unknown'];
}

function runnerForCommand(command: string[]): ProbeRunner {
  const text = command.join(' ').toLowerCase();
  if (text.includes('hardhat')) return 'hardhat';
  if (text.includes('forge')) return 'foundry';
  if (text.includes('anchor')) return 'anchor';
  if (text.includes('cargo')) return 'cargo';
  if (command[0] === 'npm' || command[0] === 'npx') return 'npm';
  return 'unknown';
}

function commandForExistingTest(path: string, runners: ProbeRunner[]): { runner: ProbeRunner; command: string[] } | null {
  if (path.endsWith('.sol') && runners.includes('foundry')) {
    return { runner: 'foundry', command: ['forge', 'test', '--match-path', path] };
  }
  if (path.endsWith('.ts') || path.endsWith('.js')) {
    if (runners.includes('hardhat') && /(^|\/)test\//i.test(path)) {
      return { runner: 'hardhat', command: ['npx', 'hardhat', 'test', path] };
    }
    if (runners.includes('npm')) {
      return { runner: 'npm', command: ['npm', 'test', '--', path] };
    }
  }
  if (path.endsWith('.rs') && runners.includes('cargo')) {
    return { runner: 'cargo', command: ['cargo', 'test'] };
  }
  return null;
}

function targetText(target: InvariantTarget): string {
  return [
    target.id,
    target.property,
    target.type,
    target.components.join(' '),
    target.assets.join(' '),
    target.accountingVariables.join(' '),
    target.entrypoints.join(' '),
    target.breakSignals.join(' '),
  ].join(' ');
}

function targetIdsForProbeText(text: string, targets: InvariantTarget[]): string[] {
  const scored = targets
    .map((target) => ({ target, score: overlap(text, targetText(target)) }))
    .filter((item) => item.score >= 0.12)
    .sort((a, b) => b.score - a.score);
  return scored.length > 0
    ? scored.slice(0, 8).map((item) => item.target.id)
    : [];
}

function targetPlanMetadata(targetIds: string[], targets: InvariantTarget[]): Pick<InvariantProbePlan, 'leadIds' | 'priorityScore' | 'scoreBreakdown' | 'proofObligations' | 'probeExecutableHint'> {
  const relatedTargets = targets.filter((target) => targetIds.includes(target.id));
  const leadIds = [...new Set(relatedTargets.map((target) => target.leadId).filter((leadId): leadId is string => Boolean(leadId)))];
  const scoredTargets = relatedTargets.filter((target) => typeof target.discoveryScore === 'number');
  const priorityTarget = scoredTargets.sort((a, b) => (b.discoveryScore ?? 0) - (a.discoveryScore ?? 0))[0];
  const proofObligations = relatedTargets
    .flatMap((target) => target.proofObligations ?? [])
    .filter((obligation, index, all) =>
      all.findIndex((candidate) => `${candidate.kind}:${candidate.question}` === `${obligation.kind}:${obligation.question}`) === index,
    )
    .slice(0, 12);
  const probeExecutableHint = relatedTargets
    .map((target) => target.probeExecutableHint)
    .find((hint): hint is string => Boolean(hint));
  return {
    leadIds: leadIds.length ? leadIds : undefined,
    priorityScore: priorityTarget?.discoveryScore,
    scoreBreakdown: priorityTarget?.scoreBreakdown,
    proofObligations: proofObligations.length ? proofObligations : undefined,
    probeExecutableHint,
  };
}

function diagnosticBinding(targetIds: string[]): ProbeBinding {
  return {
    targetIds: [...targetIds],
    targetFiles: [],
    claimIds: [],
    findingIds: [],
    expectedTests: [],
    assertionIds: [],
    polarity: 'diagnostic-only',
  };
}

function profileBinding(probe: ExecutableProbeEntry): ProbeBinding {
  // Proof binding identifiers must be profile-authored. Inferred target IDs
  // remain useful for scheduling/relevance, but cannot authorize a verdict.
  const targetIds = [...new Set(probe.targetIds ?? [])];
  const targetFiles = [...new Set((probe.targetFiles ?? []).map((value) => value.trim()).filter(Boolean))];
  const expectedTests = [...new Set((probe.expectedTests ?? []).map((value) => value.trim()).filter(Boolean))];
  const assertionIds = [...new Set([
    ...(probe.assertionIds ?? []),
    ...(probe.invariantToAssert ? [probe.invariantToAssert] : []),
  ].map((value) => value.trim()).filter(Boolean))];
  const requestedPolarity = probe.proofPolarity ?? 'diagnostic-only';
  const polarity: ProbeProofPolarity =
    requestedPolarity === 'failure-proves-violation' &&
    expectedTests.length > 0 &&
    assertionIds.length > 0 &&
    hasExplicitVerdictBinding({
      targetIds,
      targetFiles,
      claimIds: probe.claimIds ?? [],
      findingIds: probe.findingIds ?? [],
      expectedTests,
      assertionIds,
      polarity: requestedPolarity,
    })
      ? 'failure-proves-violation'
      : 'diagnostic-only';
  return {
    targetIds,
    targetFiles,
    claimIds: [...new Set(probe.claimIds ?? [])],
    findingIds: [...new Set(probe.findingIds ?? [])],
    expectedTests,
    assertionIds,
    polarity,
  };
}

/**
 * Collect every contract/library/interface NAME defined in the repo (scoped source +
 * test .sol). Used to skip `forge test --match-contract <C>` probes whose target contract
 * does not exist — those run zero tests and exit 0, a FALSE "passed" with no proof signal.
 */
function collectDefinedContracts(
  files: FileContent[],
): Set<string> {
  const names = new Set<string>();
  const re = /(?:abstract\s+)?(?:contract|library|interface)\s+([A-Za-z_]\w*)/g;
  const scan = (content: string): void => {
    let m: RegExpExecArray | null;
    while ((m = re.exec(content)) !== null) names.add(m[1]);
  };
  for (const f of files) scan(f.content);
  return names;
}

function profilePlans(
  protocolMatch: ProtocolMatch | null | undefined,
  targets: InvariantTarget[],
  definedContracts: Set<string>,
  allRepoFiles: string[],
): InvariantProbePlan[] {
  const knownFiles = new Set(allRepoFiles.map((path) => path.replace(/^\.\//u, '')));
  return (protocolMatch?.entry.executableProbes ?? []).map((probe, index) => {
    const text = [probe.name, probe.reason, ...(probe.surfaces ?? []), ...(probe.invariantKeywords ?? [])].join(' ');
    // A `--match-contract <C>` probe whose contract does NOT exist would run zero tests and exit 0
    // (a false "passed"). Mark it non-executable — the executor skips non-executable plans.
    const mcIdx = probe.command.indexOf('--match-contract');
    const wantedContract = mcIdx >= 0 ? probe.command[mcIdx + 1] : undefined;
    const contractMissing = wantedContract !== undefined && !definedContracts.has(wantedContract);
    const scriptCandidate = probe.command[0] === 'node' ? probe.command[1]?.replace(/^\.\//u, '') : undefined;
    const scriptMissing = scriptCandidate !== undefined && !knownFiles.has(scriptCandidate);
    const inferredTargetIds = targetIdsForProbeText(text, targets);
    const targetIds = [...new Set([...(probe.targetIds ?? []), ...inferredTargetIds])];
    const binding = profileBinding(probe);
    const executable = probe.command.length > 0 && !contractMissing && !scriptMissing;
    const missingReason = contractMissing
      ? `no contract '${wantedContract}' in scope`
      : scriptMissing
        ? `no script '${scriptCandidate}' in scope`
        : null;
    return {
      id: `profile-${slugify(probe.name)}-${index + 1}`,
      kind: 'profile-provided',
      runner: runnerForCommand(probe.command),
      command: probe.command,
      targetIds,
      confidence: 0.9,
      reason: missingReason
        ? `${probe.reason} [SKIPPED: ${missingReason} — this probe is a template to author, not a runnable test]`
        : probe.reason,
      source: 'profile',
      executable,
      timeoutMs: probe.timeoutMs,
      artifactKind: executable ? 'executable-test' : 'non-executable-blueprint',
      binding,
      ...(!executable ? {
        nonExecutableReason: missingReason
          ? `The selected profile command is unavailable: ${missingReason}.`
          : 'The profile entry does not declare an executable command.',
      } : {}),
      ...targetPlanMetadata(targetIds, targets),
    };
  });
}

function existingTestPlans(
  files: FileContent[],
  allRepoFiles: string[],
  targets: InvariantTarget[],
  runners: ProbeRunner[],
): InvariantProbePlan[] {
  const loaded = new Map(files.map((file) => [file.path, file.content]));
  const paths = new Set([
    ...files.filter((file) => classifyEvidenceClass(file.path) === 'tests').map((file) => file.path),
    ...allRepoFiles.filter((path) => /(^|\/)(test|tests|__tests__|spec|specs)(\/|$)|\.(test|spec)\.(ts|js|rs|sol)$/i.test(path)),
  ]);

  const plans: InvariantProbePlan[] = [];
  for (const path of paths) {
    const command = commandForExistingTest(path, runners);
    if (!command) continue;
    const text = `${path}\n${loaded.get(path) ?? ''}`;
    const targetIds = targetIdsForProbeText(text, targets);
    const confidence = Math.max(...targetIds.map((id) => {
      const target = targets.find((item) => item.id === id);
      return target ? overlap(text, targetText(target)) : 0;
    }), 0);
    if (confidence < 0.12) continue;
    plans.push({
      id: `existing-${slugify(path)}`,
      kind: 'existing-test',
      runner: command.runner,
      command: command.command,
      targetIds,
      confidence: Math.min(0.85, Math.max(0.25, confidence)),
      reason: `Existing test path/content overlaps invariant target(s): ${targetIds.join(', ')}`,
      source: 'existing-tests',
      executable: true,
      artifactKind: 'executable-test',
      binding: diagnosticBinding(targetIds),
      ...targetPlanMetadata(targetIds, targets),
    });
  }

  return plans.sort((a, b) => b.confidence - a.confidence);
}

function recipePlans(
  targets: InvariantTarget[],
  runners: ProbeRunner[],
): InvariantProbePlan[] {
  return targets.map((target, index) => {
    const recipe = selectGenericProbeRecipe(targetText(target), target.breakSignals);
    const runner = recipe.runnerHints.find((hint) => runners.includes(hint as ProbeRunner)) as ProbeRunner | undefined;
    const regression = target.source === 'regression';
    const lead = target.source === 'lead';
    return {
      id: `recipe-${recipe.id}-${index + 1}`,
      kind: recipe.kind,
      runner: runner ?? runners[0] ?? 'unknown',
      command: [],
      targetIds: [target.id],
      confidence: Math.max(regression ? 0.45 : 0.35, target.discoveryScore ?? 0),
      reason: regression
        ? `Fix-regression check has no matching executable test; use generic recipe "${recipe.title}" to mutate the prior issue into a concrete harness.`
        : lead
          ? `Lead-only probe work item has no matching executable test; use generic recipe "${recipe.title}" to prove or kill the lead without claiming confirmation.`
        : `No matching executable test was selected; use generic recipe "${recipe.title}" to generate a harness.`,
      source: 'generic-recipe',
      recipe,
      executable: false,
      artifactKind: 'non-executable-blueprint',
      binding: diagnosticBinding([target.id]),
      ...targetPlanMetadata([target.id], targets),
      nonExecutableReason: 'No matching executable test/harness was selected from loaded repository context.',
    };
  });
}

function dedupePlans(plans: InvariantProbePlan[]): InvariantProbePlan[] {
  const seenCommands = new Set<string>();
  const seenRecipeTargets = new Set<string>();
  const deduped: InvariantProbePlan[] = [];
  for (const plan of plans) {
    if (plan.command.length > 0) {
      const key = plan.command.join('\u0000');
      if (seenCommands.has(key)) continue;
      seenCommands.add(key);
    } else {
      const key = `${plan.recipe?.id ?? plan.kind}:${plan.targetIds.join(',')}`;
      if (seenRecipeTargets.has(key)) continue;
      seenRecipeTargets.add(key);
    }
    deduped.push(plan);
  }
  return deduped;
}

export function planInvariantProbes(input: PlanInvariantProbesInput): InvariantProbePlan[] {
  if (input.targets.length === 0) return [];
  const runners = detectProbeRunners(input.repoPath, input.files ?? []);
  const definedContracts = collectDefinedContracts(input.files ?? []);
  const plannedTests = [
    ...profilePlans(input.protocolMatch, input.targets, definedContracts, input.allRepoFiles ?? []),
    ...existingTestPlans(input.files ?? [], input.allRepoFiles ?? [], input.targets, runners),
  ]
    .sort((a, b) => b.confidence - a.confidence)
    .map((plan) => bindPlanToScope(plan, input.accessPolicy, input.sealedHarnessFiles));

  // Only a currently runnable, scope-bounded test covers a target. A disabled
  // or unbounded profile entry remains a useful blueprint, but must not
  // suppress generation of the target's explicit fallback work item.
  const covered = new Set(
    plannedTests.filter((plan) => plan.executable).flatMap((plan) => plan.targetIds),
  );
  const uncoveredTargets = input.targets.filter((target) => !covered.has(target.id));
  const recipes = recipePlans(uncoveredTargets, runners)
    .map((plan) => bindPlanToScope(plan, input.accessPolicy, input.sealedHarnessFiles));

  // Keep runnable tests and target-specific fallback recipes ahead of stale
  // profile blueprints so the plan cap cannot turn uncovered targets into a
  // silent dead end.
  return dedupePlans([
    ...plannedTests.filter((plan) => plan.executable),
    ...recipes,
    ...plannedTests.filter((plan) => !plan.executable),
  ]).slice(0, input.maxPlans ?? 16);
}
