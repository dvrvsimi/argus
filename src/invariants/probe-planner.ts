import { existsSync } from 'fs';
import { join } from 'path';
import type { ExecutableProbeEntry, ProtocolMatch } from '../context/protocol-context.js';
import { classifyEvidenceClass } from '../context/surface-context.js';
import type { ChainType, FileContent, Framework } from '../types/index.js';
import type { InvariantTarget } from './targets.js';
import { selectGenericProbeRecipe, type GenericProbeRecipe } from './probe-recipes.js';

export type ProbePlanKind =
  | 'profile-provided'
  | 'existing-test'
  | 'generated-unit-test'
  | 'generated-invariant-test'
  | 'generated-fuzz-test'
  | 'generated-fork-test'
  | 'static-only';

export type ProbeRunner = 'hardhat' | 'foundry' | 'cargo' | 'anchor' | 'npm' | 'unknown';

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
    : targets.slice(0, 3).map((target) => target.id);
}

function profilePlans(
  protocolMatch: ProtocolMatch | null | undefined,
  targets: InvariantTarget[],
): InvariantProbePlan[] {
  return (protocolMatch?.entry.executableProbes ?? []).map((probe, index) => {
    const text = [probe.name, probe.reason, ...(probe.surfaces ?? []), ...(probe.invariantKeywords ?? [])].join(' ');
    return {
      id: `profile-${slugify(probe.name)}-${index + 1}`,
      kind: 'profile-provided',
      runner: runnerForCommand(probe.command),
      command: probe.command,
      targetIds: targetIdsForProbeText(text, targets),
      confidence: 0.9,
      reason: probe.reason,
      source: 'profile',
      executable: probe.command.length > 0,
      timeoutMs: probe.timeoutMs,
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
    return {
      id: `recipe-${recipe.id}-${index + 1}`,
      kind: recipe.kind,
      runner: runner ?? runners[0] ?? 'unknown',
      command: [],
      targetIds: [target.id],
      confidence: regression ? 0.45 : 0.35,
      reason: regression
        ? `Fix-regression check has no matching executable test; use generic recipe "${recipe.title}" to mutate the prior issue into a concrete harness.`
        : `No matching executable test was selected; use generic recipe "${recipe.title}" to generate a harness.`,
      source: 'generic-recipe',
      recipe,
      executable: false,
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
  const executable = [
    ...profilePlans(input.protocolMatch, input.targets),
    ...existingTestPlans(input.files ?? [], input.allRepoFiles ?? [], input.targets, runners),
  ].sort((a, b) => b.confidence - a.confidence);

  const covered = new Set(executable.flatMap((plan) => plan.targetIds));
  const uncoveredTargets = input.targets.filter((target) => !covered.has(target.id));
  const recipes = recipePlans(uncoveredTargets, runners);

  return dedupePlans([...executable, ...recipes])
    .slice(0, input.maxPlans ?? 16);
}

export function planToExecutableProbe(plan: InvariantProbePlan): ExecutableProbeEntry | null {
  if (!plan.executable || plan.command.length === 0) return null;
  return {
    name: plan.id,
    command: plan.command,
    reason: plan.reason,
    invariantKeywords: plan.targetIds,
  };
}
