import { mkdir, writeFile } from 'fs/promises';
import { join } from 'path';
import { generatedProbesDir } from '../runtime/paths.js';
import type { InvariantTarget } from './targets.js';
import type { InvariantProbePlan, ProbeArtifactKind, ProbeRunner } from './probe-planner.js';
import type { FileContent } from '../types/index.js';

export interface MaterializedProbeArtifact {
  planId: string;
  targetIds: string[];
  kind: string;
  runner: ProbeRunner;
  files: string[];
  executable: boolean;
  artifactKind: ProbeArtifactKind;
  reason: string;
}

export interface MaterializedProbeSet {
  dir: string;
  manifestPath: string;
  artifacts: MaterializedProbeArtifact[];
}

export interface MaterializeInvariantProbeOptions {
  outputDir?: string;
  files?: FileContent[];
}

export interface ProbeSetupHints {
  fixtureFiles: string[];
  testFiles: string[];
  helperFiles: string[];
  targetFiles: string[];
  packageScripts: string[];
}

function slugify(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'probe';
}

function comment(prefix: string, lines: string[]): string {
  return lines.map((line) => `${prefix} ${line}`.trimEnd()).join('\n');
}

function targetSummary(targets: InvariantTarget[]): string[] {
  return targets.map((target) => {
    const score = typeof target.discoveryScore === 'number' ? ` score=${target.discoveryScore.toFixed(2)}` : '';
    const lead = target.leadId ? ` lead=${target.leadId}` : '';
    return `${target.id}${score}${lead}: ${target.property}`;
  });
}

function targetProofSummary(targets: InvariantTarget[]): string[] {
  const lines: string[] = [];
  for (const target of targets) {
    if (target.proofObligations?.length) {
      lines.push(`${target.id} proof obligations:`);
      lines.push(...target.proofObligations.slice(0, 8).map((obligation) =>
        `- [${obligation.kind}/${obligation.status}] ${obligation.question}${obligation.evidence ? ` Evidence: ${obligation.evidence}` : ''}`,
      ));
    }
    if (target.probeExecutableHint) {
      lines.push(`${target.id} next probe hint: ${target.probeExecutableHint}`);
    }
    if (target.scoreBreakdown) {
      lines.push(`${target.id} score breakdown: ${Object.entries(target.scoreBreakdown).map(([k, v]) => `${k}=${Number(v).toFixed(2)}`).join(', ')}`);
    }
  }
  return lines;
}

function recipeSummary(plan: InvariantProbePlan): string[] {
  const recipe = plan.recipe;
  if (!recipe) return [];
  return [
    `Recipe: ${recipe.title} (${recipe.id})`,
    '',
    'Setup:',
    ...recipe.setup.map((item) => `- ${item}`),
    '',
    'Assertions:',
    ...recipe.assertions.map((item) => `- ${item}`),
  ];
}

function discoverSetupHints(plan: InvariantProbePlan, targets: InvariantTarget[], files: FileContent[] = []): ProbeSetupHints {
  const relatedTargets = targets.filter((target) => plan.targetIds.includes(target.id));
  const targetText = relatedTargets
    .flatMap((target) => [target.property, ...target.components, ...target.entrypoints])
    .join(' ')
    .toLowerCase();

  const fixtureFiles = files
    .filter((file) => /(fixture|deploy|setup|helper)/i.test(file.path + '\n' + file.content.slice(0, 2_000)))
    .map((file) => file.path)
    .slice(0, 8);
  const testFiles = files
    .filter((file) => /(^|\/)(test|tests|spec)\//i.test(file.path) || /\.(test|spec)\.(ts|js|rs)$/i.test(file.path) || /\.t\.sol$/i.test(file.path))
    .map((file) => file.path)
    .slice(0, 8);
  const helperFiles = files
    .filter((file) => /(helper|utils?|mock|harness)/i.test(file.path))
    .map((file) => file.path)
    .slice(0, 8);
  const targetFiles = files
    .filter((file) => targetText && targetText.split(/[^a-z0-9_]+/).some((token) => token.length >= 4 && file.path.toLowerCase().includes(token)))
    .map((file) => file.path)
    .slice(0, 8);
  const packageJson = files.find((file) => file.path === 'package.json')?.content;
  const packageScripts: string[] = [];
  if (packageJson) {
    try {
      const parsed = JSON.parse(packageJson) as { scripts?: Record<string, unknown> };
      for (const [name, value] of Object.entries(parsed.scripts ?? {})) {
        if (typeof value === 'string' && /(test|forge|hardhat|vitest|jest|mocha)/i.test(name + ' ' + value)) {
          packageScripts.push(`${name}: ${value}`);
        }
      }
    } catch {
      // Ignore malformed package metadata.
    }
  }

  return { fixtureFiles, testFiles, helperFiles, targetFiles, packageScripts: packageScripts.slice(0, 8) };
}

function setupHintSummary(hints: ProbeSetupHints): string[] {
  const lines: string[] = [];
  const section = (title: string, items: string[]) => {
    if (items.length === 0) return;
    lines.push(title);
    lines.push(...items.map((item) => `- ${item}`));
    lines.push('');
  };
  section('Potential fixture/setup files:', hints.fixtureFiles);
  section('Nearby tests:', hints.testFiles);
  section('Helpers/mocks/harnesses:', hints.helperFiles);
  section('Likely target files:', hints.targetFiles);
  section('Relevant package scripts:', hints.packageScripts);
  return lines;
}

function markdownForPlan(plan: InvariantProbePlan, targets: InvariantTarget[], setupHints: ProbeSetupHints): string {
  const relatedTargets = targets.filter((target) => plan.targetIds.includes(target.id));
  return [
    `# ${plan.id}`,
    '',
    `Kind: ${plan.kind}`,
    `Runner: ${plan.runner}`,
    `Executable now: ${plan.executable ? 'yes' : 'no'}`,
    'Artifact kind: non-executable-blueprint',
    '',
    `Reason: ${plan.reason}`,
    plan.nonExecutableReason ? `Non-executable reason: ${plan.nonExecutableReason}` : '',
    typeof plan.priorityScore === 'number' ? `Lead priority: ${plan.priorityScore.toFixed(2)}` : '',
    '',
    '## Invariant Targets',
    '',
    ...targetSummary(relatedTargets).map((line) => `- ${line}`),
    '',
    '## Lead Proof Context',
    '',
    ...targetProofSummary(relatedTargets),
    '',
    '## Generic Recipe',
    '',
    ...recipeSummary(plan),
    '',
    '## Setup Discovery',
    '',
    ...setupHintSummary(setupHints),
    setupHintSummary(setupHints).length === 0 ? 'No obvious fixture, helper, or existing-test setup files were detected in the loaded context.' : '',
    '',
    '## Materialization Notes',
    '',
    '- This artifact is generated under Argus runtime output, not inside the target repository.',
    '- It is a harness blueprint until target-specific deployment/setup synthesis fills in concrete fixtures and calls.',
    '- A future executable probe should replace placeholders with real setup, actor actions, and assertions.',
    '',
  ].join('\n');
}

function tsSkeleton(plan: InvariantProbePlan, targets: InvariantTarget[], setupHints: ProbeSetupHints): string {
  return [
    comment('//', [
      `Argus generated invariant probe skeleton: ${plan.id}`,
      `Reason: ${plan.reason}`,
      ...targetSummary(targets.filter((target) => plan.targetIds.includes(target.id))),
      ...targetProofSummary(targets.filter((target) => plan.targetIds.includes(target.id))),
      ...recipeSummary(plan),
      ...setupHintSummary(setupHints),
    ]),
    '',
    'describe.skip("Argus generated invariant probe", () => {',
    '  it("materializes the invariant recipe once target setup is synthesized", async () => {',
    '    // TODO: deploy or load target fixture.',
    '    // TODO: execute actor transitions from the selected generic recipe.',
    '    // TODO: assert the invariant target still holds after each transition.',
    '  });',
    '});',
    '',
  ].join('\n');
}

function solSkeleton(plan: InvariantProbePlan, targets: InvariantTarget[], setupHints: ProbeSetupHints): string {
  if (plan.recipe?.id === 'bounded-view-arithmetic') {
    return boundedViewArithmeticSolSkeleton(plan, targets, setupHints);
  }
  return [
    '// SPDX-License-Identifier: UNLICENSED',
    'pragma solidity ^0.8.13;',
    '',
    comment('//', [
      `Argus generated invariant probe skeleton: ${plan.id}`,
      `Reason: ${plan.reason}`,
      ...targetSummary(targets.filter((target) => plan.targetIds.includes(target.id))),
      ...targetProofSummary(targets.filter((target) => plan.targetIds.includes(target.id))),
      ...recipeSummary(plan),
      ...setupHintSummary(setupHints),
    ]),
    '',
    'contract ArgusGeneratedInvariantProbe {',
    '    function testProbeRequiresTargetSetup() public {',
    '        // TODO: import target contracts or interfaces.',
    '        // TODO: build fixture, actor actions, and invariant assertions.',
    '    }',
    '}',
    '',
  ].join('\n');
}

function boundedViewArithmeticSolSkeleton(plan: InvariantProbePlan, targets: InvariantTarget[], setupHints: ProbeSetupHints): string {
  return [
    '// SPDX-License-Identifier: UNLICENSED',
    'pragma solidity ^0.8.13;',
    '',
    'import "forge-std/Test.sol";',
    '',
    comment('//', [
      `Argus generated bounded-view arithmetic probe: ${plan.id}`,
      `Reason: ${plan.reason}`,
      ...targetSummary(targets.filter((target) => plan.targetIds.includes(target.id))),
      ...targetProofSummary(targets.filter((target) => plan.targetIds.includes(target.id))),
      ...recipeSummary(plan),
      ...setupHintSummary(setupHints),
    ]),
    '',
    'contract ArgusBoundedViewArithmeticProbe is Test {',
    '    // BLUEPRINT ONLY: deliberately not named test*/invariant* so Forge cannot',
    '    // report an empty placeholder as a passing executable validation.',
    '    function blueprintPublicPreviewMaxViewsDoNotPanicOnZeroCapacity() public {',
    '        // TODO: deploy/load the target and configure the dependent vault/provider so maxWithdraw/maxRedeem returns 0.',
    '        // TODO: choose a positive requested amount that routes through the reserve-insufficient branch.',
    '        // TODO: call the public preview/max method with vm.expectRevert only for an intentional custom/domain error.',
    '        // TODO: fail the test if the call reverts with Panic(0x12), or if it returns an unbounded/inconsistent value.',
    '    }',
    '',
    '    function _assertNotDivisionByZeroPanic(bytes memory revertData) internal pure {',
    '        bytes4 panicSelector = 0x4e487b71;',
    '        bytes4 selector;',
    '        uint256 panicCode;',
    '        if (revertData.length >= 4) {',
    '            assembly {',
    '                selector := mload(add(revertData, 0x20))',
    '            }',
    '        }',
    '        if (revertData.length >= 36) {',
    '            assembly {',
    '                panicCode := mload(add(revertData, 0x24))',
    '            }',
    '        }',
    '        require(selector != panicSelector || panicCode != 0x12, "ARGUS: division-by-zero panic");',
    '    }',
    '}',
    '',
  ].join('\n');
}

function rustSkeleton(plan: InvariantProbePlan, targets: InvariantTarget[], setupHints: ProbeSetupHints): string {
  return [
    comment('//', [
      `Argus generated invariant probe skeleton: ${plan.id}`,
      `Reason: ${plan.reason}`,
      ...targetSummary(targets.filter((target) => plan.targetIds.includes(target.id))),
      ...targetProofSummary(targets.filter((target) => plan.targetIds.includes(target.id))),
      ...recipeSummary(plan),
      ...setupHintSummary(setupHints),
    ]),
    '',
    '#[test]',
    '#[ignore = "Argus generated skeleton requires target-specific setup synthesis"]',
    'fn argus_generated_invariant_probe() {',
    '    // TODO: initialize target fixture/accounts/state.',
    '    // TODO: execute actor transitions from the selected generic recipe.',
    '    // TODO: assert the invariant target still holds.',
    '}',
    '',
  ].join('\n');
}

function skeletonForPlan(plan: InvariantProbePlan, targets: InvariantTarget[], setupHints: ProbeSetupHints): { filename: string; content: string } {
  const base = slugify(plan.id);
  if (plan.runner === 'foundry') {
    return { filename: `${base}.blueprint.sol`, content: solSkeleton(plan, targets, setupHints) };
  }
  if (plan.runner === 'cargo' || plan.runner === 'anchor') {
    return { filename: `${base}.blueprint.rs`, content: rustSkeleton(plan, targets, setupHints) };
  }
  return { filename: `${base}.blueprint.ts`, content: tsSkeleton(plan, targets, setupHints) };
}

export async function materializeInvariantProbePlans(
  auditId: string,
  plans: InvariantProbePlan[],
  targets: InvariantTarget[],
  options: MaterializeInvariantProbeOptions = {},
): Promise<MaterializedProbeSet> {
  const dir = options.outputDir ?? generatedProbesDir(auditId);
  await mkdir(dir, { recursive: true });

  const artifacts: MaterializedProbeArtifact[] = [];
  for (const plan of plans.filter((candidate) => !candidate.executable)) {
    const base = slugify(plan.id);
    const mdPath = join(dir, `${base}.md`);
    const setupHints = discoverSetupHints(plan, targets, options.files);
    const skeleton = skeletonForPlan(plan, targets, setupHints);
    const skeletonPath = join(dir, skeleton.filename);

    await writeFile(mdPath, markdownForPlan(plan, targets, setupHints), 'utf-8');
    await writeFile(skeletonPath, skeleton.content, 'utf-8');

    artifacts.push({
      planId: plan.id,
      targetIds: plan.targetIds,
      kind: plan.kind,
      runner: plan.runner,
      files: [mdPath, skeletonPath],
      executable: false,
      artifactKind: 'non-executable-blueprint',
      reason: `${plan.reason} [NON-EXECUTABLE BLUEPRINT: target-specific setup and assertions are required]`,
    });
  }

  const manifestPath = join(dir, 'manifest.json');
  await writeFile(manifestPath, JSON.stringify({
    auditId,
    generatedAt: new Date().toISOString(),
    artifacts,
  }, null, 2), 'utf-8');

  return { dir, manifestPath, artifacts };
}
