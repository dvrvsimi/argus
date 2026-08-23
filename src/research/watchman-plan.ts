import { createHash } from 'node:crypto';
import { readFile, rename, writeFile } from 'node:fs/promises';
import { basename, dirname, resolve } from 'node:path';

import { z } from 'zod';

import {
  IdentityFileSchema,
  ResearchWatchmanPlanSchema,
  SHA256_HEX,
  type ResearchWatchmanPlan,
} from './watchman-schema.js';

const bindingSummarySchema = z.object({
  target: z.string().min(1).max(64),
  executionRoot: z.string().min(1),
  targetIdentity: z.object({
    sha256: z.string().regex(SHA256_HEX),
    files: z.array(IdentityFileSchema).min(1).max(20_000),
    bytes: z.number().int().nonnegative(),
  }).strict(),
  harnessSha256: z.string().regex(SHA256_HEX),
  rootManifest: z.array(z.object({
    role: z.enum(['target', 'harness', 'build', 'scratch', 'evidence']),
    path: z.string().min(1),
  }).passthrough()).length(5),
  toolchainManifest: z.array(z.object({
    path: z.string().min(1),
    sha256: z.string().regex(SHA256_HEX),
  }).passthrough()).min(2).max(16),
}).passthrough();

export async function sandboxBuildPlanFromBinding(input: {
  bindingSummaryPath: string;
  forbiddenRoots: string[];
  taskId: string;
}): Promise<ResearchWatchmanPlan> {
  const parsed = bindingSummarySchema.parse(JSON.parse(await readFile(resolve(input.bindingSummaryPath), 'utf8')) as unknown);
  const targetRoot = parsed.rootManifest.find((entry) => entry.role === 'target')?.path;
  const harnessRoot = parsed.rootManifest.find((entry) => entry.role === 'harness')?.path;
  if (!targetRoot || !harnessRoot) throw new Error('binding summary omits target or harness root');
  const toolchain = parsed.toolchainManifest.map(({ path, sha256 }) => ({ path, sha256 }));
  const forge = toolchain.find((pin) => basename(pin.path) === 'forge');
  const compiler = toolchain.find((pin) => /^solc(?:-|$)/u.test(basename(pin.path)));
  if (!forge || !compiler) throw new Error('binding summary omits forge or compiler pin');

  return ResearchWatchmanPlanSchema.parse({
    schemaVersion: 1,
    taskId: input.taskId,
    action: {
      kind: 'sandbox',
      runner: 'foundry',
      command: forge,
      allowedExecutables: toolchain,
      args: [
        'build',
        '--offline',
        '--root', '{HARNESS_ROOT}',
        '--out', '{BUILD_ROOT}/out',
        '--cache-path', '{BUILD_ROOT}/cache',
        '--use', compiler.path,
        '--build-info',
        '--build-info-path', '{BUILD_ROOT}/build-info',
      ],
      cwdRole: 'harness',
      env: {
        FOUNDRY_OFFLINE: 'true',
        FOUNDRY_AUTO_DETECT_SOLC: 'false',
        FOUNDRY_SOLC: compiler.path,
        FOUNDRY_OUT: '{BUILD_ROOT}/out',
        FOUNDRY_CACHE_PATH: '{BUILD_ROOT}/cache',
        FOUNDRY_BUILD_INFO_PATH: '{BUILD_ROOT}/build-info',
      },
      timeoutMs: 120_000,
    },
    targetIdentity: {
      root: targetRoot,
      expectedSha256: parsed.targetIdentity.sha256,
      files: parsed.targetIdentity.files,
    },
    harnessIdentity: { root: harnessRoot, expectedSha256: parsed.harnessSha256 },
    forbiddenRoots: input.forbiddenRoots,
    outputParent: dirname(parsed.executionRoot),
    limits: {
      maxDoerOutputBytes: 16 * 1024 * 1024,
      maxArtifactBytes: 128 * 1024 * 1024,
      maxArtifacts: 128,
    },
  });
}

export function profileValidationPlan(input: {
  profilePaths: string[];
  outputParent: string;
  taskId: string;
}): ResearchWatchmanPlan {
  return ResearchWatchmanPlanSchema.parse({
    schemaVersion: 1,
    taskId: input.taskId,
    action: { kind: 'profile-validation', profilePaths: input.profilePaths.map((path) => resolve(path)) },
    forbiddenRoots: [],
    outputParent: resolve(input.outputParent),
    limits: { maxDoerOutputBytes: 1024 * 1024, maxArtifactBytes: 4 * 1024 * 1024, maxArtifacts: 32 },
  });
}

export async function writeWatchmanPlan(path: string, plan: ResearchWatchmanPlan): Promise<{ path: string; sha256: string }> {
  const canonicalPlan = ResearchWatchmanPlanSchema.parse(plan);
  const content = `${JSON.stringify(canonicalPlan, null, 2)}\n`;
  const output = resolve(path);
  const temporary = `${output}.tmp`;
  await writeFile(temporary, content, { mode: 0o600 });
  await rename(temporary, output);
  return { path: output, sha256: createHash('sha256').update(content).digest('hex') };
}
