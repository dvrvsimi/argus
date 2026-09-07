import { isAbsolute, sep } from 'node:path';

import { z } from 'zod';
import { isNormalizedSourceInventoryPath } from '../inspection/source-inventory.js';

export const SHA256_HEX = /^[a-f0-9]{64}$/u;
const SAFE_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/u;
const SAFE_ENV_NAME = /^[A-Z][A-Z0-9_]{0,63}$/u;
const FORBIDDEN_OUTPUT_SEGMENTS = new Set(['reports', 'manual-run', '.argus-runtime', 'memory']);

const absolutePath = z.string().min(1).max(4096).refine((value) => isAbsolute(value), 'path must be absolute');
const relativePath = z.string().min(1).max(4096).superRefine((value, ctx) => {
  if (isAbsolute(value) || value.includes('\0') || value.split(/[\\/]/u).includes('..')) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'path must be relative and non-escaping' });
  }
});

export const IdentityFileSchema = z.object({
  path: relativePath,
  bytes: z.number().int().nonnegative(),
  sha256: z.string().regex(SHA256_HEX),
}).strict();

export const RootIdentitySchema = z.object({
  root: absolutePath,
  expectedSha256: z.string().regex(SHA256_HEX),
  files: z.array(IdentityFileSchema).min(1).max(20_000),
  /** Explicit directory pins, including empty directories. File parents remain implied. */
  directories: z.array(z.string().min(1).max(4096).refine(isNormalizedSourceInventoryPath))
    .max(20_000).optional(),
}).strict();

export const HarnessIdentitySchema = z.object({
  root: absolutePath,
  expectedSha256: z.string().regex(SHA256_HEX),
}).strict();

export const ExecutablePinSchema = z.object({
  path: absolutePath,
  sha256: z.string().regex(SHA256_HEX),
}).strict();

const sandboxActionSchema = z.object({
  kind: z.literal('sandbox'),
  runner: z.literal('foundry'),
  command: ExecutablePinSchema,
  allowedExecutables: z.array(ExecutablePinSchema).min(1).max(16),
  args: z.array(z.string().max(4096)).max(256),
  cwdRole: z.enum(['harness', 'scratch']),
  env: z.record(z.string().regex(SAFE_ENV_NAME), z.string().max(4096)).optional(),
  timeoutMs: z.number().int().min(1_000).max(30 * 60_000),
  outputFiles: z.array(relativePath).max(128).optional(),
}).strict();

const profileValidationActionSchema = z.object({
  kind: z.literal('profile-validation'),
  profilePaths: z.array(absolutePath).min(1).max(64),
}).strict();

const syntheticFixtureActionSchema = z.object({
  kind: z.literal('synthetic-fixture'),
  stdoutSentinel: z.string().max(4096).optional(),
  stderrSentinel: z.string().max(4096).optional(),
  probeEnvNames: z.array(z.string().regex(SAFE_ENV_NAME)).max(32).optional(),
  probeWorkerTemporaryRoot: z.boolean().optional(),
  mutateRelativeTargetFile: relativePath.optional(),
  resultMode: z.enum(['valid', 'malformed', 'missing']).default('valid'),
}).strict();

export const ResearchActionSchema = z.discriminatedUnion('kind', [
  sandboxActionSchema,
  profileValidationActionSchema,
  syntheticFixtureActionSchema,
]);

export const ResearchWatchmanPlanSchema = z.object({
  schemaVersion: z.literal(1),
  taskId: z.string().regex(SAFE_ID),
  action: ResearchActionSchema,
  targetIdentity: RootIdentitySchema.optional(),
  harnessIdentity: HarnessIdentitySchema.optional(),
  forbiddenRoots: z.array(absolutePath).max(32).default([]),
  outputParent: absolutePath.superRefine((value, ctx) => {
    const segments = value.split(sep).map((segment) => segment.toLowerCase());
    if (segments.some((segment) => FORBIDDEN_OUTPUT_SEGMENTS.has(segment))) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'output parent is a forbidden artifact root' });
    }
  }),
  limits: z.object({
    maxDoerOutputBytes: z.number().int().min(1).max(64 * 1024 * 1024).default(16 * 1024 * 1024),
    maxArtifactBytes: z.number().int().min(1).max(512 * 1024 * 1024).default(64 * 1024 * 1024),
    maxArtifacts: z.number().int().min(1).max(512).default(128),
  }).strict().default({
    maxDoerOutputBytes: 16 * 1024 * 1024,
    maxArtifactBytes: 64 * 1024 * 1024,
    maxArtifacts: 128,
  }),
}).strict().superRefine((plan, ctx) => {
  if (plan.action.kind === 'sandbox' && (!plan.targetIdentity || !plan.harnessIdentity)) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['targetIdentity'], message: 'sandbox action requires target and harness identities' });
  }
  if (plan.action.kind !== 'sandbox' && (plan.targetIdentity === undefined) !== (plan.harnessIdentity === undefined)) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['harnessIdentity'], message: 'target and harness identities must be supplied together' });
  }
});

export const ArtifactHandleSchema = z.object({
  role: z.enum(['stdout', 'stderr', 'sandbox-evidence', 'declared-output', 'doer-result']),
  path: absolutePath,
  bytes: z.number().int().nonnegative(),
  sha256: z.string().regex(SHA256_HEX),
}).strict();

const identityObservationSchema = z.object({
  expectedSha256: z.string().regex(SHA256_HEX),
  beforeSha256: z.string().regex(SHA256_HEX),
  afterSha256: z.string().regex(SHA256_HEX),
}).strict();

const sandboxDiagnosticSchema = z.enum([
  'complete',
  'sandbox-unavailable',
  'identity-preflight',
  'root-resolution',
  'executable-policy',
  'argument-policy',
  'root-policy',
  'writable-root-policy',
  'sandbox-process',
  'sandbox-process-failed',
  'target-drift',
  'harness-drift',
  'root-drift',
  'toolchain-drift',
  'output-limit',
  'internal-boundary-error',
]);

export const DoerResultSchema = z.object({
  schemaVersion: z.literal(1),
  taskId: z.string().regex(SAFE_ID),
  pid: z.number().int().positive(),
  action: z.enum(['sandbox', 'profile-validation', 'synthetic-fixture']),
  status: z.enum(['ok', 'failed', 'rejected']),
  diagnostic: z.enum([
    'complete',
    'profile-invalid',
    'identity-preflight',
    'sandbox-unavailable',
    'sandbox-failed',
    'output-invalid',
    'action-cancelled',
    'fixture-complete',
  ]),
  exitCode: z.number().int().nullable(),
  targetIdentity: identityObservationSchema.optional(),
  harnessIdentity: identityObservationSchema.optional(),
  metrics: z.record(z.string(), z.number().finite()).default({}),
  artifacts: z.array(ArtifactHandleSchema).max(512).default([]),
  sandboxDiagnostic: sandboxDiagnosticSchema.optional(),
  sandbox: z.object({
    diagnostic: z.string().min(1).max(128),
    executableSha256: z.string().regex(SHA256_HEX),
    profileSha256: z.string().regex(SHA256_HEX),
    invocationSha256: z.string().regex(SHA256_HEX),
    environmentSha256: z.string().regex(SHA256_HEX),
    toolchainManifest: z.array(ExecutablePinSchema).min(1).max(32),
  }).strict().optional(),
}).strict().superRefine((result, ctx) => {
  if (result.action === 'sandbox' && !result.sandboxDiagnostic) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['sandboxDiagnostic'], message: 'sandbox result requires a bounded diagnostic' });
  }
  if (result.action === 'sandbox' && result.status === 'ok' && (!result.sandbox || result.sandboxDiagnostic !== 'complete')) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['sandbox'], message: 'successful sandbox result requires complete attestation' });
  }
});

export const WatchmanSummarySchema = z.object({
  schemaVersion: z.literal(1),
  taskId: z.string().regex(SAFE_ID),
  status: z.enum(['ok', 'failed', 'rejected']),
  diagnostic: z.enum([
    'complete',
    'plan-invalid',
    'preflight-rejected',
    'doer-timeout',
    'doer-output-limit',
    'doer-process-failed',
    'doer-result-invalid',
    'postflight-drift',
    'runtime-drift',
    'artifact-invalid',
    'action-failed',
  ]),
  executionRoot: absolutePath,
  watchmanPid: z.number().int().positive(),
  doerPid: z.number().int().positive().nullable(),
  doerExitCode: z.number().int().nullable(),
  durationMs: z.number().int().nonnegative(),
  identitiesStable: z.boolean(),
  nodeExecutableSha256: z.string().regex(SHA256_HEX),
  doerRuntimeSha256: z.string().regex(SHA256_HEX),
  metrics: z.record(z.string(), z.number().finite()),
  artifacts: z.array(ArtifactHandleSchema).max(512),
}).strict();

export type ResearchWatchmanPlan = z.infer<typeof ResearchWatchmanPlanSchema>;
export type ResearchAction = z.infer<typeof ResearchActionSchema>;
export type RootIdentity = z.infer<typeof RootIdentitySchema>;
export type DoerResult = z.infer<typeof DoerResultSchema>;
export type ArtifactHandle = z.infer<typeof ArtifactHandleSchema>;
export type WatchmanSummary = z.infer<typeof WatchmanSummarySchema>;
