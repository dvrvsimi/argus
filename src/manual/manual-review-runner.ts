import { createHash } from 'node:crypto';

import { z } from 'zod';

import type { HunterType } from '../agents/hunters.js';
import type { Tracer } from '../trace/tracer.js';
import type { ChainType } from '../types/index.js';
import type { ProviderCallOutcome } from '../providers/outcomes.js';
import { ProviderCallRunner } from '../providers/runner.js';
import type {
  ConcreteProviderName,
  EffortLevel,
  ModelCallOptions,
} from '../providers/types.js';
import {
  appendManualReviewUnit,
  ManualReviewSourcePathSchema,
  ManualReviewUnitResultSchema,
  persistManualReviewCheckpoint,
  serializeManualReviewCheckpoint,
  verifyManualReviewCheckpoint,
  type ManualReviewCheckpoint,
  type ManualReviewUnitResult,
} from './manual-review-checkpoint.js';
import {
  buildManualPromptPacket,
  type ManualPromptComponent,
  type ManualPromptRole,
  type ManualPromptPacket,
} from './manual-prompt-injection.js';

const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;

export const ManualReviewUnitSpecSchema = z.object({
  schemaVersion: z.literal(1),
  unitId: z.string().regex(SAFE_ID),
  objective: z.string().min(1).max(16_384),
  targetFiles: z.array(ManualReviewSourcePathSchema).min(1).max(128),
  targetFunctions: z.array(z.string().min(1).max(512)).max(256),
  invariantIds: z.array(z.string().min(1).max(256)).max(128),
  evidenceHandleIds: z.array(z.string().regex(SAFE_ID)).max(256),
  exclusions: z.array(z.string().min(1).max(4_096)).max(128),
}).strict();

export type ManualReviewUnitSpec = z.infer<typeof ManualReviewUnitSpecSchema>;

export interface ManualReviewLaneRequest {
  runner: ProviderCallRunner;
  auditId: string;
  sourceBundleIdentity: string;
  role: ManualPromptRole;
  contextComponents: ManualPromptComponent[];
  checkpoint: ManualReviewCheckpoint;
  unit: ManualReviewUnitSpec;
  primaryProvider: ConcreteProviderName;
  primaryModel: string;
  fallbackProvider: ConcreteProviderName;
  fallbackModels: Partial<Record<ConcreteProviderName, string>>;
  effort?: EffortLevel;
  checkpointRoot?: string;
  signal?: AbortSignal;
  tracer?: Tracer;
  parentSpanId?: string;
}

export type ManualReviewLaneResult =
  | {
      status: 'completed';
      providerOutcome: ProviderCallOutcome;
      unit: ManualReviewUnitResult;
      checkpoint: ManualReviewCheckpoint;
      checkpointPath?: string;
      promptPacket: ManualPromptPacket;
    }
  | {
      status: 'provider-failure' | 'invalid-output';
      providerOutcome: ProviderCallOutcome;
      checkpoint: ManualReviewCheckpoint;
      checkpointPath?: string;
      diagnostic: string;
      promptPacket: ManualPromptPacket;
    };

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function component(input: {
  auditId: string;
  kind: ManualPromptComponent['kind'];
  name: string;
  bindingId: string;
  content: string;
}): ManualPromptComponent {
  return {
    ...input,
    origin: 'current-run',
    contentSha256: sha256(input.content),
    bytes: Buffer.byteLength(input.content, 'utf8'),
  };
}

function providerRole(role: ManualPromptRole): 'hunter' | 'validator' {
  return role.kind === 'validator' ? 'validator' : 'hunter';
}

function roleLabel(role: ManualPromptRole): string {
  return role.kind === 'validator' ? 'validator' : role.hunter;
}

function assertContextComponents(
  request: Pick<ManualReviewLaneRequest, 'auditId' | 'sourceBundleIdentity' | 'contextComponents'>,
): void {
  const forbiddenKinds = new Set<ManualPromptComponent['kind']>([
    'current-run-candidates',
    'review-checkpoint',
    'probe-specification',
    'role-directive',
  ]);
  for (const entry of request.contextComponents) {
    if (forbiddenKinds.has(entry.kind)) {
      throw new Error(`manual review context cannot pre-populate dynamic component '${entry.kind}'`);
    }
    if (entry.auditId !== request.auditId || entry.origin !== 'current-run') {
      throw new Error('manual review context contains cross-audit material');
    }
  }
  const sourceBundles = request.contextComponents.filter((entry) => entry.kind === 'source-bundle');
  if (
    sourceBundles.length !== 1 ||
    sourceBundles[0].bindingId !== request.sourceBundleIdentity
  ) {
    throw new Error('manual review requires exactly one correctly bound source bundle');
  }
}

export async function buildManualReviewUnitPacket(
  request: Omit<ManualReviewLaneRequest, 'runner' | 'primaryProvider' | 'primaryModel' | 'fallbackProvider' | 'fallbackModels' | 'effort' | 'checkpointRoot' | 'signal' | 'tracer' | 'parentSpanId'>,
): Promise<ManualPromptPacket> {
  assertContextComponents(request);
  const checkpoint = verifyManualReviewCheckpoint(request.checkpoint);
  const unit = ManualReviewUnitSpecSchema.parse(request.unit);
  if (
    checkpoint.auditId !== request.auditId ||
    checkpoint.sourceBundleIdentity !== request.sourceBundleIdentity
  ) {
    throw new Error('manual review checkpoint does not match the active audit source');
  }
  if (!checkpoint.remainingUnitIds.includes(unit.unitId)) {
    throw new Error('manual review unit is not open in the active checkpoint');
  }
  const checkpointContent = serializeManualReviewCheckpoint(checkpoint);
  const unitContent = JSON.stringify({
    ...unit,
    auditId: request.auditId,
    sourceBundleIdentity: request.sourceBundleIdentity,
    baseCheckpointSha256: checkpoint.checkpointSha256,
  });
  const directive = [
    'Review only the declared unit and supplied source material.',
    'Return one JSON object matching the output schema.',
    'Use canonical candidate status values from the schema.',
    'Do not claim executable confirmation; cite only supplied evidence-handle IDs.',
    'A complete status means the declared unit was assessed, not that the protocol is vulnerability-free.',
  ].join(' ');
  const outputSchema = z.toJSONSchema(ManualReviewUnitResultSchema) as Record<string, unknown>;
  return buildManualPromptPacket({
    auditId: request.auditId,
    sourceBundleIdentity: request.sourceBundleIdentity,
    role: request.role,
    components: [
      ...request.contextComponents,
      component({
        auditId: request.auditId,
        kind: 'review-checkpoint',
        name: 'review_checkpoint',
        bindingId: checkpoint.checkpointSha256,
        content: checkpointContent,
      }),
      component({
        auditId: request.auditId,
        kind: 'probe-specification',
        name: 'review_unit',
        bindingId: sha256(unitContent),
        content: unitContent,
      }),
      component({
        auditId: request.auditId,
        kind: 'role-directive',
        name: 'checkpoint_contract',
        bindingId: sha256(directive),
        content: directive,
      }),
    ],
    outputSchema,
  });
}

function parseCompletedUnit(
  text: string,
  expected: {
    auditId: string;
    sourceBundleIdentity: string;
    checkpointSha256: string;
    unitId: string;
  },
): ManualReviewUnitResult {
  const parsed = ManualReviewUnitResultSchema.parse(JSON.parse(text) as unknown);
  if (
    parsed.auditId !== expected.auditId ||
    parsed.sourceBundleIdentity !== expected.sourceBundleIdentity ||
    parsed.baseCheckpointSha256 !== expected.checkpointSha256 ||
    parsed.unitId !== expected.unitId
  ) {
    throw new Error('manual review provider output has stale or substituted bindings');
  }
  return parsed;
}

function boundedDiagnostic(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.replace(/[\r\n\t]+/gu, ' ').slice(0, 512);
}

export async function runManualReviewUnit(
  request: ManualReviewLaneRequest,
): Promise<ManualReviewLaneResult> {
  const routing = request.runner.getConfigSnapshot();
  if (request.primaryProvider === request.fallbackProvider) {
    throw new Error('manual review primary and fallback providers must be distinct');
  }
  if (
    routing.refusalFallback !== true ||
    routing.refusalFallbackProvider !== request.fallbackProvider
  ) {
    throw new Error('manual review refusal fallback is not pinned to the declared provider');
  }
  if (
    routing.providerFallback !== true ||
    routing.providerFallbackProvider !== request.fallbackProvider
  ) {
    throw new Error('manual review failure fallback is not pinned to the declared provider');
  }
  if (!request.fallbackModels[request.fallbackProvider]) {
    throw new Error('manual review fallback provider has no declared role model');
  }
  const checkpoint = verifyManualReviewCheckpoint(request.checkpoint);
  const unit = ManualReviewUnitSpecSchema.parse(request.unit);
  const callName = `manual_${roleLabel(request.role)}_${unit.unitId}_s${checkpoint.sequence}`;
  const builtPacket = await buildManualReviewUnitPacket(request);
  const promptPacket: ManualPromptPacket = { ...builtPacket, providerCallName: callName };
  const baseCheckpointPath = request.checkpointRoot
    ? await persistManualReviewCheckpoint(request.checkpointRoot, checkpoint)
    : undefined;
  const options: ModelCallOptions = {
    prompt: promptPacket.variableTail || promptPacket.cacheableUserPrefix,
    ...(promptPacket.variableTail
      ? { cacheableUserPrefix: promptPacket.cacheableUserPrefix }
      : {}),
    systemPrompt: promptPacket.systemPrompt,
    model: request.primaryModel,
    callName,
    maxTurns: 1,
    effort: request.effort ?? 'high',
    outputSchema: promptPacket.outputSchema,
    promptComponents: promptPacket.promptComponents,
    signal: request.signal,
  };
  const run = await request.runner.runForResult(
    {
      role: providerRole(request.role),
      providerMode: 'strict',
      requestedProvider: request.primaryProvider,
      requestedModel: request.primaryModel,
      // The initial model is already resolved for the primary provider. A
      // fallback uses the explicitly supplied provider-native model map.
      modelSource: 'role-default',
      fallbackModels: request.fallbackModels,
      requirements: { structuredOutput: true, effort: request.effort ?? 'high' },
      sideEffectClass: 'none',
    },
    options,
    request.tracer,
    request.parentSpanId,
  );
  const attemptManifests = run.outcome.attempts
    .map((attempt) => attempt.promptManifest?.id)
    .filter((id): id is string => id !== undefined);
  if (
    attemptManifests.length !== run.outcome.attempts.length ||
    attemptManifests.some((id) => id !== promptPacket.promptManifest.id)
  ) {
    return {
      status: 'invalid-output',
      providerOutcome: run.outcome,
      checkpoint,
      ...(baseCheckpointPath ? { checkpointPath: baseCheckpointPath } : {}),
      diagnostic: 'manual review prompt manifest drifted between provider attempts',
      promptPacket,
    };
  }
  if (run.outcome.kind !== 'completed') {
    return {
      status: 'provider-failure',
      providerOutcome: run.outcome,
      checkpoint,
      ...(baseCheckpointPath ? { checkpointPath: baseCheckpointPath } : {}),
      diagnostic: `manual review unit did not complete: ${run.outcome.failure.kind}`,
      promptPacket,
    };
  }
  try {
    const completedUnit = parseCompletedUnit(run.outcome.result.text, {
      auditId: request.auditId,
      sourceBundleIdentity: request.sourceBundleIdentity,
      checkpointSha256: checkpoint.checkpointSha256,
      unitId: unit.unitId,
    });
    const nextCheckpoint = appendManualReviewUnit(checkpoint, completedUnit);
    const checkpointPath = request.checkpointRoot
      ? await persistManualReviewCheckpoint(request.checkpointRoot, nextCheckpoint)
      : undefined;
    return {
      status: 'completed',
      providerOutcome: run.outcome,
      unit: completedUnit,
      checkpoint: nextCheckpoint,
      ...(checkpointPath ? { checkpointPath } : {}),
      promptPacket,
    };
  } catch (error) {
    return {
      status: 'invalid-output',
      providerOutcome: run.outcome,
      checkpoint,
      ...(baseCheckpointPath ? { checkpointPath: baseCheckpointPath } : {}),
      diagnostic: `manual review output rejected: ${boundedDiagnostic(error)}`,
      promptPacket,
    };
  }
}

export function manualHunterRole(chain: ChainType, hunter: HunterType): ManualPromptRole {
  return { kind: 'hunter', chain, hunter };
}
