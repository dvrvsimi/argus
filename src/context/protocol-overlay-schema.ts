import { z } from 'zod';

const evidenceKindSchema = z.enum([
  'dependency',
  'import',
  'symbol',
  'configuration',
  'runtime-interface',
]);

const overlaySourceSchema = z.object({
  kind: z.enum(['pinned-source', 'program-scope', 'project-documentation']),
  reference: z.string().min(1),
  pinnedRevision: z.string().min(1).optional(),
  sha256: z.string().regex(/^[a-f0-9]{64}$/u).optional(),
}).strict();

const activationEvidenceSchema = z.object({
  kind: evidenceKindSchema,
  values: z.array(z.string().min(1)).min(1),
}).strict();

const integrationCheckSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1),
  check: z.string().min(1),
  surfaces: z.array(z.string().min(1)).min(1),
  hunters: z.array(z.string().min(1)).min(1),
  requiredEvidence: z.array(z.enum([
    'downstream-source',
    'arc-interface',
    'arc-runtime',
    'deployment-config',
    'local-reproduction',
  ])).min(1),
  falsifiers: z.array(z.string().min(1)).min(1),
}).strict();

const hunterAssignmentSchema = z.object({
  hunter: z.string().min(1),
  goal: z.string().min(1),
  checkIds: z.array(z.string().min(1)).min(1),
}).strict();

const compositionPathSchema = z.object({
  id: z.string().min(1),
  stages: z.array(z.string().min(1)).min(2),
  invariant: z.string().min(1),
  requiredEvidence: z.array(z.string().min(1)).min(1),
}).strict();

export const ProtocolOverlaySchema = z.object({
  schemaVersion: z.literal(1),
  id: z.string().min(1),
  displayName: z.string().min(1),
  overlayKind: z.literal('downstream-integration'),
  platformProfileId: z.string().min(1),
  activation: z.object({
    targetKind: z.literal('downstream-product'),
    explicitOptInRequired: z.literal(true),
    forbiddenPrimaryProfileIds: z.array(z.string().min(1)).min(1),
    requireAny: z.array(activationEvidenceSchema).min(1),
    minimumDistinctEvidenceKinds: z.number().int().min(1),
  }).strict(),
  provenance: z.object({
    asOf: z.string().min(1),
    behaviorClaimPrecedence: z.literal('pinned-source'),
    sources: z.array(overlaySourceSchema).min(1),
  }).strict(),
  trustBoundaries: z.array(z.string().min(1)).min(1),
  invariants: z.array(z.string().min(1)).min(1),
  integrationChecks: z.array(integrationCheckSchema).min(1),
  hunterAssignments: z.array(hunterAssignmentSchema).min(1),
  compositionPaths: z.array(compositionPathSchema).min(1),
  falsePositiveControls: z.array(z.string().min(1)).min(1),
}).strict().superRefine((overlay, ctx) => {
  const checkIds = new Set<string>();
  for (const [index, check] of overlay.integrationChecks.entries()) {
    if (checkIds.has(check.id)) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['integrationChecks', index, 'id'], message: 'duplicate check id' });
    }
    checkIds.add(check.id);
  }
  for (const [assignmentIndex, assignment] of overlay.hunterAssignments.entries()) {
    for (const [checkIndex, checkId] of assignment.checkIds.entries()) {
      if (!checkIds.has(checkId)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['hunterAssignments', assignmentIndex, 'checkIds', checkIndex],
          message: 'references an unknown integration check',
        });
      }
    }
  }
  if (!overlay.activation.forbiddenPrimaryProfileIds.includes(overlay.platformProfileId)) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['activation', 'forbiddenPrimaryProfileIds'],
      message: 'the platform core profile must be forbidden as a primary overlay target',
    });
  }
});

export type ProtocolOverlay = z.infer<typeof ProtocolOverlaySchema>;

