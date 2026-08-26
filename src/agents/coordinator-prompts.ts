import {
  type HunterType,
  type PriorCandidate,
} from './hunters.js';
import type { AuditContext } from '../types/index.js';
import type { ProtocolMatch, SpecificCheckEntry } from '../context/protocol-context.js';
import { coerceStringArray } from '../utils/coerce.js';
import { buildProtocolClaimContextBlock } from '../context/hunter-preamble.js';
import type { ProtocolContextProjection } from '../context/protocol-context-router.js';

export interface HunterPayload {
  prompt: string;
  cacheablePrefix: string;
  variableTail: string;
}

/** Render the assignment authored for one hunter in the matched protocol profile. */
export function buildProfileHunterAssignmentSegment(
  hunterType: HunterType,
  match: ProtocolMatch | null | undefined,
): string {
  const aliases = hunterType === 'chain-hunter' || hunterType === 'path-hunter'
    ? new Set(['chain-hunter', 'path-hunter'])
    : new Set([hunterType]);
  const assignments = (match?.entry.hunterAssignments ?? []).filter((assignment) =>
    aliases.has(assignment.hunter),
  );
  if (assignments.length === 0) return '';

  const lines = ['<profile_hunter_assignment>'];
  for (const assignment of assignments) {
    const goal = assignment.goal ?? assignment.focus ?? '';
    lines.push(`  <hunter>${escapeXml(assignment.hunter)}</hunter>`);
    if (goal) lines.push(`  <goal>${escapeXml(goal)}</goal>`);
    const inputs = coerceStringArray(assignment.playbookInputs);
    if (inputs.length > 0) {
      lines.push(`  <playbook_inputs>${inputs.map(escapeXml).join(' | ')}</playbook_inputs>`);
    }
    const passes = coerceStringArray(assignment.passes);
    if (passes.length > 0) {
      lines.push(`  <required_passes>${passes.map(escapeXml).join(' | ')}</required_passes>`);
    }
    const checkIds = coerceStringArray(assignment.checkIds);
    if (checkIds.length > 0) {
      lines.push(`  <assigned_checks>${checkIds.map(escapeXml).join(' | ')}</assigned_checks>`);
    }
  }
  lines.push('</profile_hunter_assignment>');
  return lines.join('\n');
}

/** Render only the authored checks assigned to one ordinary hunter. */
export function buildProfileSpecificCheckSegment(
  hunterType: HunterType,
  match: ProtocolMatch | null | undefined,
): string {
  const aliases = hunterType === 'chain-hunter' || hunterType === 'path-hunter'
    ? new Set(['chain-hunter', 'path-hunter'])
    : new Set([hunterType]);
  const assignedIds = new Set((match?.entry.hunterAssignments ?? [])
    .filter((assignment) => aliases.has(assignment.hunter))
    .flatMap((assignment) => coerceStringArray(assignment.checkIds)));
  const checks = (match?.entry.specificChecks ?? []).filter((check): check is SpecificCheckEntry => {
    if (typeof check === 'string') return false;
    return (check.id !== undefined && assignedIds.has(check.id)) ||
      (check.hunters ?? []).some((hunter) => aliases.has(hunter));
  });
  if (checks.length === 0) return '';

  const lines = ['<profile_specific_checks>'];
  for (const check of checks) {
    lines.push(`  <check id="${escapeXml(check.id ?? '')}" title="${escapeXml(check.title ?? '')}">`);
    lines.push(`    <action>${escapeXml(check.check)}</action>`);
    if (check.requiredEvidence?.length) {
      lines.push(`    <required_evidence>${check.requiredEvidence.map(escapeXml).join(' | ')}</required_evidence>`);
    }
    if (check.falsifiers?.length) {
      lines.push(`    <falsifiers>${check.falsifiers.map(escapeXml).join(' | ')}</falsifiers>`);
    }
    lines.push('  </check>');
  }
  lines.push('</profile_specific_checks>');
  return lines.join('\n');
}

/** Compact protocol context for legacy targeted microtasks. */
export function buildLegacyTargetedProtocolContextSegment(
  hunterType: HunterType,
  match: ProtocolMatch | null | undefined,
): string {
  if (!match) return '';
  return [
    '<targeted_protocol_context>',
    `  <protocol>${escapeXml(match.entry.displayName)}</protocol>`,
    `  <type>${escapeXml(match.entry.type)}</type>`,
    `  <trust_model>${escapeXml(match.entry.trustModel)}</trust_model>`,
    buildProfileHunterAssignmentSegment(hunterType, match),
    buildProfileSpecificCheckSegment(hunterType, match),
    '</targeted_protocol_context>',
  ].filter(Boolean).join('\n');
}

export const RELATIONAL_UNAVAILABLE_DIRECTIVE =
  '<relational_context_unavailable>The relational graph was unavailable for this audit (pre-flight failed or produced an empty graph). Do NOT cite graph edges. Instead, read source files directly via the Read tool to trace cross-contract chains. Each chain step must cite a specific file:line, not a graph edge.</relational_context_unavailable>';

export function stripLegacyGraphBlocks(preamble: string): string {
  return preamble
    .replace(/<call_graph>[\s\S]*?<\/call_graph>\s*/g, '')
    .replace(/<state_dependencies>[\s\S]*?<\/state_dependencies>\s*/g, '');
}

export function buildChainHunterRelationalSegment(
  hunterType: string,
  context: AuditContext,
): { directive: string; slice: string } {
  const isChainOrPath = hunterType === 'chain-hunter' || hunterType === 'path-hunter';
  if (!isChainOrPath) {
    return {
      directive: '',
      slice: context.relationalContextByHunter?.[hunterType]?.injectionText ?? '',
    };
  }
  if (context.relationalAvailable === false) {
    return { directive: RELATIONAL_UNAVAILABLE_DIRECTIVE, slice: '' };
  }
  return {
    directive: '',
    slice: context.relationalContextByHunter?.[hunterType]?.injectionText ?? '',
  };
}

export function buildSlotGraphSegment(
  hunterType: string,
  context: AuditContext,
): string {
  if (hunterType !== 'slot-graph') return '';
  const ctx = context.slotGraphContext;
  if (!ctx || context.slotGraphAvailable === false) {
    return [
      '<slot_graph_unavailable>',
      'The slot-graph pre-flight did not produce hypotheses for this run.',
      'You MUST return {"findings":[],"candidates":[]} — the slot-graph hunter',
      'has no work to do without structured input.',
      '</slot_graph_unavailable>',
    ].join('\n');
  }
  const lines: string[] = [];
  lines.push('<slot_graph_hypotheses>');
  lines.push(
    '<!-- Pre-computed by slither + heuristic ranker. Each H-NNN is ONE ' +
    'composite-attack hypothesis. Judge each independently per the prompt ' +
    'procedure. Do NOT invent additional pairs. -->',
  );
  ctx.hypotheses.forEach((h, idx) => {
    const tag = `H-${String(idx + 1).padStart(3, '0')}`;
    const flags: string[] = [];
    if (h.pair.reentrant) flags.push('reentrant');
    if (h.pair.viaCallback) flags.push('viaCallback');
    const flagStr = flags.length ? ` flags="${flags.join(',')}"` : '';
    lines.push(`<hypothesis id="${tag}" score="${h.score}"${flagStr}>`);
    lines.push(`  slot: ${h.pair.slotId}`);
    lines.push(
      `  write: ${h.pair.write.file}:${h.pair.write.line} ` +
      `${h.pair.write.contract}.${h.pair.write.function} (${h.pair.write.functionVisibility})`,
    );
    if (h.pair.write.modifiers && h.pair.write.modifiers.length > 0) {
      lines.push(`  write_modifiers: ${h.pair.write.modifiers.join(', ')}`);
    }
    lines.push(
      `  read: ${h.pair.read.file}:${h.pair.read.line} ` +
      `${h.pair.read.contract}.${h.pair.read.function} (${h.pair.read.functionVisibility})`,
    );
    if (h.pair.read.modifiers && h.pair.read.modifiers.length > 0) {
      lines.push(`  read_modifiers: ${h.pair.read.modifiers.join(', ')}`);
    }
    lines.push('  score_breakdown:');
    for (const c of h.scoreBreakdown) {
      lines.push(`    ${c.rule} (${c.delta >= 0 ? '+' : ''}${c.delta}): ${c.reason}`);
    }
    if (h.pair.extractedGates && h.pair.extractedGates.length > 0) {
      lines.push('  extracted_gates:');
      for (const g of h.pair.extractedGates) {
        lines.push(`    [${g.kind}] ${g.file}:${g.line}: ${g.predicate}`);
        if (g.readsSlots.length > 0) {
          lines.push(`      reads: ${g.readsSlots.join(', ')}`);
        }
      }
    }
    lines.push('</hypothesis>');
  });
  lines.push('</slot_graph_hypotheses>');
  return lines.join('\n');
}

export function buildSlotGraphCompositionSeedsSegment(
  hunterType: string,
  priorCandidates: PriorCandidate[],
): string {
  if (hunterType !== 'chain-hunter' && hunterType !== 'path-hunter') return '';

  const slotGraphAll = priorCandidates.filter((c) => c.hunter === 'slot-graph');
  const slotGraphSeeds = slotGraphAll.filter((c) => c.status !== 'falsified');
  if (slotGraphSeeds.length === 0) {
    if (slotGraphAll.length > 0) {
      console.error(
        `[CHAIN-HUNTER] slot-graph candidates present (${slotGraphAll.length}) ` +
          `but all marked falsified — no composition seeds available.`,
      );
    }
    return '';
  }

  const out: string[] = [];
  out.push('<slot_graph_composition_seeds>');
  out.push(
    '<!-- Slot-graph hunter judged these W→R pairs as worth pursuing ' +
      '(verdicts: needs-context / needs-poc / triage / promoted). Treat ' +
      'them as HIGH-CONFIDENCE composition seeds in PHASE 1 — they are ' +
      'static-analysis-verified storage transitions the protocol exposes. ' +
      'Prefer chains that traverse these seeds over chains built from raw ' +
      'pattern-hunter candidates. -->',
  );
  for (const c of slotGraphSeeds) {
    const sev = escapeXml(c.severityGuess ?? 'unknown');
    const fn = escapeXml(c.function ?? '?');
    const file = escapeXml(c.file || '?');
    out.push(
      `<seed id="${escapeXml(c.id)}" status="${escapeXml(c.status)}" severity="${sev}">`,
    );
    out.push(`  location: ${file} ${fn}`);
    const hypRaw = (c.hypothesis ?? '').replace(/\n/g, ' ');
    const hyp = truncateText(hypRaw, 400);
    if (hyp) out.push(`  hypothesis: ${escapeXml(hyp)}`);
    if (c.rootCause) {
      out.push(`  root_cause: ${escapeXml(truncateText(c.rootCause, 200))}`);
    }
    if (c.invariant) {
      out.push(`  invariant: ${escapeXml(truncateText(c.invariant, 200))}`);
    }
    if (c.actor) out.push(`  actor: ${escapeXml(c.actor)}`);
    out.push(`</seed>`);
  }
  out.push('</slot_graph_composition_seeds>');
  return out.join('\n');
}

export function buildProtocolInvariantsSegment(
  hunterType: string,
  context: AuditContext,
  options: { includeProfile?: boolean; includeRecon?: boolean } = {},
): string {
  const isChainOrPath = hunterType === 'chain-hunter' || hunterType === 'path-hunter';
  if (!isChainOrPath) return '';

  const profileInvariants = options.includeProfile === false
    ? []
    : context.protocolMatch?.entry.invariants ?? [];
  const reconInvariants = options.includeRecon === false ? [] : (context.invariants ?? [])
    .filter((inv) => inv && inv.property)
    .map((inv) => inv.property);

  const seen = new Set<string>();
  const merged: string[] = [];
  for (const inv of [...profileInvariants, ...reconInvariants]) {
    if (typeof inv !== 'string' || inv.length < 8) continue;
    const key = inv.slice(0, 80).toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(inv);
    if (merged.length >= 30) break;
  }
  if (merged.length === 0) return '';

  const lines: string[] = [];
  lines.push('<protocol_invariants>');
  lines.push(
    '<!-- Documented invariants this protocol MUST uphold. Sourced from the ' +
    'profile (specs + prior audit findings) and recon. For EACH invariant, ' +
    'consider whether the relational graph + source contain a code path that ' +
    'could VIOLATE it. A candidate violation path is one of the strongest ' +
    'chains you can report — it has a concrete target (this invariant) and ' +
    'concrete consequence (the protocol claim becomes false). Iterate the ' +
    'list; do not just free-compose. -->',
  );
  for (let i = 0; i < merged.length; i++) {
    const inv = merged[i];
    lines.push(`INV-${String(i + 1).padStart(3, '0')}: ${inv}`);
  }
  lines.push('</protocol_invariants>');
  return lines.join('\n');
}

export function buildDirectOutputSystemPrompt(prompt: string): string {
  return `${prompt}

<direct_output_mode>
When repository inspection tools are available, use them to verify exact code paths before your final answer. Keep tool use targeted: search for guards, callers, inherited modifiers, state writes, and tests/config that can confirm or falsify the candidate path.

If the prompt text tells you to call report_finding or any other tool, do NOT call a tool. Emit findings directly as compact JSON instead.

Your final response must be ONLY valid JSON. No markdown, no prose, no explanation, no XML.

Required output shape:
{
  "findings": [
    {
      "id": "string",
      "type": "string",
      "severity": "critical | high | medium | low | info",
      "location": {
        "file": "string",
        "function": "string or omitted",
        "line": 123,
        "endLine": 130
      },
      "evidence": {
        "description": "string",
        "codeSnippet": "string"
      },
      "recommendation": "string",
      "references": ["optional reference"]
    }
  ],
  "candidates": [
    {
      "id": "string",
      "type": "string",
      "status": "unproven | needs-poc | needs-context | likely-low | likely-qa | scope-risk | falsified",
      "severityGuess": "critical | high | medium | low | info",
      "location": {
        "file": "string",
        "function": "string or omitted",
        "line": 123,
        "endLine": 130
      },
      "hypothesis": "concrete attack hypothesis",
      "evidence": "specific code/state evidence seen so far",
      "nextProbe": "next concrete PoC, fuzz, fork, or manual verification step",
      "blocker": "why this is not a confirmed finding yet",
      "rootCause": "optional concise root-cause shape",
      "invariant": "optional invariant that may be broken",
      "invariantTargetId": "optional invariant target id from <invariant_targets>",
      "actor": "optional actor who can trigger or benefit",
      "controlledVariables": ["optional attacker-controlled inputs/state/timing"],
      "impactAsset": "optional affected asset or obligation",
      "falsificationCondition": "optional concrete observation that would disprove it",
      "probeType": "optional unit | fuzz | invariant | fork | live-runtime | manual | static",
      "runtimeDependency": "optional external runtime needed for validation",
      "severityRationale": "optional severity and downgrade reasoning",
      "duplicateRisk": "optional known-report/scope-overlap risk",
      "sourcePremises": [
        {
          "kind": "source-span | guard-presence | modifier-presence | declaration-value | call-edge | state-access",
          "file": "exact scoped source path",
          "line": 123,
          "endLine": 130,
          "subject": "function, declaration, guard token, state variable, or caller",
          "expectation": "present | absent | equals | read | write",
          "expectedValue": "required for declaration-value and call-edge",
          "snippet": "exact bounded source substring"
        }
      ]
    }
  ]
}

Optional fields only when they materially improve exploitability:
- evidence.brokenAssumption
- evidence.exploitScenario
- evidence.prerequisites
- exploitPath
- candidate.rootCause / invariant / actor / controlledVariables / impactAsset
- candidate.falsificationCondition / probeType / runtimeDependency / severityRationale / duplicateRisk

Every candidate MUST include at least one sourcePremise. Bind the claimed fact to an exact file/span and snippet. Use guard/modifier/declaration/call/state premise kinds when the claim depends on that fact; do not use prose as a substitute for a machine-checkable premise.

If there are no valid findings, still preserve concrete near-misses in candidates.
If there are no findings and no candidates, return exactly:
{"findings":[],"candidates":[]}

Keep every string concise. Do not repeat code already present in codeSnippet.
</direct_output_mode>`;
}

export function buildMetaHunterSynthesisDirective(hunterType: string): string {
  if (hunterType === 'slot-graph') {
    return '';
  }
  if (hunterType === 'chain-hunter' || hunterType === 'path-hunter') {
    return [
      '<meta_hunter_task>',
      'You compose multi-step attack chains across the relational graph using prior findings, slot-graph composition seeds, and protocol invariants as seed material.',
      'Emit:',
      '  1. A FINDING when a composed chain demonstrates a NEW exploit not visible in any single prior root cause.',
      '  2. A CANDIDATE (status: needs-context) for the most plausible composed chain you can build from the prior material, even if you cannot prove novelty.',
      '  3. A FINDING when a code path violates one of the explicit `<protocol_invariants>` listed below.',
      'You MAY return an empty result ONLY if ALL of the following hold:',
      '  (a) `<slot_graph_composition_seeds>` is absent or contains no seed with non-trivial graph fan-out reachable from an attacker-controlled entry, AND',
      '  (b) `<prior_audit_context>` contains only acknowledged-class re-discoveries with no composable extension, AND',
      '  (c) No protocol invariant has a defensible violation path through the relational graph.',
      'Otherwise, emit the strongest candidate-grade composition you can defend and let the falsifier disprove it. Forcing weak compositions when all three inputs are genuinely empty just pollutes the ledger.',
      '</meta_hunter_task>',
    ].join('\n');
  }
  return [
    '<meta_hunter_task>',
    'You are operating on deduplicated root causes from earlier rounds, not fresh raw findings.',
    'Only emit a finding if you either:',
    '1. compose multiple prior root causes into a new exploit chain, or',
    '2. discover a materially broader root cause that collapses weaker variants into one stronger attack-centric report.',
    '3. find a code path that violates one of the explicit `<protocol_invariants>` listed below.',
    'If you cannot produce a stronger synthesized attack than the prior root causes/candidates already imply, AND no invariant-violation path exists, return {"findings":[],"candidates":[]}.',
    '</meta_hunter_task>',
  ].join('\n');
}

export function formatGuardAsymmetry(context: AuditContext): string {
  const leads = context.guardAsymmetryLeads ?? [];
  if (leads.length === 0) return '';
  const lines = leads.slice(0, 8).map((l) =>
    `  <lead score="${l.score.toFixed(2)}" kind="${l.sinkKind}" sink="${escapeXml(l.sinkName)}">` +
    `${escapeXml(l.weak.name)} (${escapeXml(l.weak.visibility)}) ${l.sinkKind === 'slot' ? 'writes' : 'reaches'} the same sink as ` +
    `${escapeXml(l.strong.name)}, which enforces [${l.missingGuards.map(escapeXml).join(', ')}] that ${escapeXml(l.weak.name)} does not. ` +
    `Confirm whether the unguarded path is an intended exception or a missing guard.</lead>`);
  return `<guard_asymmetry note="Structural leads — NOT findings. A sibling guards the same sink, so the guard is likely required. Verify by reading both paths; an intended public/permissionless path is a valid explanation.">
${lines.join('\n')}
</guard_asymmetry>`;
}

export function formatLiabilityOmission(context: AuditContext): string {
  const leads = context.liabilityOmissionLeads ?? [];
  if (leads.length === 0) return '';
  const lines = leads.slice(0, 6).map((l) =>
    `  <lead score="${l.score.toFixed(2)}" valuation="${escapeXml(l.valuationFn.name)}">` +
    `reads asset slot "${escapeXml(l.assetSlot)}" but OMITS sibling "${escapeXml(l.liabilitySlot)}" (co-written by ${escapeXml(l.mintFn.name)}, ` +
    `written by ${l.liabilityWriters} fns, read by no valuation). If "${escapeXml(l.liabilitySlot)}" is a redeemable liability, ` +
    `the price/NAV overstates equity → mint/redeem at a wrong ratio.</lead>`);
  return `<liability_omission note="Structural leads — NOT findings. A valuation sums assets but may drop a liability term. Confirm the omitted slot is a real liability (not fee dust) and is never netted.">
${lines.join('\n')}
</liability_omission>`;
}

export function formatValueMovementGuard(context: AuditContext): string {
  const leads = context.valueMovementGuardLeads ?? [];
  if (leads.length === 0) return '';
  const lines = leads.slice(0, 8).map((l) =>
    `  <lead score="${l.score.toFixed(2)}" kind="${escapeXml(l.movementKind)}" sink="${escapeXml(l.movementSink)}">` +
    `${escapeXml(l.weak.name)} (${escapeXml(l.weak.visibility)}) performs value movement with weaker guards than ` +
    `${escapeXml(l.strong.name)}, which enforces [${l.missingGuards.map(escapeXml).join(', ')}]. ` +
    `${l.movementSite ? `site args=[${(l.movementSite.args ?? []).map(escapeXml).join(', ')}]. ` : ''}` +
    `${l.missingEvidence?.length ? `missingEvidence=[${l.missingEvidence.map(escapeXml).join('; ')}]. ` : ''}` +
    `${l.safeEvidence?.length ? `safeEvidence=[${l.safeEvidence.map(escapeXml).join('; ')}]. ` : ''}` +
    `${escapeXml(l.rationale)}</lead>`);
  return `<value_movement_guard note="Structural leads — NOT findings. Prove/kill obligations: attacker control, concrete asset movement, guard dominance, intended public/self-only design, and reachable impact. Safe evidence should kill or downgrade; missing evidence keeps the lead open, not confirmed.">
${lines.join('\n')}
</value_movement_guard>`;
}

export function formatStateMachineTransitions(context: AuditContext): string {
  const leads = context.stateMachineTransitionLeads ?? [];
  if (leads.length === 0) return '';
  const lines = leads.slice(0, 8).map((l) =>
    `  <lead score="${l.score.toFixed(2)}" variable="${escapeXml(`${l.contract}.${l.variable}`)}">` +
    `${escapeXml(l.weak.name)} (${escapeXml(l.weak.visibility)}) mutates state-machine-like storage` +
    `${l.strong ? ` with weaker guards than ${escapeXml(l.strong.name)} [${l.missingGuards.map(escapeXml).join(', ')}]` : ' with weak/no extracted function-level guard'}. ` +
    `${l.missingEvidence?.length ? ` missingEvidence=[${l.missingEvidence.map(escapeXml).join('; ')}].` : ''} ` +
    `${l.safeEvidence?.length ? ` safeEvidence=[${l.safeEvidence.map(escapeXml).join('; ')}].` : ''} ` +
    `${escapeXml(l.rationale)}</lead>`);
  return `<state_machine_transition note="Structural leads — NOT findings. Prove/kill obligations: allowed transitions, forbidden ordering, actor reachability, inline/upstream guards, and value/security impact. Do not suppress intended public monotonic transitions; classify as safe evidence/design decision.">
${lines.join('\n')}
</state_machine_transition>`;
}

export function formatSignatureReplay(context: AuditContext): string {
  const leads = context.signatureReplayLeads ?? [];
  if (leads.length === 0) return '';
  const lines = leads.slice(0, 8).map((l) =>
    `  <lead score="${l.score.toFixed(2)}" fn="${escapeXml(l.function.name)}">` +
    `nonce/order slots=[${l.nonceSlots.concat(l.orderSlots).map(escapeXml).join(', ')}], signature signals=[${l.signatureSignals.map(escapeXml).join(', ')}]. ` +
    `${l.missingEvidence?.length ? `missingEvidence=[${l.missingEvidence.map(escapeXml).join('; ')}]. ` : ''}` +
    `${l.safeEvidence?.length ? `safeEvidence=[${l.safeEvidence.map(escapeXml).join('; ')}]. ` : ''}` +
    `${escapeXml(l.rationale)}</lead>`);
  return `<signature_replay note="Structural leads — NOT findings. Prove/kill obligations: digest binding, single-use state, signature-path parity, cross-path reuse, and value impact. Missing local evidence is not a bug if shared internal validation proves the obligation.">
${lines.join('\n')}
</signature_replay>`;
}

export function formatOracleSettlement(context: AuditContext): string {
  const leads = context.oracleSettlementLeads ?? [];
  if (leads.length === 0) return '';
  const lines = leads.slice(0, 8).map((l) =>
    `  <lead score="${l.score.toFixed(2)}" fn="${escapeXml(l.function.name)}">` +
    `oracle=[${l.oracleSignals.map(escapeXml).join(', ')}], settlement=[${l.settlementSignals.map(escapeXml).join(', ')}]. ` +
    `${l.missingEvidence?.length ? `missingEvidence=[${l.missingEvidence.map(escapeXml).join('; ')}]. ` : ''}` +
    `${l.safeEvidence?.length ? `safeEvidence=[${l.safeEvidence.map(escapeXml).join('; ')}]. ` : ''}` +
    `${escapeXml(l.rationale)}</lead>`);
  return `<oracle_settlement note="Structural leads — NOT findings. Prove/kill obligations: oracle identity/control, freshness/finality, settlement coupling, manipulation window, and value impact. Trusted/dispute-finalized flows are safe evidence, not suppression during discovery.">
${lines.join('\n')}
</oracle_settlement>`;
}

export function formatCallbackValueComposite(context: AuditContext): string {
  const leads = context.callbackValueCompositeLeads ?? [];
  if (leads.length === 0) return '';
  const lines = leads.slice(0, 8).map((l) =>
    `  <lead score="${l.score.toFixed(2)}" fn="${escapeXml(l.function.name)}">` +
    `sequence=${escapeXml(l.sequence.map((op) => `${op.kind}:${op.target}@${op.line}`).join(' -> '))}; value=[${l.valueSignals.map(escapeXml).join(', ')}]. ` +
    `${l.missingEvidence?.length ? `missingEvidence=[${l.missingEvidence.map(escapeXml).join('; ')}]. ` : ''}` +
    `${l.safeEvidence?.length ? `safeEvidence=[${l.safeEvidence.map(escapeXml).join('; ')}]. ` : ''}` +
    `${escapeXml(l.rationale)}</lead>`);
  return `<callback_value_composite note="Structural leads — NOT findings. Prove/kill obligations: callback control, stale state exposure, reentry path, post-call value/security consumption, and guard coverage. Trusted/static/event-only paths should be reported as safe evidence.">
${lines.join('\n')}
</callback_value_composite>`;
}

export function formatApprovalDrain(context: AuditContext): string {
  const leads = context.approvalDrainLeads ?? [];
  if (leads.length === 0) return '';
  const lines = leads.slice(0, 6).map((l) =>
    `  <lead score="${l.score.toFixed(2)}" fn="${escapeXml(l.contract)}.${escapeXml(l.function)}">${escapeXml(l.rationale)}</lead>`);
  return `<approval_drain note="Structural leads — NOT findings. A public function dispatches a call to an attacker-controlled target. Confirm the contract holds third-party ERC-20 approvals and the target is not allowlist-validated; an intended router with a validated target is a valid explanation.">
${lines.join('\n')}
</approval_drain>`;
}

export function formatCompositeChains(context: AuditContext): string {
  const cap = (context.protocolMatch?.entry as { compositeAttackProfile?: { compositeChains?: unknown[] } } | undefined)
    ?.compositeAttackProfile;
  const chains = (cap?.compositeChains ?? []) as Array<Record<string, unknown>>;
  if (chains.length === 0) return '';
  const lines = chains.slice(0, 10).map((c) =>
    `  <chain id="${escapeXml(c.id)}" breaks="${escapeXml(c.breaksInvariant)}">\n` +
    `    ${escapeXml(c.description)}\n` +
    `    <dispatchers>${stringList(c.dispatchers).map(escapeXml).join(', ')}</dispatchers>\n` +
    `    <levers>${stringList(c.levers).map(escapeXml).join(', ')}</levers>\n` +
    `    <cross_contract_slots>${stringList(c.crossContractSlots).map(escapeXml).join(', ')}</cross_contract_slots>\n` +
    `  </chain>`);
  return `<composite_attack_chains note="Cross-contract attack HYPOTHESES — the seams BETWEEN separately-audited components (each per-component audit assumed the others safe). NOT confirmed findings. For each: drive the dispatcher entrypoint so it reaches a sink via the lever (the call/op crossing the seam) and try to break the named invariant; the cross_contract_slots are where to assert it.">
${lines.join('\n')}
</composite_attack_chains>`;
}

function stringList(value: unknown): string[] {
  if (Array.isArray(value)) return value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0);
  if (typeof value === 'string' && value.trim()) return [value.trim()];
  return [];
}

export function formatDeploymentFrontier(context: AuditContext): string {
  const entry = context.protocolMatch?.entry as
    | { deployedVsRepo?: { results?: unknown[] }; eligibleFrontier?: { note?: unknown; status?: unknown; leads?: unknown[] } }
    | undefined;
  const dvr = entry?.deployedVsRepo;
  const frontier = entry?.eligibleFrontier;
  const parts: string[] = [];
  if (Array.isArray(dvr?.results) && dvr.results.length > 0) {
    parts.push(`  <deployed_vs_repo>\n${dvr.results.slice(0, 8).map((r) => `    - ${escapeXml(r)}`).join('\n')}\n  </deployed_vs_repo>`);
  }
  if (Array.isArray(frontier?.leads) && frontier.leads.length > 0) {
    parts.push(`  <eligible_frontier status="${escapeXml(frontier.status)}" note="${escapeXml(frontier.note)}">\n${frontier.leads.slice(0, 8).map((l) => `    - ${escapeXml(l)}`).join('\n')}\n  </eligible_frontier>`);
  }
  if (parts.length === 0) return '';
  const liveDeploymentEstablished = Array.isArray(dvr?.results) && dvr.results.length > 0;
  const note = liveDeploymentEstablished
    ? 'Deployed-vs-repository evidence is present. Audit only the explicitly identified deployed code and do not infer deployment for other artifacts.'
    : 'Deployment is not established. Treat this as a pre-deployment or eligibility frontier and do not describe repository code as live.';
  return `<deployment_frontier note="${note}">
${parts.join('\n')}
</deployment_frontier>`;
}

export function buildHunterPayload(
  priorContext: string,
  context: AuditContext,
  hunterType: HunterType,
  codeContent: string,
  options: {
    protocolProjection?: ProtocolContextProjection;
    protocolContextMode?: 'projected' | 'legacy-full';
    roundDirective?: string;
  } = {},
): HunterPayload {
  const projected = options.protocolContextMode === 'projected'
    ? options.protocolProjection
    : undefined;
  const protocolHeuristics = context.protocolMatch
    ? [
        ...context.protocolMatch.entry.auditorHeuristics,
        ...(context.protocolMatch.genericEntry?.auditorHeuristics ?? []),
        ...(context.protocolMatch.runtimeHeuristics ?? []),
      ]
    : [];

  const hunterIntent = context.hunterSurfaceIntents?.[hunterType];
  const profileHunterAssignment = projected ? '' : buildProfileHunterAssignmentSegment(
    hunterType,
    context.protocolMatch,
  );
  const profileSpecificChecks = projected ? '' : buildProfileSpecificCheckSegment(
    hunterType,
    context.protocolMatch,
  );
  const evidenceCorpus = formatEvidenceCorpus(context, hunterType, codeContent);
  const invariantTargets = formatInvariantTargets(
    context,
    projected ? new Set(['recon', 'semantic']) : undefined,
  );
  const synthesisLane = hunterType === 'adversarial' ||
    hunterType === 'chain-hunter' ||
    hunterType === 'path-hunter';

  const cacheableParts: string[] = [
    `<audit_context>
  <chain>${context.recon.chain}</chain>
  <framework>${context.recon.framework}</framework>
  <language>${context.recon.language}</language>
  <programs>${context.recon.programs.map(p => p.name).join(', ')}</programs>
  <entry_points>${context.recon.programs.flatMap(p => p.entryPoints).join(', ')}</entry_points>
</audit_context>`,
    projected?.stableLayers.core ?? '',
    projected?.stableLayers.assignment ?? '',
    !projected ? profileHunterAssignment : '',
    !projected ? profileSpecificChecks : '',
    context.surfaceContext
      ? `<surface_context>
  <surface_families>${context.surfaceContext.surfaceFamilies.join(' | ')}</surface_families>
  <evidence_classes>${context.surfaceContext.evidenceClassesPresent.join(' | ')}</evidence_classes>
  <scope_sufficiency>${context.surfaceContext.scopeSufficiency}</scope_sufficiency>
  <notes>${context.surfaceContext.notes.join(' | ')}</notes>
</surface_context>`
      : '',
    hunterIntent
      ? `<hunter_surface_intent>
  <hunter>${hunterType}</hunter>
  <target_surfaces>${hunterIntent.targetSurfaces.join(' | ')}</target_surfaces>
  <evidence_focus>${hunterIntent.evidenceFocus.join(' | ')}</evidence_focus>
  <scope_policy>${hunterIntent.scopePolicy}</scope_policy>
  <rationale>${hunterIntent.rationale.join(' | ')}</rationale>
</hunter_surface_intent>`
      : '',
    projected?.stableLayers.surface ?? '',
    projected?.stableLayers.claim ?? '',
    !projected && context.protocolMatch
      ? `<protocol_context>
  <protocol>${context.protocolMatch.entry.displayName}</protocol>
  <type>${context.protocolMatch.entry.type}</type>
  <trust_model>${context.protocolMatch.entry.trustModel}</trust_model>
  <invariants>${context.protocolMatch.entry.invariants.join(' | ')}</invariants>
  <heuristics>${protocolHeuristics.join(' | ')}</heuristics>
  <runtime_signals>${(context.protocolRuntimeSignals ?? []).join(' | ')}</runtime_signals>
</protocol_context>`
      : '',
    !projected && context.protocolMatch ? buildProtocolClaimContextBlock(context.protocolMatch) : '',
    invariantTargets || '',
    synthesisLane || hunterType === 'access-control' || hunterType === 'proxy-upgrade'
      ? formatGuardAsymmetry(context) : '',
    synthesisLane || hunterType === 'accounting-invariants' ||
      hunterType === 'precision-boundaries' || hunterType === 'flash-loan'
      ? formatLiabilityOmission(context) : '',
    synthesisLane || hunterType === 'access-control' || hunterType === 'token-behavior' ||
      hunterType === 'flash-loan'
      ? formatValueMovementGuard(context) : '',
    synthesisLane || hunterType === 'access-control' || hunterType === 'proxy-upgrade'
      ? formatStateMachineTransitions(context) : '',
    synthesisLane || hunterType === 'access-control'
      ? formatSignatureReplay(context) : '',
    synthesisLane || hunterType === 'oracle-manipulation' ||
      hunterType === 'accounting-invariants' || hunterType === 'precision-boundaries' ||
      hunterType === 'flash-loan'
      ? formatOracleSettlement(context) : '',
    synthesisLane || hunterType === 'reentrancy' || hunterType === 'flash-loan'
      ? formatCallbackValueComposite(context) : '',
    synthesisLane || hunterType === 'access-control' || hunterType === 'token-behavior' ||
      hunterType === 'slot-graph'
      ? formatApprovalDrain(context) : '',
    !projected ? formatCompositeChains(context) : '',
    synthesisLane || hunterType === 'slot-graph' ? formatComputedCrossTreeChains(context) : '',
    !projected ? formatDeploymentFrontier(context) : '',
    context.testGapHints && context.testGapHints.length > 0
      ? `<test_gap_hints>
  ${context.testGapHints.join('\n  ')}
</test_gap_hints>`
      : '',
    evidenceCorpus,
    `<code_to_audit>
${codeContent}
</code_to_audit>`,
  ].filter((s) => s && s.length > 0);

  const tailParts: string[] = [];
  if (projected && options.roundDirective !== undefined) {
    tailParts.push(`<round_directive>${escapeXml(options.roundDirective)}</round_directive>`);
  }
  if (projected?.variableContent) tailParts.push(projected.variableContent);
  if (priorContext) tailParts.push(priorContext);

  const cacheablePrefix = cacheableParts.join('\n\n');
  const variableTail = tailParts.join('\n\n');
  const prompt = variableTail.length > 0
    ? `${cacheablePrefix}\n\n${variableTail}`
    : cacheablePrefix;

  return { prompt, cacheablePrefix, variableTail };
}

export function formatComputedCrossTreeChains(context: AuditContext): string {
  const chains = context.slotGraphContext?.crossTreeChains ?? context.slotGraphContext?.artifact.crossTreeChains ?? [];
  if (chains.length === 0) return '';
  const lines = chains.slice(0, 12).map((chain, index) => {
    const seed = chain.seedWrite;
    const sites = chain.crossSites.slice(0, 4).map((site) =>
      `${site.file}:${site.line}:${site.contract}.${site.function}:${site.slotId}`,
    );
    const edges = chain.edges.slice(0, 4).map((edge) =>
      `${edge.fromContract}.${edge.fromFunction}->${edge.toContract}${edge.toFunction ? `.${edge.toFunction}` : ''}`,
    );
    return `  <chain id="computed-${index + 1}" template="${escapeXml(chain.templateId)}" score="${chain.score.toFixed(2)}" reentrant="${chain.reentrant ? 'true' : 'false'}">\n` +
      `    summary: ${escapeXml(chain.summary)}\n` +
      `    seed_write: ${escapeXml(`${seed.file}:${seed.line}:${seed.contract}.${seed.function}:${seed.slotId}`)}\n` +
      `    edges: ${escapeXml(edges.join(' | '))}\n` +
      `    cross_sites: ${escapeXml(sites.join(' | '))}\n` +
      `  </chain>`;
  });
  return `<computed_cross_tree_chains note="Slot-graph computed cross-tree chain leads. These are NOT findings; prove path feasibility, value/authority impact, and guard coverage before escalation.">
${lines.join('\n')}
</computed_cross_tree_chains>`;
}

function evidenceRetrievalQuery(context: AuditContext, hunterType: HunterType, codeContent: string): string {
  const hunterIntent = context.hunterSurfaceIntents?.[hunterType];
  return [
    hunterType,
    hunterIntent?.targetSurfaces.join(' ') ?? '',
    hunterIntent?.evidenceFocus.join(' ') ?? '',
    context.protocolMatch?.entry.displayName ?? '',
    context.protocolRuntimeSignals?.join(' ') ?? '',
    codeContent.slice(0, 8_000),
  ].join(' ');
}

function scoreEvidenceFile(
  file: NonNullable<AuditContext['evidenceFiles']>[number],
  queryTokens: Set<string>,
): number {
  let score = 0;
  if (file.evidenceClass === 'config') score += 80;
  if (file.evidenceClass === 'abi') score += 70;
  if (file.evidenceClass === 'tests') score += 55;
  if (file.evidenceClass === 'docs') score += 35;
  if (/(^|\/)(deploy|deployments|script|scripts)(\/|$)/i.test(file.path)) score += 95;
  if (/(address|oracle|keeper|multisig|proxy|upgrade|role|admin|owner|chain|fork|mainnet|config)/i.test(file.path)) score += 45;

  const pathTokens = new Set(tokenizePromptText(file.path));
  for (const token of pathTokens) {
    if (queryTokens.has(token)) score += 12;
  }

  const sample = file.content.slice(0, 12_000).toLowerCase();
  for (const token of queryTokens) {
    if (token.length >= 5 && sample.includes(token)) score += 2;
  }
  return score;
}

export const MAX_INLINE_EVIDENCE_FILES = 12;
export const MAX_INLINE_EVIDENCE_CHARS_PER_FILE = 2_500;

export function selectRelevantEvidenceFiles(
  context: AuditContext,
  hunterType: HunterType,
  codeContent: string,
  maxFiles = MAX_INLINE_EVIDENCE_FILES,
): NonNullable<AuditContext['evidenceFiles']> {
  const evidenceFiles = context.evidenceFiles ?? [];
  if (evidenceFiles.length === 0 || maxFiles <= 0) return [];
  const queryTokens = new Set(
    [...new Set(tokenizePromptText(evidenceRetrievalQuery(context, hunterType, codeContent)))].slice(0, 256),
  );
  return evidenceFiles
    .map((file, index) => ({ file, index, score: scoreEvidenceFile(file, queryTokens) }))
    .filter(({ file }) => file.chars <= 80_000)
    .sort((a, b) => b.score - a.score || a.index - b.index)
    .slice(0, maxFiles)
    .map(({ file }) => file);
}

/** Conservative prompt-reserve bound for the rendered supporting-evidence projection. */
export function maximumInlineEvidenceCorpusBytes(context: AuditContext): number {
  const renderedFileBytes = (context.evidenceFiles ?? [])
    .filter((file) => file.chars <= 80_000)
    .map((file) => Buffer.byteLength(
      escapeXml(truncateText(file.content, MAX_INLINE_EVIDENCE_CHARS_PER_FILE)) +
      escapeXml(file.path) + escapeXml(file.evidenceClass ?? 'config'),
      'utf8',
    ) + 128)
    .sort((left, right) => right - left)
    .slice(0, MAX_INLINE_EVIDENCE_FILES);
  if (renderedFileBytes.length === 0) return 0;
  return renderedFileBytes.reduce((total, bytes) => total + bytes, 512);
}

function formatEvidenceCorpus(context: AuditContext, hunterType: HunterType, codeContent: string): string {
  const evidenceFiles = context.evidenceFiles ?? [];
  if (evidenceFiles.length === 0) return '';

  const selected = selectRelevantEvidenceFiles(context, hunterType, codeContent);
  if (selected.length === 0) {
    return `<evidence_corpus count="${evidenceFiles.length}">
  <note>Supporting evidence files were detected but omitted from hunter prompt due to size limits. Use repository tools for tests, configs, ABIs, deployments, docs, and scripts when needed.</note>
</evidence_corpus>`;
  }

  const lines = [
    `<evidence_corpus count="${evidenceFiles.length}" shown="${selected.length}">`,
    '  <instruction>These files are supporting evidence only. They can explain deployment/config/test assumptions, but they do not confirm runtime exploitability without proof against audited source.</instruction>',
  ];
  for (const file of selected) {
    lines.push(
      `  <evidence_file path="${escapeXml(file.path)}" class="${escapeXml(file.evidenceClass ?? 'config')}">`,
      escapeXml(truncateText(file.content, MAX_INLINE_EVIDENCE_CHARS_PER_FILE)),
      '  </evidence_file>',
    );
  }
  lines.push('</evidence_corpus>');
  return lines.join('\n');
}

function formatInvariantTargets(
  context: AuditContext,
  allowedSources?: ReadonlySet<string>,
): string {
  const targets = (context.invariantTargets ?? []).filter((target) =>
    !allowedSources || allowedSources.has(target.source),
  );
  if (targets.length === 0) return '';

  const lines = [
    `<invariant_targets count="${targets.length}">`,
    '  <!-- Treat these as work items. Strong findings and candidates should break one target or explain why no target applies. -->',
  ];
  for (const target of targets.slice(0, 16)) {
    lines.push(
      `  <target id="${escapeXml(target.id)}" type="${escapeXml(target.type)}" critical="${target.critical ? 'true' : 'false'}" source="${escapeXml(target.source)}">`,
      `    <property>${escapeXml(truncateText(target.property, 420))}</property>`,
      target.components.length > 0 ? `    <components>${escapeXml(target.components.join(' | '))}</components>` : '',
      target.assets.length > 0 ? `    <assets>${escapeXml(target.assets.join(' | '))}</assets>` : '',
      target.accountingVariables.length > 0 ? `    <accounting_variables>${escapeXml(target.accountingVariables.join(' | '))}</accounting_variables>` : '',
      target.entrypoints.length > 0 ? `    <entrypoints>${escapeXml(target.entrypoints.join(' | '))}</entrypoints>` : '',
      `    <probe>${escapeXml(target.expectedProbeType)}</probe>`,
      target.breakSignals.length > 0 ? `    <break_signals>${escapeXml(target.breakSignals.join(' | '))}</break_signals>` : '',
      target.predicate ? `    <invariant_shape>${escapeXml(truncateText(target.predicate.shape, 300))}</invariant_shape>` : '',
      target.predicate && target.predicate.expectedGuard.length > 0 ? `    <expected_guard>${escapeXml(target.predicate.expectedGuard.join(' | '))}</expected_guard>` : '',
      `  </target>`,
    );
  }
  lines.push(`</invariant_targets>`);
  return lines.filter(Boolean).join('\n');
}

function escapeXml(text: unknown): string {
  if (text == null) return '';
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function truncateText(text: string | undefined | null, maxLength: number): string {
  if (text == null) return '';
  const s = String(text);
  return s.length > maxLength ? `${s.slice(0, maxLength - 3)}...` : s;
}

const PROMPT_STOPWORDS = new Set([
  'the', 'and', 'with', 'from', 'into', 'that', 'this', 'when', 'where', 'while', 'under', 'over',
  'after', 'before', 'during', 'between', 'through', 'leads', 'lead', 'allows', 'allow', 'using',
  'used', 'user', 'users', 'attacker', 'attackers', 'token', 'tokens', 'contract', 'contracts',
  'protocol', 'system', 'state', 'value', 'values', 'normal', 'abnormal', 'specific', 'operations',
  'operation', 'logic', 'path', 'paths', 'flows', 'flow', 'finding', 'issue', 'issues', 'code',
  'check', 'checks', 'missing', 'invalid', 'possible', 'potential', 'generic', 'incorrect', 'their',
  'there', 'have', 'having', 'across', 'because', 'causes', 'caused',
]);

function tokenizePromptText(text: string): string[] {
  return text
    .toLowerCase()
    .split(/[^a-z0-9]+/g)
    .map((token) => token.trim())
    .filter((token) =>
      token.length >= 4 &&
      !/^\d+$/.test(token) &&
      !PROMPT_STOPWORDS.has(token),
    );
}
