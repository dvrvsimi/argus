/**
 * Approval-drain detector — the dominant 2026 EVM exploit class (SwapNet $13.4M, Aperture,
 * ZetaChain). Built over the slot-graph's EXISTING structural flags (no new extractor, no
 * function-name regex for the vuln class):
 *
 *   a public/external function whose `dispatchTargetIsParam` is true (Slither traced the
 *   destination of a high/low-level call back to a function PARAMETER) AND whose `isPrivileged`
 *   is false (no msg.sender gate)
 *
 * If such a contract custodies users' standing ERC-20 approvals, the attacker steers the call to
 * `token.transferFrom(victim, attacker)`. The flag captures the *mechanism* (attacker controls a
 * call target), which is genuinely rare/suspicious — unlike a value-taint signal, which every
 * normal deposit trips. The Ekubo non-bug is excluded by design: there the consumed approval was
 * to the attacker's own contract, not to the audited one (a wallet-hygiene issue, not a contract
 * flaw) — the rationale tells the hunter to verify approval CUSTODY.
 *
 * Pure over the SlotGraphArtifact (testable with synthetic artifacts). Returns leads, not
 * findings: the approval-custody and call-target-allowlist checks are left to the hunter.
 *
 * Uses the param-only dispatch signal `dispatchTargetIsParam` (the parameter arm of the
 * extractor's `_destination_is_attacker_controlled`). The broader `hasAttackerControlledDispatch`
 * flag also fires on its STATE-SLOT arm, which over-flags dispatch to trusted immutables like
 * COLLATERAL_TOKEN/POSITION_MANAGER (set once in an `initialize()` the extractor treats as an
 * "unprotected setter") — 12 false positives on audited Polymarket. The precise SwapNet case is
 * dispatch to a function PARAMETER, which `dispatchTargetIsParam` isolates.
 *
 * ⚠️ NOT WIRED YET — the param arm cut Polymarket FPs from 12 → 9 but did not clear the < 3
 * precision gate, so the orchestrator does NOT yet compute/inject these leads. Two residual
 * false-positive classes on audited polymarket-v2 (2026-06-08):
 *   1. param-indexed TRUSTED REGISTRY: `addr = registry[param]; ICallee(addr).f(...)` (Router's
 *      `moduleById[_conditionId.moduleId()]`). `is_dependent` flags the destination because the
 *      mapping VALUE transitively depends on the param KEY, but the registry is admin-curated —
 *      the attacker selects a registered module by id, not a raw address. Needs the param arm to
 *      distinguish "destination IS the param" from "destination is a state read keyed BY the param".
 *   2. privilege-detection gap: genuine param dispatch (`ICallee(_module).f()`) inside an
 *      `onlyAdmin` function that slither's `is_protected()` fails to flag, so `isPrivileged` is
 *      unset and the privilege filter lets it through.
 * Until both are addressed this detector stays uncomputed by the orchestrator.
 */

import type { ApprovalDrainLead } from '../types/index.js';
import type { SiteDescriptor, SlotGraphArtifact } from './slot-graph-types.js';

// Value/authority slot heuristic (mirrors the ranker's VALUE_BEARING_RE) — applied to the slot
// VARIABLE name only, to raise confidence. Not required for a lead (dispatch is the core).
const VALUE_BEARING =
  /(balance|debt|credit|deposit|withdraw|supply|owner|admin|role|operator|authoriz|collateral|reserve|vault|share|asset|allowance|fund)/i;

function valueBearing(slotId: string): boolean {
  return VALUE_BEARING.test(slotId.split('::').pop() ?? slotId);
}

function attackerReachable(s: SiteDescriptor): boolean {
  return s.functionVisibility === 'external' || s.functionVisibility === 'public';
}

export function findApprovalDrains(
  artifact: SlotGraphArtifact,
  opts: { minScore?: number; maxLeads?: number } = {},
): ApprovalDrainLead[] {
  const minScore = opts.minScore ?? 0.5;
  const maxLeads = opts.maxLeads ?? 30;

  // Functions where the attacker also controls a written VALUE (tainted write) — having both the
  // call TARGET and a written value under attacker control is a stronger approval-drain signal.
  const taintedFns = new Set<string>();
  for (const w of artifact.writes) if (w.tainted) taintedFns.add(`${w.contract}::${w.function}`);

  // Aggregate per function (the dispatch is a function property; one lead per function).
  const byFn = new Map<string, { site: SiteDescriptor; valueBearing: boolean }>();
  for (const s of [...artifact.writes, ...artifact.reads]) {
    if (!s.dispatchTargetIsParam || s.isPrivileged === true || !attackerReachable(s)) continue;
    const key = `${s.contract}::${s.function}`;
    const vb = valueBearing(s.slotId);
    const existing = byFn.get(key);
    // Prefer a value-bearing site as the representative; otherwise keep the first.
    if (!existing || (vb && !existing.valueBearing)) byFn.set(key, { site: s, valueBearing: vb });
  }

  const leads: ApprovalDrainLead[] = [];
  for (const [key, { site, valueBearing: vb }] of byFn) {
    const dc = site.viaDelegatecall === true;
    const at = taintedFns.has(key);
    let score = 0.6 + (vb ? 0.15 : 0) + (dc ? 0.1 : 0) + (at ? 0.1 : 0);
    score = Math.min(1, score);
    leads.push({
      contract: site.contract,
      function: site.function,
      file: site.file,
      line: site.line,
      visibility: site.functionVisibility,
      slotId: site.slotId,
      valueBearing: vb,
      viaDelegatecall: dc,
      alsoTaintedWrite: at,
      score,
      rationale:
        `Public/external "${site.function}" dispatches an external call to an attacker-controlled ` +
        `target with no privilege gate. If this contract custodies users' standing ERC-20 approvals, ` +
        `an attacker can steer the call to transferFrom(victim, attacker). Verify: (1) the contract ` +
        `holds third-party approvals (a transferFrom whose \`from\` is not msg.sender, or a ` +
        `constructor/initializer max-approve); (2) the call target/selector is NOT allowlist-validated. ` +
        `NOT a bug if the consumed approval is to an external/attacker contract merely routed through ` +
        `this one (the Ekubo case).`,
    });
  }

  return leads.filter((l) => l.score >= minScore).sort((a, b) => b.score - a.score || a.function.localeCompare(b.function)).slice(0, maxLeads);
}
