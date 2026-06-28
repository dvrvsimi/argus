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
 * WIRED (precision-validated). FP history on audited polymarket-v2: 12 (raw hasAttackerControlledDispatch)
 * → 9 (param-only) → 0 after two refinements:
 *   A1 (extractor, _destination_depends_on_param): a RAW attacker target depends ONLY on a param;
 *      `registry[param]` (Router.moduleById) ALSO depends on the registry state var. Require
 *      param-dependence AND no state-var dependence → drops the registry-lookup FPs.
 *   A2 (here, privilegedByModifier): slither's is_protected() misses some `onlyAdmin`-style
 *      modifiers; treat any access-control-shaped modifier as privileged for the filter.
 * 0 leads on audited polymarket-v2 (clean precision). Recall validated on synthetic fixtures only.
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

// A2 fallback: slither's `is_protected()` misses some access-control modifiers (e.g. a custom
// `onlyAdmin`/`onlyOperator` whose msg.sender check it can't see), leaving `isPrivileged` unset on
// genuinely admin-gated functions. Treat any function carrying an access-control-shaped modifier
// as privileged for THIS filter — a param-dispatch behind `onlyAdmin` is not attacker-reachable, so
// excluding it removes FPs; the only cost is missing a "drain" that is itself admin-only (not a bug).
const PRIVILEGE_MODIFIER =
  /^only|\brole\b|owner|admin|operator|govern|manager|authoriz|guardian|onlyself/i;

function privilegedByModifier(s: SiteDescriptor): boolean {
  return (s.modifiers ?? []).some((m) => PRIVILEGE_MODIFIER.test(m));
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
    if (!s.dispatchTargetIsParam || s.isPrivileged === true || privilegedByModifier(s) || !attackerReachable(s)) continue;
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
