/**
 * Liability-omission detector — a STRUCTURAL, name-free lead finder for the NAV/AUM class
 * (TMX GMX-fork dropping `usdgAmounts`; Makina; the "share price sums assets but not
 * liabilities" shape). See docs/deterministic-pattern-integration.md.
 *
 * Flow property (no function names):
 *   - A valuation function N (view/pure, combines ≥2 storage reads arithmetically → a price/NAV)
 *     reads an asset slot A but NOT a sibling slot L, where
 *   - a deposit/mint function F writes BOTH A and L (L is co-incremented with the asset), and
 *   - L behaves like a LIABILITY/claim: written by ≥2 functions (up on deposit, down on redeem)
 *     and read by NO valuation function anywhere (it is never netted into any price).
 * Then N undercounts liabilities → the share/NAV is mispriced.
 *
 * Operates purely on the relational graph's per-function reads[]/writes[]/arithmeticOps +
 * mutability — no new extractor. Conservative gates keep precision: fee dust co-written with an
 * asset but read nowhere is excluded by the "L written by ≥2 functions" (claim-like) gate.
 */

import type { LiabilityOmissionLead, RelationalGraph, RelationalNode } from '../types/index.js';

export type { LiabilityOmissionLead };

function isValuation(n: RelationalNode): boolean {
  const mut = (n.mutability ?? '').toLowerCase();
  const readOnly = mut.includes('view') || mut.includes('pure');
  return n.kind === 'function' && readOnly && (n.arithmeticOps ?? 0) >= 1 && (n.reads?.length ?? 0) >= 2;
}

export function findLiabilityOmissions(
  graph: RelationalGraph,
  opts: { minScore?: number; maxLeads?: number } = {},
): LiabilityOmissionLead[] {
  const minScore = opts.minScore ?? 0.5;
  const maxLeads = opts.maxLeads ?? 50;
  const fns = [...graph.nodes.values()].filter((n) => n.kind === 'function');

  // Writers per storage slot.
  const writersBySlot = new Map<string, Set<string>>();
  for (const f of fns) {
    for (const w of f.writes ?? []) {
      let s = writersBySlot.get(w);
      if (!s) { s = new Set(); writersBySlot.set(w, s); }
      s.add(f.id);
    }
  }

  const valuations = fns.filter(isValuation);
  if (valuations.length === 0) return [];

  // The set of slots read by ANY valuation function (a slot here is "netted somewhere").
  const readByAnyValuation = new Set<string>();
  for (const v of valuations) for (const r of v.reads ?? []) readByAnyValuation.add(r);

  const seen = new Set<string>();
  const leads: LiabilityOmissionLead[] = [];

  for (const N of valuations) {
    const readSet = new Set(N.reads ?? []);
    for (const A of readSet) {
      // Mint/deposit functions that write the asset A and also a sibling L.
      for (const F of fns) {
        const w = F.writes ?? [];
        if (!w.includes(A)) continue;
        for (const L of w) {
          if (L === A || readSet.has(L)) continue;             // L must be omitted by N
          if (readByAnyValuation.has(L)) continue;             // L is netted by some valuation → not omitted
          const writers = writersBySlot.get(L)?.size ?? 0;
          if (writers < 2) continue;                           // L must be claim-like (deposit+redeem)
          const key = `${N.id}::${A}::${L}`;
          if (seen.has(key)) continue;
          seen.add(key);
          let score = 0.45 + Math.min(0.3, (writers - 2) * 0.1) + 0.15; // base + multi-writer + omitted
          score = Math.min(1, score);
          leads.push({
            valuationFn: { id: N.id, name: N.name, file: N.file },
            assetSlot: A,
            liabilitySlot: L,
            mintFn: { id: F.id, name: F.name },
            liabilityWriters: writers,
            score,
            rationale:
              `Valuation "${N.name}" reads asset slot "${A}" but not sibling "${L}", which "${F.name}" co-writes with "${A}" ` +
              `and which ${writers} functions write (claim-like) yet no valuation reads. If "${L}" is a redeemable ` +
              `liability, the price/NAV from "${N.name}" overstates equity. Confirm "${L}" is a liability (not fee dust) ` +
              `and that it is never netted.`,
          });
        }
      }
    }
  }

  return leads
    .filter((l) => l.score >= minScore)
    .sort((a, b) => b.score - a.score || a.valuationFn.id.localeCompare(b.valuationFn.id))
    .slice(0, maxLeads);
}
