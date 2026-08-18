/**
 * Cross-tree slot-graph merger.
 *
 * A per-tree slot-graph (one slither compilation) only finds intra-tree,
 * same-slot W→R pairs. Multi-contract protocols whose subsystems are
 * audited and compiled separately hide bugs in the SEAMS: a write in tree A
 * reached — via a cross-contract call — by a read in tree B that no single
 * audit and no single-tree slot-graph ever paired.
 *
 * This module merges N `SlotGraphArtifact`s and computes cross-contract
 * chain edges two ways:
 *   1. MECHANICAL (no wiring needed): a slot written in one contract and
 *      read in another (same slotId, different `contract`, or a shared slot
 *      whose `usedByContracts` spans trees). These are computed directly.
 *   2. WIRING-DRIVEN: a declared `WiringEntry` resolves a HighLevelCall
 *      `IFoo.bar()` in tree A to the implementing contract `Foo` in tree B,
 *      letting the merger bind a profile `compositeChains` template
 *      (dispatcher × lever × cross-contract slot read) to real sites.
 *
 * Output `CompositeChainInstance`s are what the chain-hunter consumes —
 * cross-contract seams, not single-surface intra-contract pairs.
 *
 * Purely mechanical + declarative: no protocol-specific code. The wiring
 * map and templates live in the protocol profile.
 */

import type {
  SlotGraphArtifact,
  SiteDescriptor,
  CrossContractEdge,
  CompositeChainInstance,
  CompositeAttackProfile,
} from './slot-graph-types.js';
import { coerceStringArray } from '../utils/coerce.js';

/** Declared cross-contract wiring: a call-site interface/contract type and
 * the concrete contract that implements it. Resolves cross-tree call edges
 * the per-tree extractor can't see. */
export interface WiringEntry {
  /** Interface or contract type name used at call sites (e.g. `IConditionalTokens`). */
  viaInterface: string;
  /** Concrete implementing contract — should appear in one of the artifacts. */
  toContract: string;
  /** True when this edge is a cross-trust-boundary callback (the high-leverage lever). */
  isLever?: boolean;
}

export interface CrossTreeOptions {
  /** Declared interface→contract wiring for edge resolution. */
  wiring?: WiringEntry[];
  /** Profile compositeChains + valueBearingSlots etc. drive template binding + scoring. */
  profile?: CompositeAttackProfile;
  /** Cap on emitted chains (highest score first). Default 64. */
  maxChains?: number;
}

export interface CrossTreeResult {
  edges: CrossContractEdge[];
  chains: CompositeChainInstance[];
  stats: {
    artifacts: number;
    contracts: number;
    crossContractSlots: number;
    edges: number;
    chains: number;
    reentrantChains: number;
  };
}

function qualified(site: SiteDescriptor): string {
  return `${site.contract}::${site.function}`;
}

/** A write or read site is "lever-ish" when it sits behind a callback /
 * attacker-controlled dispatch (the boundary the chain crosses). */
function siteIsLever(site: SiteDescriptor): boolean {
  return Boolean(site.hasAttackerControlledDispatch || site.viaDelegatecall);
}

/**
 * Merge per-tree artifacts and compute cross-contract chains.
 */
export function mergeSlotGraphs(
  artifacts: SlotGraphArtifact[],
  options: CrossTreeOptions = {},
): CrossTreeResult {
  const maxChains = options.maxChains ?? 64;
  const wiring = options.wiring ?? [];
  const profile = options.profile;
  const valueBearing = new Set(profile?.valueBearingSlots ?? []);
  const falsePositive = new Set(profile?.falsePositiveSlots ?? []);

  // Merge every site, tagging which artifact it came from.
  type TaggedSite = { site: SiteDescriptor; artifactIndex: number };
  const allWrites: TaggedSite[] = [];
  const allReads: TaggedSite[] = [];
  const contracts = new Set<string>();
  for (const [artifactIndex, art] of artifacts.entries()) {
    for (const w of art.writes) {
      allWrites.push({ site: w, artifactIndex });
      contracts.add(w.contract);
    }
    for (const r of art.reads) {
      allReads.push({ site: r, artifactIndex });
      contracts.add(r.contract);
    }
  }

  // Resolve a viaInterface name → implementing contract via wiring.
  const wiringByInterface = new Map<string, WiringEntry>();
  for (const w of wiring) wiringByInterface.set(w.viaInterface, w);

  const edges: CrossContractEdge[] = [];
  const chains: CompositeChainInstance[] = [];
  const crossContractSlots = new Set<string>();

  // ── 1. MECHANICAL: same-slot, different-contract W→R across trees ──────
  const writesBySlot = new Map<string, TaggedSite[]>();
  const readsBySlot = new Map<string, TaggedSite[]>();
  for (const tagged of allWrites) {
    const slotId = tagged.site.slotId;
    (writesBySlot.get(slotId) ?? writesBySlot.set(slotId, []).get(slotId)!).push(tagged);
  }
  for (const tagged of allReads) {
    const slotId = tagged.site.slotId;
    (readsBySlot.get(slotId) ?? readsBySlot.set(slotId, []).get(slotId)!).push(tagged);
  }

  for (const [slotId, writes] of writesBySlot) {
    if (falsePositive.has(slotId)) continue;
    const reads = readsBySlot.get(slotId) ?? [];
    for (const taggedWrite of writes) {
      for (const taggedRead of reads) {
        if (taggedWrite.artifactIndex === taggedRead.artifactIndex) continue;
        const write = taggedWrite.site;
        const read = taggedRead.site;
        if (write.contract === read.contract) continue; // intra-contract = the per-tree graph already has it
        crossContractSlots.add(slotId);
        const reentrant = siteIsLever(write) || siteIsLever(read);
        const edge: CrossContractEdge = {
          fromContract: write.contract,
          fromFunction: write.function,
          viaInterface: slotId.split('::')[0] ?? write.contract,
          toContract: read.contract,
          toFunction: read.function,
          callKind: reentrant ? 'callback' : 'external',
          isLever: reentrant,
        };
        edges.push(edge);
        chains.push({
          templateId: 'discovered:same-slot-cross-contract',
          edges: [edge],
          seedWrite: write,
          crossSites: [read],
          reentrant,
          score: scoreChain(slotId, write, read, reentrant, valueBearing),
          summary: `${slotId} written in ${qualified(write)} → read cross-contract in ${qualified(read)}${reentrant ? ' (lever/callback boundary)' : ''}`,
        });
      }
    }
  }

  // ── 2. WIRING-DRIVEN: bind profile compositeChains templates to sites ──
  for (const tmpl of profile?.compositeChains ?? []) {
    // Profiles author these as string[] OR a single delimited string —
    // coerce so a bare string isn't iterated character-by-character by Set.
    const dispatchers = new Set(coerceStringArray(tmpl.dispatchers));
    const levers = new Set(coerceStringArray(tmpl.levers));
    const wantSlots = new Set(coerceStringArray(tmpl.crossContractSlots));

    // Seed writes: writes whose Contract::function is a dispatcher or lever.
    const seeds = allWrites.filter(
      ({ site }) => dispatchers.has(qualified(site)) || levers.has(qualified(site)),
    );
    // Cross sites: any read/write on a template slot, in a contract OTHER than the seed's.
    const touches = [...allWrites, ...allReads].filter(({ site }) => wantSlots.has(site.slotId));
    if (seeds.length === 0 || touches.length === 0) continue;

    for (const taggedSeed of seeds) {
      const seed = taggedSeed.site;
      const crossSites = touches
        .filter((touch) => touch.artifactIndex !== taggedSeed.artifactIndex && touch.site.contract !== seed.contract)
        .map((touch) => touch.site);
      if (crossSites.length === 0) continue;
      const reentrant = levers.has(qualified(seed)) || siteIsLever(seed) || crossSites.some(siteIsLever);
      const tmplEdges: CrossContractEdge[] = crossSites.map((c) => {
        const w = wiringByInterface.get(c.slotId.split('::')[0] ?? '');
        return {
          fromContract: seed.contract,
          fromFunction: seed.function,
          viaInterface: w?.viaInterface ?? c.slotId.split('::')[0] ?? seed.contract,
          toContract: c.contract,
          toFunction: c.function,
          callKind: reentrant ? 'callback' : 'external',
          isLever: reentrant,
        };
      });
      edges.push(...tmplEdges);
      crossSites.forEach((c) => crossContractSlots.add(c.slotId));
      chains.push({
        templateId: tmpl.id,
        edges: tmplEdges,
        seedWrite: seed,
        crossSites,
        reentrant,
        score:
          12 +
          (reentrant ? 6 : 0) +
          crossSites.filter((c) => valueBearing.has(c.slotId)).length * 3,
        summary: `[${tmpl.id}] ${qualified(seed)} → ${crossSites.map(qualified).join(', ')} :: breaks ${tmpl.breaksInvariant}`,
      });
    }
  }

  chains.sort((a, b) => b.score - a.score);
  const capped = chains.slice(0, maxChains);

  return {
    edges,
    chains: capped,
    stats: {
      artifacts: artifacts.length,
      contracts: contracts.size,
      crossContractSlots: crossContractSlots.size,
      edges: edges.length,
      chains: capped.length,
      reentrantChains: capped.filter((c) => c.reentrant).length,
    },
  };
}

function scoreChain(
  slotId: string,
  write: SiteDescriptor,
  read: SiteDescriptor,
  reentrant: boolean,
  valueBearing: Set<string>,
): number {
  let score = 8;
  if (valueBearing.has(slotId)) score += 3;
  if (reentrant) score += 6;
  // attacker-tainted write into a cross-contract read is the money signal.
  if (write.tainted) score += 2;
  // public/external endpoints are reachable.
  if (write.functionVisibility === 'external' || write.functionVisibility === 'public') score += 1;
  if (read.functionVisibility === 'external' || read.functionVisibility === 'public') score += 1;
  return score;
}
