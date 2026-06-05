/**
 * Slot-graph artifact schema.
 *
 * Tier 2 ships the (slot, write-sites, read-sites, cross-function pairs)
 * subset. Tier 1 adds `extractedGates` to each pair AND `viaAssembly`/
 * `viaDelegatecall` resolution on Sites — both fields are optional so
 * Tier 2 consumers (loader, ranker, hunter) keep working unchanged.
 *
 * Anything Tier 1 needs to add MUST be optional here. Anything Tier 2
 * needs MUST be non-optional. Do not relax a field's optionality without
 * a migration plan — downstream code can become tightly bound to it.
 */

/** A storage slot or transient-storage slot the protocol mutates. */
export interface SlotDescriptor {
  /** Stable ID across runs: `${contract}::${variableName}` for declared vars,
   * or `transient::${keccakKey1}::${keccakKey2}::${baseSlot}` for transient
   * helper-based slots whose runtime key is computed at call time. */
  slotId: string;
  /** Contract that declares the slot. For transient helpers shared across
   * contracts (e.g. `UtilsLib.tExchange`), the declaring contract is the
   * library, but `usedByContracts` lists the call-sites' contracts. */
  declaringContract: string;
  /** Solidity variable name as declared (without struct member). */
  variableName: string;
  /** Solidity type expression, e.g. `mapping(bytes32 => MarketState)` or
   * `uint256`. Best-effort — slither's normalized type string. */
  typeExpression: string;
  /** True for EIP-1153 transient slots (TSTORE/TLOAD). */
  isTransient: boolean;
  /** Contracts whose code references this slot (callers of helpers, etc).
   * Empty for non-shared slots. */
  usedByContracts: string[];
}

/** A point in source where a slot is written or read. */
export interface SiteDescriptor {
  /** Matching `slotId` in SlotDescriptor. */
  slotId: string;
  /** Repo-relative file path. */
  file: string;
  /** 1-indexed start line. */
  line: number;
  /** 1-indexed end line. May equal `line` for single-line sites. */
  endLine: number;
  /** Containing contract name. */
  contract: string;
  /** Containing function name. May be `<constructor>`, `<fallback>`,
   * `<receive>`, or a generated name for free functions. */
  function: string;
  /** Function's external-visibility kind (`external`, `public`, `internal`,
   * `private`). Used by the ranker's "attacker-reachable" heuristic. */
  functionVisibility: 'external' | 'public' | 'internal' | 'private';
  /** Tier 1: write/read happens inside an `unchecked` block or assembly.
   * Tier 2 may leave unset; ranker treats as `false` when absent. */
  viaAssembly?: boolean;
  /** Tier 1: write/read happens through a delegatecall sink. */
  viaDelegatecall?: boolean;
  /** Tier 1: the modifier list applied to the containing function. Used
   * by the gate extractor as candidate gates. */
  modifiers?: string[];
  /** Tier 2 (structural): containing function's authorization is judged
   * privileged by the extractor — i.e. at least one modifier or inline
   * check reverts based on a msg.sender comparison against state. The
   * ranker uses this instead of name-matching modifier strings, which
   * was Midnight-specific. Absent means "not privileged" (default). */
  isPrivileged?: boolean;
  /** Tier 2 (structural): containing function dispatches into an
   * attacker-controlled address (the destination of a HighLevelCall or
   * LowLevelCall traces back to a function parameter, or to a state
   * slot last written by an unprotected setter). This replaces the
   * Midnight-specific CALLBACK_INTERFACE_METHODS name list. Absent
   * means "no user-supplied dispatch detected." */
  hasAttackerControlledDispatch?: boolean;
}

/** An interesting pairing of a write-site and a read-site on the same
 * slot, where execution can reach R from W within a single transaction.
 */
export interface ReachPair {
  slotId: string;
  write: SiteDescriptor;
  read: SiteDescriptor;
  /** True when the W→R path crosses an external-call boundary (re-entry
   * candidate). The single highest-value class for composite bugs. */
  reentrant: boolean;
  /** True when the path crosses a callback the protocol invokes on a
   * user-supplied address (`IBuyCallback`, `IRepayCallback`, `IOracle.price`,
   * etc). Subset of `reentrant` — the callback target is attacker-controlled. */
  viaCallback: boolean;
  /** Mirrors the underlying SlotDescriptor.isTransient. Populated by the
   * Python extractor at pair-generation time so the ranker can apply
   * the transient-reentry bonus to BOTH assembly-synthesized AND
   * Solidity-`transient`-keyword slots without re-looking up the slot
   * registry. Absent for legacy artifacts; treated as `false` when
   * absent. */
  slotIsTransient?: boolean;
  /** Tier 1: explicit gates statically extracted along the W→R path. Each
   * entry describes a guard the attacker must satisfy or bypass. Tier 2
   * leaves this field absent and the LLM enumerates gates itself. */
  extractedGates?: ExtractedGate[];
  /** Tier 1 metadata: the call-graph edges traversed from W to R, useful
   * for the gate extractor and for explaining the hypothesis to humans. */
  pathEdges?: PathEdge[];
}

/** A gate (require / modifier / if-revert / transient lock) on a W→R path.
 * Populated by Tier 1's gate extractor.
 */
export interface ExtractedGate {
  kind: 'require' | 'modifier' | 'if-revert' | 'transient-lock' | 'assert';
  file: string;
  line: number;
  /** The raw predicate text (`msg.sender == roleSetter`,
   * `!liquidationLocked(id, seller)`, etc). Used by the LLM judge. */
  predicate: string;
  /** State slots the predicate reads to decide. The LLM judges whether
   * any of these slots are attacker-mutable. */
  readsSlots: string[];
}

/** A call-graph edge along a W→R path. */
export interface PathEdge {
  fromFunction: string;
  toFunction: string;
  callKind: 'internal' | 'external' | 'delegatecall' | 'callback';
}

/** A ranked composite-attack hypothesis ready for LLM judgment. */
export interface RankedHypothesis {
  /** Stable hypothesis ID: `${slotId}::${writeFile}:${writeLine}->${readFile}:${readLine}`. */
  hypothesisId: string;
  pair: ReachPair;
  /** Heuristic score from the ranker (higher = more interesting). */
  score: number;
  /** Per-rule contributions to `score`, for transparency. */
  scoreBreakdown: ScoreContribution[];
  /** Human-readable one-line summary used in logs and the hunter prompt. */
  summary: string;
}

export interface ScoreContribution {
  rule: string;
  delta: number;
  reason: string;
}

/** Top-level artifact emitted by Phase 0-2 (slither) and consumed by
 * Phase 3 (ranker) and Phase 4 (hunter). */
export interface SlotGraphArtifact {
  /** Schema version. Bump when fields become required or semantics shift. */
  schemaVersion: '2.0';
  /** When the artifact was generated. */
  generatedAt: string;
  /** Absolute path to the analyzed repo root. */
  repoPath: string;
  /** Glob patterns the slither run was scoped to. */
  scopeGlobs: string[];
  /** Slither version used. */
  slitherVersion: string;
  /** All slots discovered in scope. */
  slots: SlotDescriptor[];
  /** All write sites (one entry per (slot, location)). */
  writes: SiteDescriptor[];
  /** All read sites (one entry per (slot, location)). */
  reads: SiteDescriptor[];
  /** All cross-function (W, R) pairs (same-function pairs are filtered
   * out by Phase 2). */
  pairs: ReachPair[];
  /** Diagnostics from the extractor — warnings, dropped slots, etc. */
  diagnostics: ExtractorDiagnostic[];
}

export interface ExtractorDiagnostic {
  level: 'info' | 'warn' | 'error';
  message: string;
  file?: string;
  context?: string;
}

/** The bundle the orchestrator stores on AuditContext after Phase 3.
 * Mirrors the relational-graph wiring shape (artifact + per-hunter
 * injection slice + availability flag + stats). */
export interface SlotGraphContext {
  artifact: SlotGraphArtifact;
  /** Ranked hypotheses ready to feed the slot-graph hunter, capped at
   * `maxHypotheses`. */
  hypotheses: RankedHypothesis[];
  /** Stats surfaced to run summary. */
  stats: {
    totalSlots: number;
    totalWrites: number;
    totalReads: number;
    totalPairs: number;
    reentrantPairs: number;
    rankedHypotheses: number;
    cacheHit: boolean;
    extractionMs: number;
  };
}

/** Schema-version guard used by the loader. */
export function isSupportedSchemaVersion(v: unknown): v is '2.0' {
  return v === '2.0';
}

// ─── compositeAttackProfile — per-protocol knowledge ───────────────────
//
// Lives as a section of the protocol profile JSON. The slot-graph
// extractor stays purely mechanical; protocol-specific knowledge
// (which slots are interesting, which functions are dispatchers, what
// invariants matter) lives here, declaratively. The ranker reads
// `compositeAttackProfile` and joins it against the mechanical
// artifact at scoring time.
//
// Adding a new protocol = adding a section here (or generating one
// from a survey). No Python code changes required.

/** One high-leverage invariant the protocol asserts about a specific
 * slot field. Surfaced in the hunter prompt per-pair so the LLM
 * judges violation hypotheses against stated guarantees. */
export interface ProfileInvariant {
  /** Slot ID matching what the extractor emits, e.g. `Midnight::marketState`. */
  slot: string;
  /** Optional struct-field qualifier when C1's field-level granularity
   * is available. Empty/absent means whole-slot invariant. */
  field?: string;
  /** Plain-English statement of the invariant, with a short citation
   * (audit ID, whitepaper §, etc.) where possible. The LLM uses this
   * as the "claim the attacker must falsify." */
  claim: string;
}

/** Per-protocol score adjustments. ALL fields optional — ranker falls
 * back to its DEFAULT_PROFILE_WEIGHTS when a key is absent. */
export interface ProfileRankingWeights {
  bonuses?: {
    /** Pair touches a slot listed in `valueBearingSlots`. */
    valueBearingSlot?: number;
    /** Write or read function is in `dispatcherFunctions`. */
    dispatcherFunction?: number;
    /** Write or read function is in `snapshotBoundFunctions`. */
    snapshotBoundFunction?: number;
    /** Pair touches a slot listed in `transientLockSlots`. */
    transientLockSlot?: number;
    /** Pair touches a slot named by an entry in `highLeverageInvariants`. */
    highLeverageInvariantSlot?: number;
  };
  penalties?: {
    /** Slot listed in `falsePositiveSlots` (negative number). */
    falsePositiveSlot?: number;
  };
}

export interface CompositeAttackProfile {
  /** Slot IDs the protocol considers high-leverage. Cross-reference
   * the IDs the extractor emits. */
  valueBearingSlots?: string[];
  /** Slot IDs to down-rank as known false-positives (constants
   * pretending to be state, deployment-time-only writes, etc.). */
  falsePositiveSlots?: string[];
  /** Callback method names this protocol uses on user-supplied
   * addresses. Backup for the extractor's dataflow detection when
   * destinations come from runtime-decoded message payloads (bridges,
   * cross-chain). Each entry is a function name without contract
   * qualifier — matched anywhere it appears as a HighLevelCall target. */
  callbackInterfaceMethods?: string[];
  /** Qualified function names (`Contract::function`) that are
   * multicall / module-router dispatchers. Used to unlock
   * bidirectional sibling co-reachability (B2) for protocols whose
   * dispatcher implementation slither couldn't auto-detect. */
  dispatcherFunctions?: string[];
  /** Qualified function names that validate a caller-supplied snapshot
   * (Cluster memory cluster, merkle proof, signed-order replay, etc.).
   * High-leverage composite class. */
  snapshotBoundFunctions?: string[];
  /** Slot IDs the protocol uses as transient reentry / atomicity
   * locks. Backup for the extractor's IR-arg keying. */
  transientLockSlots?: string[];
  /** High-leverage invariants tied to specific slots. Hunter prompt
   * surfaces these per-pair. */
  highLeverageInvariants?: ProfileInvariant[];
  /** Per-protocol score tuning. ABSENT defaults to
   * DEFAULT_PROFILE_WEIGHTS in the ranker. */
  ranking?: ProfileRankingWeights;
}
