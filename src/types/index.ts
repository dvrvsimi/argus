// ─── Shared File Content ────────────────────────────────────────────────────
// Canonical definition — used across orchestrator, hunters, deterministic, etc.

export interface FileContent {
  /** Relative path within the repo. */
  path: string;
  /** Full file content. */
  content: string;
  /** Character count (content.length). */
  chars: number;
}

// ─── Relational Graph (Phase: cross-contract context layer) ─────────────────
// Protocol-agnostic deterministic graph computed at scope time. Every hunter
// gets a personalized slice of this graph injected into its prompt so it can
// reason across files/contracts without re-discovering relations.
//
// Nodes are function-level (plus modifiers/variables/events as adjacent
// metadata). Edges encode calls, inheritance, reads/writes, and bounded
// reachability. The chain-hunter consumes the graph directly — it does not
// re-extract relations.

/** Kinds of nodes the graph tracks. */
export type RelationalNodeKind = 'function' | 'modifier' | 'variable' | 'event' | 'contract';

/** Distinguishes the call-type semantics for an edge. */
export type RelationalCallType =
  | 'internal'
  | 'external'
  | 'library'
  | 'delegatecall'
  | 'staticcall'
  | 'create'
  | 'unknown';

/** Kinds of edges the graph tracks. */
export type RelationalEdgeKind =
  | 'calls'          // function → function (with callType detail)
  | 'inherits'       // contract → contract
  | 'reads'          // function → storage variable
  | 'writes'         // function → storage variable
  | 'modifies'       // function → modifier (decorates)
  | 'reaches'        // bounded BFS reachability (function → function)
  | 'gates'          // modifier → role
  | 'transitions'    // function → state-variable transition
  | 'passes-memory'  // function → callee; arg is a memory/calldata local/struct snapshot
  | 'temporal-after';// intra-function ordering (currently encoded as node metadata, not edges)

/** Source span for graph objects. Lines/columns are 1-indexed when present. */
export interface RelationalSourceRange {
  startLine: number;
  endLine: number;
  startColumn?: number;
  endColumn?: number;
  startOffset?: number;
  length?: number;
  extractor: 'fallback' | 'slither' | 'manual';
}

export interface PathGuardEvidence {
  line: number;
  kind: 'require' | 'if-revert' | 'assert' | 'guard-call' | 'modifier' | 'role';
  condition: string;
  confidence: 'high' | 'medium' | 'low';
  matchedMissingGuards?: string[];
}

export type ControlActor = 'attacker' | 'owner-admin' | 'protocol' | 'oracle' | 'external-user' | 'mixed' | 'unknown';
export type ControlStrength = 'direct' | 'derived' | 'bounded' | 'gated' | 'unknown';
export type ControlSubjectKind =
  | 'param'
  | 'call-target'
  | 'selector'
  | 'storage-write'
  | 'movement-arg'
  | 'signature-field'
  | 'oracle-input'
  | 'unknown';

export interface ControlSummary {
  actor: ControlActor;
  strength: ControlStrength;
  reason: string;
}

export interface AttackerControlFact extends ControlSummary {
  subject: string;
  subjectKind: ControlSubjectKind;
  line?: number;
}

export interface ValueMovementArgumentEvidence {
  expression: string;
  role: 'sender' | 'receiver' | 'quantity' | 'asset' | 'unknown';
  control?: ControlSummary;
}

export interface ValueMovementSite {
  sink: string;
  method: string;
  receiver?: string;
  args?: string[];
  line?: number;
  kind: 'transfer' | 'transferFrom' | 'mint' | 'burn' | 'wrap' | 'unwrap' | 'deposit' | 'withdraw' | 'redeem' | 'native-send' | 'fee' | 'unknown';
  sender?: ValueMovementArgumentEvidence;
  recipient?: ValueMovementArgumentEvidence;
  quantity?: ValueMovementArgumentEvidence;
}

export type SemanticOperationKind =
  | 'read'
  | 'write'
  | 'call'
  | 'guard'
  | 'transition'
  | 'unknown';

export interface SemanticOperationFact {
  id: string;
  kind: SemanticOperationKind;
  irType?: string;
  expression?: string;
  target?: string;
  receiver?: string;
  method?: string;
  args?: string[];
  callType?: RelationalCallType;
  valueExpression?: string;
  movement?: ValueMovementSite;
  sourceRange?: RelationalSourceRange;
  line?: number;
  reads?: string[];
  writes?: string[];
  guardCondition?: string;
  taintSources?: string[];
}

export interface SemanticGuardFact {
  id: string;
  kind: 'require' | 'assert' | 'if' | 'modifier' | 'revert' | 'unknown';
  condition: string;
  sourceRange?: RelationalSourceRange;
  line?: number;
  dominatesOperationIds?: string[];
}

export interface SemanticStateTransitionFact {
  variable: string;
  from?: string;
  to?: string;
  sourceRange?: RelationalSourceRange;
  line?: number;
  guardOperationIds?: string[];
}

export interface SemanticFunctionSummary {
  extractor: 'slither-semantic';
  nodeIds?: string[];
  cfgNodeCount: number;
  operationCount: number;
  externalCallCount: number;
  lowLevelCallCount: number;
  valueMovementCount: number;
  guardCount: number;
  transitionCount: number;
  guards?: SemanticGuardFact[];
  operations?: SemanticOperationFact[];
  stateTransitions?: SemanticStateTransitionFact[];
  diagnostics?: string[];
}

/** A single function (or modifier/variable/event/contract) node. */
export interface RelationalNode {
  /** Stable id: `<file>::<contract>::<symbol>[(<paramTypes>)]` */
  id: string;
  /** Repo-relative file path. */
  file: string;
  /** Contract/library/interface that owns the symbol; `null` if free-floating. */
  contract: string | null;
  /** Bare symbol name. */
  name: string;
  /** Kind of node. */
  kind: RelationalNodeKind;
  /** For `contract` nodes, the Solidity container type; optional on other nodes. */
  contractType?: 'contract' | 'library' | 'interface';
  /** 1-indexed start line in the file. */
  line?: number;
  /** Best-known AST/parser source range for this node. Prefer this over name regex slicing. */
  sourceRange?: RelationalSourceRange;
  /** Function signature with paramTypes, e.g. `presentPOI(address,bytes32,uint256)`. */
  signature?: string;
  /** Best-effort Solidity return type tokens for functions, e.g. `IERC20`. */
  returnTypes?: string[];
  /** Solidity visibility. */
  visibility?: 'public' | 'external' | 'internal' | 'private' | 'unknown';
  /** Mutability modifiers (`view`, `pure`, `payable`). */
  mutability?: string;
  /** Modifier-chain names applied to the function. */
  modifiers?: string[];
  /** Role identifiers parsed from `onlyRole(ROLE_X)` modifier args. */
  roles?: string[];
  /** Storage state-variables this function reads. */
  reads?: string[];
  /** Storage state-variables this function writes. */
  writes?: string[];
  /** Best-effort declared type for variable nodes (e.g. `IERC20`, `mapping`). */
  declType?: string;
  /** Best-effort receiver/member types keyed by identifier or dotted path for functions and typed state vars. */
  memberTypes?: Record<string, string>;
  /** Contract-scoped `using Library for Type` rules keyed by normalized type token. */
  usingFor?: Record<string, string[]>;
  /** External calls in raw `Target.method` form. */
  calls?: string[];
  /** Best-effort taint/control facts for params, call args, signatures, oracle inputs, and movement sinks. */
  controlFacts?: AttackerControlFact[];
  /** Inheritance lineage (for `contract` nodes). */
  inherits?: string[];
  /** Crude arithmetic-density count (`+ - * / %` operator hits). */
  arithmeticOps?: number;
  /** Returns at least one cross-contract `.call*` / `delegatecall` low-level edge. */
  hasLowLevelCall?: boolean;
  /**
   * Conditions captured from `require(cond, ...)` calls inside the body.
   * Deduped, sorted, capped at 16 entries (each entry ≤ 80 chars). Empty/
   * absent when the symbol is an interface stub or has no requires.
   */
  requires?: string[];
  /**
   * Per-function ordered log of body operations, used by the chain-hunter to
   * spot temporal patterns like "write then external call". Read/write/call
   * entries are recorded in source order, capped at 32 entries to bound
   * payload size.
   */
  temporalOrdering?: Array<{
    kind: 'read' | 'write' | 'call';
    target: string;
    line: number;
    receiver?: string;
    method?: string;
    args?: string[];
  }>;
  /** Slither/SlithIR-backed semantic facts. Advisory breadth signal, not a proof by itself. */
  semanticSummary?: SemanticFunctionSummary;
}

/** A typed edge between two nodes (by id). */
export interface RelationalEdge {
  from: string;
  to: string;
  kind: RelationalEdgeKind;
  /** Optional sub-type (e.g. `delegatecall` for a `calls` edge). */
  callType?: RelationalCallType;
  /** Optional source line for the edge (for `calls`/`reads`/`writes`). */
  line?: number;
  /** Optional source-derived control summary; advisory, never a safety proof. */
  control?: ControlSummary;
}

/** A role mapping: function → modifier → role → holders. */
export interface RoleEdge {
  /** Function id that is gated by the role. */
  functionId: string;
  /** Role identifier (e.g. `DEFAULT_ADMIN_ROLE`). */
  role: string;
  /** Concrete static holders resolved from `_grantRole(role, addr)` (best-effort). */
  staticHolders: string[];
}

/** A storage variable that behaves as a state machine + functions that transition it. */
export interface StateMachineRecord {
  /** Storage variable name (assumed enum-like). */
  variable: string;
  /** Contract that owns the variable. */
  contract: string;
  /** Function ids that write the variable. */
  transitionFunctions: string[];
}

/** The complete relational graph for a repo. */
export interface RelationalGraph {
  /** Indexed by node id. */
  nodes: Map<string, RelationalNode>;
  /** All edges. Order is deterministic (insertion order). */
  edges: RelationalEdge[];
  /** Role-gating edges (function ↔ role ↔ holders). */
  roleMap?: RoleEdge[];
  /** Detected enum-like state machines and the functions that transition them. */
  stateMachines?: StateMachineRecord[];
  /** Struct field type metadata keyed by struct name, used for cross-file member expansion. */
  structTypes?: Record<string, Record<string, string>>;
  /** Which extractor produced this graph (for logging/debug). */
  extractor: 'slither' | 'fallback' | 'merged' | 'empty';
  /** Per-file extractor used (for partial-merge cases). */
  fileExtractors?: Record<string, 'slither' | 'fallback'>;
  /** Repo-level semantic artifact stats/diagnostics when Slither semantic extraction succeeded. */
  semanticStats?: {
    schemaVersion: string;
    extractor: 'slither-semantic';
    functions: number;
    operations: number;
    valueMovements: number;
    guards: number;
    stateTransitions: number;
    diagnostics: string[];
  };
}

/**
 * A structural "guard-asymmetry" lead: the same sink (a storage slot or a callee) is reached
 * by ≥2 attacker-reachable paths whose guard-sets differ, and the weaker path's guards are a
 * strict SUBSET of a sibling's. The sibling is the evidence the guard is required. Name-free,
 * self-validating. Produced by static-analysis/guard-asymmetry.ts.
 */
export interface GuardAsymmetryLead {
  sinkKind: 'callee' | 'slot';
  sinkId: string;
  sinkName: string;
  weak: { id: string; name: string; file: string; visibility: string; guards: string[] };
  strong: { id: string; name: string; guards: string[] };
  missingGuards: string[];
  inlineGuards?: PathGuardEvidence[];
  score: number;
  rationale: string;
}

/**
 * A "liability-omission" lead: a valuation function (view, combines ≥2 storage reads) reads an
 * asset slot but omits a sibling slot that a mint co-writes and that ≥2 functions write
 * (claim-like) yet no valuation reads — so the price/NAV overstates equity. The TMX/Makina
 * class. Produced by static-analysis/liability-omission.ts. Name-free.
 */
export interface LiabilityOmissionLead {
  valuationFn: { id: string; name: string; file: string };
  assetSlot: string;
  liabilitySlot: string;
  mintFn: { id: string; name: string };
  liabilityWriters: number;
  score: number;
  rationale: string;
}

/**
 * An "approval-drain" lead (the dominant 2026 EVM class: SwapNet/Aperture/ZetaChain): a
 * public/external function dispatches an external call to an ATTACKER-CONTROLLED target with no
 * privilege gate. If the contract holds users' standing ERC-20 approvals, the attacker makes it
 * call transferFrom(victim, attacker). Built over the slot-graph's `hasAttackerControlledDispatch`
 * + `isPrivileged` flags (static-analysis/approval-drain.ts). Name-free.
 */
export interface ApprovalDrainLead {
  contract: string;
  function: string;
  file: string;
  line: number;
  visibility: string;
  slotId: string;
  valueBearing: boolean;
  viaDelegatecall: boolean;
  alsoTaintedWrite: boolean;
  score: number;
  rationale: string;
}

/**
 * Structural value-movement guard lead: an attacker-reachable function performs a
 * token/native/collateral movement operation with a weaker guard set than a sibling
 * movement path. This is intentionally broad and emits leads, not findings.
 */
export interface ValueMovementGuardLead {
  movementKind: 'transfer' | 'transferFrom' | 'mint' | 'burn' | 'wrap' | 'unwrap' | 'deposit' | 'withdraw' | 'redeem' | 'native-send' | 'fee' | 'unknown';
  movementSink: string;
  movementSite?: ValueMovementSite;
  controlEvidence?: ControlSummary[];
  weak: { id: string; name: string; file: string; visibility: string; guards: string[] };
  strong: { id: string; name: string; guards: string[] };
  missingGuards: string[];
  inlineGuards?: PathGuardEvidence[];
  missingEvidence?: string[];
  safeEvidence?: string[];
  intendedDesignChecks?: string[];
  score: number;
  rationale: string;
}

export interface StateMachineTransitionLead {
  variable: string;
  contract: string;
  weak: { id: string; name: string; file: string; visibility: string; guards: string[] };
  strong?: { id: string; name: string; guards: string[] };
  missingGuards: string[];
  inlineGuards?: PathGuardEvidence[];
  controlEvidence?: ControlSummary[];
  missingEvidence?: string[];
  safeEvidence?: string[];
  intendedDesignChecks?: string[];
  score: number;
  rationale: string;
}

export interface SignatureReplayLead {
  function: { id: string; name: string; file: string; visibility: string };
  nonceSlots: string[];
  orderSlots: string[];
  signatureSignals: string[];
  controlEvidence?: ControlSummary[];
  missingEvidence?: string[];
  safeEvidence?: string[];
  intendedDesignChecks?: string[];
  score: number;
  rationale: string;
}

export interface OracleSettlementLead {
  function: { id: string; name: string; file: string; visibility: string };
  oracleSignals: string[];
  settlementSignals: string[];
  controlEvidence?: ControlSummary[];
  missingEvidence?: string[];
  safeEvidence?: string[];
  intendedDesignChecks?: string[];
  score: number;
  rationale: string;
}

export interface CallbackValueCompositeLead {
  function: { id: string; name: string; file: string; visibility: string };
  sequence: Array<{ kind: 'read' | 'write' | 'call'; target: string; line: number }>;
  valueSignals: string[];
  controlEvidence?: ControlSummary[];
  missingEvidence?: string[];
  safeEvidence?: string[];
  intendedDesignChecks?: string[];
  score: number;
  rationale: string;
}

/** Personalized slice of the graph injected into a hunter prompt. */
export interface RelationalContext {
  /** Pre-formatted XML-wrapped injection string ready to splice into a hunter prompt. */
  injectionText: string;
  /** Tokenizer estimate (chars/4 heuristic). */
  tokenEstimate: number;
  /** Node ids included in the injection, in rank order. */
  includedNodes: string[];
  /** Human-readable label of the personalization seed used. */
  rankPersonalization: string;
}

export interface RelationalQualitySummary {
  functionNodes: number;
  contractNodes: number;
  variableNodes: number;
  modifierNodes: number;
  eventNodes: number;
  callEdges: number;
  resolvedCallEdges: number;
  unresolvedCallEdges: number;
  resolvedQualifiedCallEdges: number;
  resolvedBareCallEdges: number;
  unresolvedQualifiedCallEdges: number;
  unresolvedBareCallEdges: number;
  externalCallEdges: number;
  lowLevelCallEdges: number;
  stateReadEdges: number;
  stateWriteEdges: number;
  passesMemoryEdges: number;
  reachEdges: number;
  functionsWithStateAccess: number;
  functionsWithRequires: number;
  functionsWithTemporalOrdering: number;
  functionsWithMemberTypes: number;
}

// Chain and language detection
export type ChainType = 'solana' | 'evm' | 'stellar';
export type Language = 'rust' | 'solidity' | 'vyper';
export type Framework = 'anchor' | 'native' | 'foundry' | 'hardhat' | 'brownie' | 'soroban';

// Vulnerability types
export type VulnerabilityType =
  // EVM-specific
  | 'reentrancy-classic'
  | 'reentrancy-cross-function'
  | 'reentrancy-cross-contract'
  | 'reentrancy-read-only'
  | 'flash-loan-governance'
  | 'flash-loan-oracle'
  | 'flash-loan-collateral'
  | 'oracle-spot-price'
  | 'oracle-twap-manipulation'
  | 'oracle-staleness'
  | 'access-control-missing'
  | 'access-control-bypass'
  | 'proxy-uninitialized'
  | 'proxy-storage-collision'
  | 'proxy-function-clashing'
  | 'integer-overflow'
  | 'integer-underflow'
  | 'unchecked-return'
  | 'delegatecall-injection'
  | 'frontrunning'
  | 'sandwich-attack'
  | 'mev-extraction'
  | 'token-fee-on-transfer'
  | 'token-rebasing'
  | 'token-first-depositor'
  | 'token-missing-return'
  // Solana-specific
  | 'missing-signer-check'
  | 'missing-owner-check'
  | 'pda-validation-missing'
  | 'pda-bump-seed-canonicalization'
  | 'account-data-mismatch'
  | 'account-reinitialization'
  | 'account-closure-revival'
  | 'cpi-arbitrary'
  | 'sysvar-spoofing'
  | 'type-cosplay'
  | 'duplicate-mutable-accounts'
  // Stellar/Soroban-specific (from Scout detectors + Veridise)
  | 'stellar-missing-auth'
  | 'stellar-unprotected-upgrade'
  | 'stellar-wrong-auth-target'
  | 'stellar-unrestricted-transfer-from'
  | 'stellar-nondeterministic-auth-args'
  | 'stellar-zero-address'
  | 'stellar-dos-unbounded'
  | 'stellar-dos-instance-storage'
  | 'stellar-dos-vector-revert'
  | 'stellar-type-conversion-risk'
  | 'stellar-ttl-invalidation-bypass'
  | 'stellar-unsafe-unwrap'
  | 'stellar-unsafe-expect'
  | 'stellar-unsafe-map-get'
  | 'stellar-integer-overflow'
  | 'stellar-divide-before-multiply'
  | 'stellar-incorrect-exponentiation'
  | 'stellar-insufficiently-random'
  | 'stellar-assert-violation'
  | 'stellar-unsafe-block'
  | 'stellar-unprotected-mapping'
  | 'stellar-panic-error'
  // Cross-chain
  | 'bridge-signature-verification'
  | 'bridge-message-replay'
  | 'cross-chain-access-control';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

// ─── Structured Exploit Path (Feature 2: SmartState/PriceSleuth) ────────────

/**
 * Tracks which variables are attacker-influenced at each step
 * of the exploit path (SmartState taint model).
 */
export interface TaintedVariable {
  /** Variable name or storage slot */
  name: string;
  /** How the attacker controls it */
  taint_source: 'direct_input' | 'computed_from_tainted' | 'oracle_dependent' | 'state_dependent';
}

/**
 * One step in the taint propagation path from entry to sink.
 */
export interface ExploitPathStep {
  step: number;
  /** Concrete function signature: Contract.function(type1,type2) */
  function_signature: string;
  /** file:line — machine-parseable location */
  location: string;
  /** What the attacker controls at this step */
  attacker_control: 'full' | 'partial' | 'none';
  /** Which variables are tainted (attacker-influenced) at this point */
  tainted_variables: TaintedVariable[];
  /** State change caused by this step — concrete, not prose */
  state_change: string;
}

/**
 * Structured exploit path following the SmartState taint propagation model
 * with PriceSleuth-inspired sink naming and Clockwork Finance economic model.
 * Machine-parseable for future Foundry PoC generation (ReX readiness).
 */
export interface ExploitPath {
  /** Fully qualified entry: file:line:Contract.function */
  entry_point: string;
  /** Ordered taint propagation flow from entry to sink */
  data_flow: ExploitPathStep[];
  /** Did tainted data reach the vulnerable sink? */
  sink_reached: boolean;
  /** The vulnerable operation (e.g., "token.transfer(attacker, amount)") */
  sink_operation: string;
  /** Attacker control level at the sink */
  attacker_control_at_sink: 'full' | 'partial' | 'none';
  /** If the path broke, where and why? null if sink_reached=true */
  path_broken_at: string | null;
  /** For financial exploits: economic model (Clockwork Finance EV) */
  economic_model: {
    /** Capital required (e.g., "flash loan: 100M USDC from Aave V3") */
    capital_required: string;
    /** Extracted value */
    extracted_value: string;
    /** Cost (gas + fees + flash loan premium) */
    cost: string;
    /** Net profit = extracted - cost */
    net_profit: string;
  } | null;
}

export interface CodeLocation {
  file: string;
  line: number;
  endLine?: number;
  column?: number;
}

export interface Finding {
  id: string;
  type: VulnerabilityType;
  severity: Severity;
  confidence: number; // 0.0 - 1.0

  // Location
  chain: ChainType;
  file: string;
  lines: [number, number];
  function?: string;

  // Evidence
  source?: CodeLocation;
  sink?: CodeLocation;
  dataFlow?: CodeLocation[];
  codeSnippet: string;

  // Analysis
  description: string;
  brokenAssumption?: string;
  exploitScenario?: string[];
  prerequisites?: string[];

  // Cross-references
  relatedFindings?: string[];
  cweId?: string;

  // Validation status
  validated: boolean;
  excluded: boolean;
  exclusionReason?: string;

  // Remediation
  recommendation: string;
  references: string[];
}

export interface HunterResult {
  hunterId: string;
  timestamp: string;
  duration: number;
  findings: Finding[];
  errors?: string[];
}

// Recon profile types
export interface EntryPoint {
  file: string;
  line: number;
  name: string;
  visibility: 'public' | 'external' | 'internal' | 'private';
  modifiers: string[];
  parameters: Array<{ name: string; type: string }>;
  stateChanges: string[];
  externalCalls: Array<{
    line: number;
    target: string;
    callType: 'call' | 'delegatecall' | 'staticcall' | 'transfer' | 'send';
  }>;
}

export interface ExternalIntegration {
  protocol: string;
  interfaces: string[];
  callbacks: string[];
  assumptions: string[];
}

export interface CodebaseProfile {
  chain: ChainType;
  language: Language;
  framework?: Framework;

  // Entry points
  entryPoints: EntryPoint[];

  // For Solana
  programs?: Array<{
    name: string;
    path: string;
    instructions: string[];
  }>;
  pdaDerivations?: Array<{
    seeds: string[];
    program: string;
    location: CodeLocation;
  }>;
  cpiCalls?: Array<{
    source: string;
    target: string;
    location: CodeLocation;
  }>;

  // For EVM
  contracts?: Array<{
    name: string;
    path: string;
    isProxy: boolean;
    inherits: string[];
  }>;
  proxyPattern?: 'transparent' | 'uups' | 'beacon' | 'diamond' | 'none';
  storageLayout?: Array<{
    slot: number;
    name: string;
    type: string;
  }>;

  // Common
  externalIntegrations: ExternalIntegration[];
  accessControlModel: {
    type: 'ownable' | 'access-control' | 'custom' | 'none';
    roles?: string[];
  };
  oracleUsage?: Array<{
    provider: string;
    dataFeed: string;
    usage: string;
  }>;
  upgradeability: {
    upgradeable: boolean;
    pattern?: string;
    authority?: string;
  };
  securityMechanisms: {
    reentrancyGuard: boolean;
    pausable: boolean;
    rateLimit: boolean;
    slippageProtection: boolean;
  };
  riskIndicators: string[];
}

// ═══════════════════════════════════════════════════════════════════════════════
// V2 Extensions
// ═══════════════════════════════════════════════════════════════════════════════

// ─── Reasoning Chain ─────────────────────────────────────────────────────────
// VulAgent (2025): structured hypotheses with triggering conditions
// reduce FP by 36%. No numeric confidence — LLMs are poorly calibrated
// (Kadavath et al., 2022).

export interface ReasoningChain {
  hypothesis: {
    /** Where this hypothesis came from. */
    source: 'hunter_discovery' | 'cross_reference' | 'protocol_context' | 'deterministic';
    /** What triggered this hypothesis. */
    trigger: string;
    /** Qualitative — not numeric. */
    initial_confidence: 'high' | 'medium' | 'low';
  };
  /** Concrete code references supporting the finding. */
  evidence_for: string[];
  /** Concrete code references that could disprove it. */
  evidence_against: string[];
  /** How this hypothesis was resolved. */
  resolution: 'under_assessment' | 'reported' | 'rejected_by_hunter' | 'rejected_by_falsifier';
  /** Why it was reported or rejected. */
  resolution_reason: string;
}

// ─── Falsification Result ─────────────────────────────────────────────────────
// GPTScan (ICSE 2024): falsification framing reduces FP by ~66%.

export type FalsificationMethod =
  | 'poc_execution'
  | 'invariant_check'
  | 'access_control_trace'
  | 'value_bound_analysis';

export interface FalsificationAttempt {
  method: FalsificationMethod;
  description: string;
  result: 'disproved' | 'inconclusive' | 'confirmed' | 'path-hint';
  evidence: string;
  execution_output?: string;
}

export type FalsificationStatus =
  | 'confirmed'
  | 'triage'
  | 'disproved'
  /**
   * Terminal demotion by a HIGH-CONFIDENCE TYPED notABugRule (verdict='kill',
   * confidence='high', score >= active threshold). Distinct from `disproved`
   * (which is the validator/source-gate rejecting a claim on its merits): an
   * `excluded_notabug` finding was auto-demoted because it re-discovers a
   * surface the protocol profile encodes as known-OOS / already-refuted. Like
   * `disproved`, it does NOT count as survived/triage/needs-context — it gets
   * its own honest bucket in the report so the OOS net is visible at a glance.
   * Only TYPED rules above threshold reach here; prose fuzzy matches ANNOTATE
   * (needs-context/triage) but never land here, so a real bug is never hidden
   * on a phrase overlap.
   */
  | 'excluded_notabug'
  | 'needs-poc'
  | 'needs-context'
  | 'pre-deployment-regression'
  | 'validator-error'
  | 'validator-parse-error'
  | 'validator-inconclusive'
  /** Eligibility/citation rejection, not a verdict about candidate validity. */
  | 'gate-rejected'
  /** Legacy serialized gate outcome; readers normalize it to gate-rejected. */
  | 'failed-validation'
  /**
   * The falsifier could not assess the finding at all because the provider
   * refused the call or failed at transport/runtime level (roadmap §2.4).
   * NEVER counts as disproved or as negative evidence; `unassessedReason`
   * distinguishes 'provider-refusal' from 'provider-error'.
   */
  | 'unassessed';

/**
 * Where does the cited code path live, relative to the deployed bytecode?
 *
 * - `deployed`: explicit deployed-source verification matched the cited path.
 * - `local-only`: explicit verification showed the audited/repository source
 *   differs from the deployed source.
 * - `both`: the cited audited snapshot and verified deployed source match.
 * - `unknown`: no deployed-source identity was supplied or verification was
 *   insufficient. Audit-snapshot inclusion alone never implies deployment.
 */
export type DeploymentStatus = 'deployed' | 'local-only' | 'both' | 'unknown';

/** Whether the cited source belongs to the immutable snapshot selected for this audit. */
export type AuditedSnapshotStatus = 'included' | 'repository-only' | 'unknown';

/** Explicit comparison between audited source and a pinned deployed target. */
export interface DeploymentVerification {
  status: 'verified-match' | 'verified-mismatch';
  evidence: string;
  chainId?: number;
  address?: string;
  blockNumber?: number;
  codeHash?: string;
}

/** Structured identity for the value, authority, or protocol state affected by a claim. */
export interface AffectedAssetIdentity {
  name: string;
  kind?: 'native-asset' | 'token' | 'share' | 'liability' | 'authority' | 'protocol-state' | 'other';
  chain?: ChainType;
  address?: string;
  identifier?: string;
}

export type ProofLevel =
  | 'none'
  | 'path-hint'
  | 'static'
  | 'executable'
  | 'fork'
  | 'invariant'
  | 'deterministic';

export interface FalsificationResult {
  finding_id: string;
  trace_id: string;
  survived: boolean;
  status: FalsificationStatus;
  /** Strongest proof class attached to this finding. Only executable/fork/invariant/deterministic can confirm. */
  proofLevel?: ProofLevel;
  /** Why this survived finding is not yet reportable as confirmed. */
  reportabilityBlocker?: string;
  attempts: FalsificationAttempt[];
  /** Build/readiness output that contextualizes validation but is not exploit proof. */
  environmentEvidence?: string[];
  /** Concrete proof work still required before reportability can be claimed. */
  proofObligations?: string[];
  /** Relevant probes that were planned but not executed or not bound to this finding. */
  coverageWarnings?: string[];
  /** Where does the cited code path live, relative to the deployed bytecode? Mirrored from the finding. */
  deploymentStatus?: DeploymentStatus;
  /** Short string explaining how deploymentStatus was determined. Mirrored from the finding. */
  deploymentEvidence?: string;
  /** Pinned deployed-source/code comparison, when independently acquired. */
  deploymentVerification?: DeploymentVerification;
  /** Snapshot inclusion is independent from deployed-code verification. */
  auditedSnapshotStatus?: AuditedSnapshotStatus;
  /**
   * Set only when status === 'unassessed' (roadmap §2.4): why the falsifier
   * produced no verdict — the provider refused the defensive-review prompt
   * ('provider-refusal') or failed at transport/runtime level
   * ('provider-error'). Unassessed findings are never disproved and never
   * count as negative evidence.
   */
  unassessedReason?: 'provider-refusal' | 'provider-error';
}

// ─── Source Provenance (roadmap §1.3) ────────────────────────────────────────

/**
 * Where the code a candidate/finding cites came from, relative to the audit
 * scope. `corpusRole === 'primary'` is REQUIRED for promotion to a reportable
 * finding — evidence may strengthen or disprove a primary claim but can never
 * originate one. `contentHash` is sha256 of the file bytes as loaded by the
 * orchestrator; when a cited file's bytes were never loaded, provenance is
 * omitted entirely rather than read from disk opportunistically.
 */
export interface SourceProvenance {
  path: string;
  corpusRole: 'primary' | 'evidence';
  contentHash: string;
  scopeSource: string;
}

// ─── V2 Finding Extension ────────────────────────────────────────────────────
// Extends the base Finding with tracing, reasoning, and falsification data.

export interface FindingV2 extends Finding {
  /** Original hunter-reported ID before canonical uniqueness normalization. */
  originalFindingId?: string;
  /** Links to the span in the trace file. */
  trace_id: string;
  /** Audit run that produced this finding. */
  audit_id: string;
  /** Which hunter perspective discovered it. */
  perspective: string;
  /** Hypothesis reasoning chain. */
  reasoning?: ReasoningChain;
  /** Falsification result. */
  falsification?: FalsificationResult;
  /** Verdict status populated after human review. */
  verdict_status?: import('../feedback/verdicts.js').VerdictStatus;
  /** How many independent hunters/rounds reported this same finding. Set during dedup. */
  corroborationCount?: number;
  /** Canonical root-cause key used for dedup and provenance tracking. */
  rootCauseKey?: string;
  /** Additional finding IDs collapsed into this canonical finding. */
  mergedFindingIds?: string[];
  /** Variant vulnerability types collapsed into this canonical finding. */
  variantTypes?: string[];
  /** Distinct exploit variants collapsed only when their actor/asset/path shape is equivalent. */
  mergedVariants?: string[];
  /** Perspectives that contributed to this merged finding. */
  sourcePerspectives?: string[];
  /** Structured exploit path from hunter tool output — used by falsifier for path tracing. */
  hunterExploitPath?: {
    entryPoint: string;
    sinkOperation: string;
    attackerControlAtSink: 'full' | 'partial';
    economicModel?: {
      capitalRequired: string;
      extractedValue: string;
      cost: string;
      netProfit: string;
    };
  };
  /** Normalized invariant target this finding claims to break. */
  invariantTargetId?: string;
  invariantTarget?: string;
  /**
   * Canonical discovery claim id (roadmap §Phase 4) this finding was
   * promoted from — joins the finding (and its evidence-ledger binding via
   * claimHashForFinding) back to canonical_claims in the report.
   */
  claimId?: string;
  /** Optional structured affected-asset identity; legacy findings remain valid without it. */
  affectedAsset?: AffectedAssetIdentity;
  /** Falsification lifecycle state independent from bounty/reportability policy. */
  proofStatus?: FalsificationStatus;
  /** Strongest proof class attached to this finding. */
  proofLevel?: ProofLevel;
  /** Why this finding is not reportable as confirmed yet. */
  reportabilityBlocker?: string;
  /** Human-readable proof obligations attached by the falsifier. */
  proofObligations?: string[];
  /** Coverage gaps relevant to this finding's proof state. */
  coverageWarnings?: string[];
  /**
   * Where the cited code path lives relative to deployed code, based only on
   * explicit deployment identity evidence. Snapshot membership is recorded
   * separately in auditedSnapshotStatus.
   */
  deploymentStatus?: DeploymentStatus;
  /**
   * Short, human-readable string explaining how `deploymentStatus` was
   * determined (e.g., "file in pre-loaded scope set", "file exists on disk
   * outside pre-loaded scope set — likely pre-deployment regression").
   */
  deploymentEvidence?: string;
  /** Whether this file was part of the audited snapshot, separate from deployment identity. */
  auditedSnapshotStatus?: AuditedSnapshotStatus;
  /** Pinned deployed-source/code comparison, when independently acquired. */
  deploymentVerification?: DeploymentVerification;
  /**
   * Source provenance of the cited file (roadmap §1.3). Present only when
   * the audit ran under a scoped repository access policy AND the cited
   * file's bytes were loaded; omitted otherwise.
   */
  provenance?: SourceProvenance;
  /**
   * Append-only evidence ledger (roadmap §5.3). Falsifier outcomes, PoC
   * attempts, and invariant-probe results are RECORDED here as discriminated
   * proof attempts; `reduceFindingEvidence` derives the finding's status
   * fields from it. Entries are appended, never mutated or removed.
   */
  proofAttempts?: import('../verify/evidence-ledger.js').ProofAttemptRecord[];
  /**
   * Full reducer output (roadmap §5.3, review fix H3): technical status
   * (including `contested`), reportability, deployment status, verdict basis
   * (execution-artifact vs adjudicated-judgment), and stale/invalid-artifact
   * diagnostics. Populated by the evidence-ledger adapter on every
   * falsification/PoC path — the legacy status fields above are projections
   * of this state, not independent sources of truth.
   */
  derived?: import('../verify/evidence-ledger.js').DerivedFindingState;
}

export type EvidenceClass = 'implementation' | 'abi' | 'subgraph' | 'config' | 'docs' | 'tests' | 'audit-history';

export interface SurfaceContext {
  surfaceFamilies: string[];
  evidenceClassesPresent: EvidenceClass[];
  scopeSufficiency: 'implementation-bearing' | 'artifact-heavy' | 'mixed';
  notes: string[];
  /**
   * True when the caller supplied an explicit scope (--include, --scope,
   * --immunefi). When set, downstream file-selection and hunter-routing
   * SHOULD bypass surface-keyword narrowing — the caller has already
   * curated the file set, and missing a hunter is worse than running an
   * extra one over a well-defined corpus.
   */
  explicitScope?: boolean;
}

export interface HunterSurfaceIntent {
  targetSurfaces: string[];
  evidenceFocus: EvidenceClass[];
  scopePolicy: 'implementation-first' | 'artifacts-allowed' | 'broad-operational';
  rationale: string[];
}

export interface MemoryPolicy {
  suppressedHunters?: string[];
  boostedHunters?: string[];
  cappedHunters?: string[];
  disabledMetaHunters?: string[];
  hunterSeverityCaps?: Record<string, Severity>;
}

// ─── Audit Context ───────────────────────────────────────────────────────────
// Passed through the pipeline — everything the coordinator and phases need.

export interface AuditContext {
  /** Unique ID for this audit run. */
  auditId: string;
  /** Audit-wide cancellation signal; never serialized. */
  signal?: AbortSignal;
  /** Target directory being audited. */
  targetDir: string;
  /** Absolute path to the repo root (for cwd-based tool access). */
  repoPath: string;
  /** Loaded source files with paths and char counts. */
  files: Array<{ path: string; content: string; chars: number }>;
  /** Non-runtime evidence files: tests, configs, docs, ABIs, deployment scripts, and operational playbooks. */
  evidenceFiles?: Array<{ path: string; content: string; chars: number; evidenceClass?: EvidenceClass }>;
  /** Content-free broker/materialization blockers for exact cited source paths. */
  sourceReadFailures?: ReadonlyMap<string, string>;
  /** Concatenated source code (kept for backward compat / report gen). */
  sourceCode: string;
  /** Recon profile. */
  profile: CodebaseProfile;
  /** Full protocol match from knowledge base; projected mode routes a typed catalog derived from it. */
  protocolMatch: import('../context/protocol-context.js').ProtocolMatch | null;
  /** Loaded files admitted by an explicit scope for provider-facing profile filtering. */
  protocolScopeFiles?: string[];
  /** Content-free accounting for file-bound profile units excluded from provider prompts. */
  protocolContextScope?: import('../context/protocol-context-router.js').ProtocolContextScopeAlignment;
  /**
   * Audit-scoped protocol projection state. This is current-run orchestration
   * state only; it is never persisted as memory or injected wholesale.
   */
  protocolContextRouting?: {
    mode: 'projected' | 'legacy-full';
    catalog: import('../context/protocol-context-router.js').ProtocolContextCatalog;
    tracker: import('../context/protocol-context-router.js').ProtocolContextRoutingTracker;
    budgetEstimator: import('../context/prompt-budget.js').PromptBudgetEstimator;
    /** Byte count only of the engine-owned prefix prepended before dispatch. */
    systemPrefixBytes?: number;
  };
  /** Runtime protocol signals inferred from loaded code and deployment-facing structure. */
  protocolRuntimeSignals?: string[];
  /** Generic surface/evidence classification for the currently loaded scope. */
  surfaceContext?: SurfaceContext;
  /** Per-hunter interpretation of the active surface and evidence policy. */
  hunterSurfaceIntents?: Record<string, HunterSurfaceIntent>;
  /** Lightweight notes about asymmetric or missing regression coverage in loaded tests. */
  testGapHints?: string[];
  /** Vulnerability hypotheses from semantic detector (graph-traversal). */
  hypotheses?: import('../context/semantic-detector.js').VulnerabilityHypothesis[];
  /** State dependency analysis from context expander. */
  stateDependencies?: import('../context/context-expander.js').StateDependency[];
  /** Unresolved external dependencies. */
  unresolvedDependencies?: import('../context/context-expander.js').UnresolvedDependency[];
  /** Recon-extracted invariants — fed into hunter preamble. */
  invariants?: Array<{
    property: string;
    type: string;
    components: string[];
    critical: boolean;
  }>;
  /** Normalized invariant targets used as bug-search work items. */
  invariantTargets?: import('../invariants/targets.js').InvariantTarget[];
  /** Where funds/value accumulate — extracted from recon protocolContext. Fed to path-hunter. */
  valueLocations?: string[];
  /** Recon result (raw) — chain, framework, hunters selected, programs, etc. */
  recon: {
    chain: ChainType;
    framework: string;
    language: Language;
    programs: Array<{ name: string; entryPoints: string[] }>;
    hunters: string[];
    hunterSelectionMode?: 'default' | 'guided' | 'strict';
  };
  /** Deterministic context (call graph). */
  deterministic?: {
    callGraph?: unknown;
  };
  /** Pre-computed relational graph (cross-contract call/storage/trust). */
  relationalGraph?: RelationalGraph;
  /** Per-hunter pre-built injection slices keyed by hunter type. */
  relationalContextByHunter?: Record<string, RelationalContext>;
  /** Structural guard-asymmetry leads derived from the merged relational graph. */
  guardAsymmetryLeads?: GuardAsymmetryLead[];
  /** Structural liability-omission (NAV-misprice) leads derived from the relational graph. */
  liabilityOmissionLeads?: LiabilityOmissionLead[];
  /** Structural value-movement guard leads derived from the relational graph. */
  valueMovementGuardLeads?: ValueMovementGuardLead[];
  /** Structural state-machine transition leads derived from the relational graph. */
  stateMachineTransitionLeads?: StateMachineTransitionLead[];
  /** Structural signature/nonce replay leads derived from the relational graph. */
  signatureReplayLeads?: SignatureReplayLead[];
  /** Structural oracle/settlement leads derived from the relational graph. */
  oracleSettlementLeads?: OracleSettlementLead[];
  /** Structural callback/value composite leads derived from the relational graph. */
  callbackValueCompositeLeads?: CallbackValueCompositeLead[];
  /** Structural approval-drain leads derived from the slot-graph (attacker-controlled dispatch). */
  approvalDrainLeads?: ApprovalDrainLead[];
  /**
   * Whether the relational pre-flight produced a usable graph. True only when
   * the pipeline succeeded AND the resulting graph contained at least one
   * node. False when the pre-flight threw or returned an empty graph — in
   * that case the chain-hunter prompt must NOT claim the graph is ground
   * truth and must fall back to source-reading.
   */
  relationalAvailable?: boolean;
  /**
   * Snapshot of the relational pre-flight's stats — node/edge counts,
   * per-extractor file breakdown, and per-hunter token counts. Surfaced so run-summary writers can
   * pick the metrics up without re-invoking the pipeline.
   */
  relationalStats?: {
    totalNodes: number;
    totalEdges: number;
    solidityFiles: number;
    cacheReused: number;
    cacheMissed: number;
    extractorCounts: Record<string, number>;
    extractionMs: number;
    quality?: RelationalQualitySummary;
    perHunterTokens: Record<string, number>;
  };
  /**
   * Pre-computed slot-graph context (Tier 2 static analysis).
   * Populated only when target execution is explicitly enabled, slot-graph
   * analysis is not disabled, and the compiler-backed extractor succeeds.
   * Consumed by the slot-graph hunter (see src/static-analysis/).
   */
  slotGraphContext?: import('../static-analysis/slot-graph-types.js').SlotGraphContext;
  /** Whether the slot-graph pre-flight produced a usable artifact. */
  slotGraphAvailable?: boolean;
  /** Content-free terminal reason when an attempted slot-graph extraction failed. */
  slotGraphFailureReason?: string;
}
