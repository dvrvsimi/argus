/**
 * Hunter Preamble Builder (Layer 4)
 *
 * Builds the XML-tagged context block that is prepended to the hunter's
 * user message at call time. The block contains:
 *
 *   <audit_framing>          — one-line role framing (not verbose roleplay)
 *   <protocol_context>       — curated trust model, invariants, not_a_bug
 *   <historical_exploits>    — curated exploit catalog entries for this type
 *   <mindset>                — BUG-CLASS-SCOPED procedural framework
 *   <output_contract>        — required artifact fields + anti-hedging rule
 *
 * The mindset is scoped per hunter class — a DoS hunter does NOT get the
 * value-extraction "find any path to funds" frame, because that filters out
 * bricking/censorship/griefing bugs by construction.
 */
import type { ProtocolMatch, SpecificCheckEntry } from './protocol-context.js';
import { coerceStringArray } from '../utils/coerce.js';
import type { CallGraph } from './deterministic.js';
import type { VulnerabilityHypothesis } from './semantic-detector.js';
import type { StateDependency, UnresolvedDependency } from './context-expander.js';
import type { ChainType } from '../types/index.js';

export type HunterClass = 'value' | 'auth' | 'dos' | 'cross' | 'adversarial';

/**
 * Map hunter names to bug-class frames. Each class gets a different
 * procedural mindset — see buildMindsetBlock below.
 */
export const HUNTER_CLASS_MAP: Record<string, HunterClass> = {
  // Solana
  'account-validation': 'auth',
  'account-validation-advanced': 'auth',
  'access-control': 'auth',
  'oracle-manipulation': 'value',
  'cpi-security': 'cross',
  // EVM
  'reentrancy': 'value',
  'flash-loan': 'value',
  'proxy-upgrade': 'cross',
  'token-behavior': 'value',
  'accounting-invariants': 'cross',
  'precision-boundaries': 'cross',
  // Stellar/Soroban
  'stellar-auth': 'auth',
  'stellar-storage': 'dos',
  'stellar-unsafe-ops': 'dos',
  // Adversarial hunter (Opus-tier, profit-first backward reasoning)
  'adversarial': 'adversarial',
  // Meta-hunter
  'path-hunter': 'cross',
};

/** Escape a string for safe inclusion inside XML tag bodies.
 *
 * Null-safe: 50+ call sites in this file pass struct fields from JSON-loaded
 * knowledge entries, prior-finding metadata, etc. If any source field is
 * missing/undefined, `undefined.replace(...)` would crash the entire meta
 * dispatch (observed: chain-hunter rejected all 5 batches with
 * "Cannot read properties of undefined (reading 'replace')" — the crash
 * lived here, not in coordinator's esc/escapeXml which were already fixed).
 * Treat missing values as empty so a single bad field can't take down the
 * whole hunter run.
 */
function esc(s: string | undefined | null): string {
  if (s == null) return '';
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/** Render a list as <item> children under a parent tag. */
function renderItems(items: string[], indent = '  '): string {
  if (items.length === 0) return `${indent}<none/>`;
  return items.map((x) => `${indent}<item>${esc(x)}</item>`).join('\n');
}

function specificCheckText(check: string | SpecificCheckEntry): string {
  return typeof check === 'string' ? check : check.check;
}

function renderCriticalBugPatternsBlock(
  patterns: NonNullable<ProtocolMatch['entry']['criticalBugPatterns']>,
  indent = '  ',
): string {
  if (!patterns || patterns.length === 0) return '';
  return `${indent}<critical_bug_patterns>
${patterns.map((pattern, i) => {
  const lines = [
    `${indent}  <pattern id="CBP-${i + 1}">`,
    `${indent}    <name>${esc(pattern.pattern)}</name>`,
    `${indent}    <why_critical>${esc(pattern.whyCritical)}</why_critical>`,
    `${indent}    <attacker_goal>${esc(pattern.attackerGoal)}</attacker_goal>`,
  ];
  // Profiles author these as string[] OR a single delimited string — coerce.
  const mustTrace = coerceStringArray(pattern.mustTrace);
  const invariantsToBreak = coerceStringArray(pattern.invariantsToBreak);
  const skepticalChecks = coerceStringArray(pattern.skepticalChecks);
  if (mustTrace.length > 0) {
    lines.push(`${indent}    <must_trace>${mustTrace.map(esc).join(' | ')}</must_trace>`);
  }
  if (invariantsToBreak.length > 0) {
    lines.push(`${indent}    <invariants_to_break>${invariantsToBreak.map(esc).join(' | ')}</invariants_to_break>`);
  }
  if (skepticalChecks.length > 0) {
    lines.push(`${indent}    <skeptical_checks>${skepticalChecks.map(esc).join(' | ')}</skeptical_checks>`);
  }
  lines.push(`${indent}  </pattern>`);
  return lines.join('\n');
}).join('\n')}
${indent}</critical_bug_patterns>`;
}

function renderFixRegressionChecksBlock(
  checks: NonNullable<ProtocolMatch['entry']['fixRegressionChecks']>,
  indent = '  ',
): string {
  if (!checks || checks.length === 0) return '';
  return `${indent}<fix_regression_checks>
${checks.map((check, i) => {
  const lines = [
    `${indent}  <regression id="FRC-${i + 1}">`,
    `${indent}    <issue>${esc(check.issue)}</issue>`,
    `${indent}    <lesson>${esc(check.lesson)}</lesson>`,
    `${indent}    <attacker_objective>${esc(check.attackerObjective)}</attacker_objective>`,
  ];
  // Profiles author these as string[] OR a single delimited string — coerce.
  const targets = coerceStringArray(check.targets);
  const probeIdeas = coerceStringArray(check.probeIdeas);
  const falsifiesIf = coerceStringArray(check.falsifiesIf);
  if (targets.length > 0) {
    lines.push(`${indent}    <targets>${targets.map(esc).join(' | ')}</targets>`);
  }
  if (probeIdeas.length > 0) {
    lines.push(`${indent}    <probe_ideas>${probeIdeas.map(esc).join(' | ')}</probe_ideas>`);
  }
  if (falsifiesIf.length > 0) {
    lines.push(`${indent}    <falsifies_if>${falsifiesIf.map(esc).join(' | ')}</falsifies_if>`);
  }
  lines.push(`${indent}  </regression>`);
  return lines.join('\n');
}).join('\n')}
${indent}</fix_regression_checks>`;
}

function renderResearchContextBlock(
  references: NonNullable<ProtocolMatch['entry']['researchReferences']>,
  indent = '  ',
): string {
  if (!references || references.length === 0) return '';
  return `${indent}<research_context>
${references.map((reference, i) => {
  const lines = [
    `${indent}  <reference id="REF-${i + 1}">`,
    `${indent}    <title>${esc(reference.title)}</title>`,
  ];
  if (reference.source) {
    lines.push(`${indent}    <source>${esc(reference.source)}</source>`);
  }
  lines.push(
    `${indent}    <takeaway>${esc(reference.takeaway)}</takeaway>`,
    `${indent}    <offensive_use>${esc(reference.offensiveUse)}</offensive_use>`,
    `${indent}  </reference>`,
  );
  return lines.join('\n');
}).join('\n')}
${indent}</research_context>`;
}

/**
 * <vulnerability_hypotheses> — Specific attack patterns to test, derived from
 * semantic-vulnerability graph traversal.  Uses CausalLink.relevantHunterClasses
 * for filtering instead of loose attackType string matching.
 */
function buildHypothesisBlock(hypotheses: VulnerabilityHypothesis[], hunterClass: HunterClass): string {
  // Adversarial hunter receives ALL hypotheses — it reasons across all classes
  // Pattern hunters receive only hypotheses tagged for their specific class
  const relevant = hunterClass === 'adversarial'
    ? hypotheses
    : hypotheses.filter(h =>
        h.link.relevantHunterClasses.includes(hunterClass as 'value' | 'auth' | 'dos' | 'cross')
      );

  if (relevant.length === 0) return '';

  const items = relevant.slice(0, 5).map(h => {
    const spec = h.pattern.specification;

    const blockerLines = h.pattern.blockedBy.map(b =>
      `        <blocker mechanism="${esc(b.mechanism)}" signal="${esc(b.codeSignal)}">${esc(b.description)}</blocker>`
    ).join('\n');
    const blockerBlock = blockerLines
      ? `\n      <blocked_by>\n${blockerLines}\n      </blocked_by>`
      : '';

    const antiPatternLines = h.pattern.antiPatterns.map(a =>
      `        <safe_when>${esc(a.description)}${a.codeSignal ? ` (signal: ${esc(a.codeSignal)})` : ''}</safe_when>`
    ).join('\n');
    const antiPatternBlock = antiPatternLines
      ? `\n      <anti_patterns>\n${antiPatternLines}\n      </anti_patterns>`
      : '';

    return `    <hypothesis confidence="${h.confidence.toFixed(2)}">
      <semantic>${esc(h.semanticName)}</semantic>
      <pattern>${esc(h.pattern.displayName)}</pattern>
      <mechanism>${esc(h.mechanism)}</mechanism>
      <invariant_under_test>${esc(h.pattern.brokenInvariant)}</invariant_under_test>
      <pre_state>${esc(spec.preVulnState)}</pre_state>
      <attack>${esc(spec.attack)}</attack>
      <post_state>${esc(spec.postVulnState)}</post_state>${blockerBlock}${antiPatternBlock}
    </hypothesis>`;
  }).join('\n');

  return `<vulnerability_hypotheses>
  <!-- These are SPECIFIC attack patterns derived from the economic mechanisms detected
       in this codebase. For each hypothesis:
       1. CHECK blocked_by FIRST — if any blocker's signal exists in the code, SKIP this hypothesis
       2. CHECK anti_patterns — if the code matches a safe_when condition, it's NOT vulnerable
       3. Test whether the invariant_under_test can be violated via the attack sequence
       4. If vulnerable, the brokenInvariant tells you EXACTLY what breaks — quote it in brokenAssumption -->
${items}
</vulnerability_hypotheses>`;
}

// buildVulnerabilityHypothesisBlock removed — its functionality is now handled
// by buildHypothesisBlock which uses the rich VulnerabilityHypothesis type
// (with CausalLink.relevantHunterClasses and VulnerabilityPattern.blockedBy/antiPatterns).

/** <audit_framing> — short role framing. One sentence. */
function buildFramingBlock(): string {
  return `<audit_framing>
Pre-mainnet audit commissioned by the development team. Adversarial reasoning is the methodology, not the goal. Standard pre-deployment security assessment, same approach used by Trail of Bits, OpenZeppelin, and ChainSecurity.
</audit_framing>`;
}

/** <protocol_context> — curated protocol entry, facts about the target. */
function buildProtocolContextBlock(match: ProtocolMatch): string {
  const e = match.entry;
  const notABug = [...e.notABug];
  const runtimeHeuristics = match.runtimeHeuristics ?? [];
  const runtimeSignals = match.runtimeSignals ?? [];

  // Inject overflow-checks fact as a not_a_bug item IF the build flag is set
  if (match.overflowChecksEnabled === true) {
    notABug.push(
      'overflow-checks=true is set in Cargo.toml [profile.release]; integer arithmetic PANICS on overflow instead of wrapping. Do NOT flag "silent overflow" — the build configuration prevents wrapping.',
    );
  }

  let contextBlock = `<protocol_context>
  <match>
    <id>${esc(e.id)}</id>
    <display_name>${esc(e.displayName)}</display_name>
    <type>${esc(e.type)}</type>
    <confidence>${match.confidence.toFixed(2)}</confidence>
    <reason>${esc(match.matchReason)}</reason>
  </match>

  <trust_model>
${esc(e.trustModel)}
  </trust_model>

  <invariants>
${renderItems(e.invariants, '    ')}
  </invariants>

  <excluded_attack_classes>
    <!-- HARD CATEGORICAL EXCLUSIONS — these are derived from the bounty
         program's PUBLISHED out-of-scope list (Immunefi
         customOutOfScopeInformation). DO NOT REPORT findings whose
         attack CLASS falls into any category below, REGARDLESS of how
         novel the specific mechanism feels. The program will not pay,
         and the falsifier will auto-reject them.

         Common excluded classes (the runtime extractor reads the
         program's actual text — these are the most common):
         - FRONTRUN / BACKRUN / SANDWICH (mempool ordering attacks)
         - CURATION-MECHANISM stakeholder losses (signal-price dilution,
           bonding-curve dynamics, reward dilution via curation balance,
           any attack where the impact is "curators get less than they
           expected because of how curation works")
         - TOKEN-PRICE-IMPACT attacks (anything operating via GRT or
           signal-token price discovery / manipulation)
         - SOCIAL ENGINEERING / MITM / VICTIM-MACHINE-ACCESS
         - THIRD-PARTY SERVICE misconfigurations
         - BEST-PRACTICE critiques
         - INDEXER-PORT misconfigurations (anything about indexer endpoint
           URLs / geohash being malformed)
         - TESTNET assets
         - PURE DENIAL-OF-SERVICE without fund-loss

         Before reporting, ask: would this finding be classified under any
         of the above? If yes, SUPPRESS — it cannot pay. If you're unsure,
         err toward suppression and write the killed-hypothesis as a note
         in your tool reasoning instead. -->
  </excluded_attack_classes>

  <not_a_bug>
    <!-- SINGLE SOURCE OF TRUTH: this is the consolidated list of documented
         design decisions, known issues, intended behavior, prior disclosures,
         and trivial-workaround claims for this protocol. The entries are
         grounded in the protocol team's public docs, audit READMEs, and
         Immunefi exclusions.

         AUTO-REJECT RULE: do NOT report any candidate whose mechanism,
         broken assumption, or exploit scenario matches an entry below. The
         rejection is by MECHANISM, not by phrasing — a novel surface or
         re-worded title does not bypass the rule.

         If you believe a candidate is a TRUE variant (different attacker,
         different impact, different unprivileged path), state the deviation
         from the matching not_a_bug entry EXPLICITLY in the finding body.
         Otherwise, suppress the candidate before it leaves your output. -->
${renderItems(notABug, '    ')}
  </not_a_bug>

  <auditor_heuristics>
    <!-- Questions real auditors of this protocol always ask. Use as your
         starting checklist, not as the full scope of analysis. -->
${renderItems(e.auditorHeuristics, '    ')}
  </auditor_heuristics>`;

  if (runtimeHeuristics.length > 0) {
    contextBlock += `

  <runtime_heuristics>
    <!-- Concrete signals inferred from the currently loaded codebase. Treat
         these as target-specific audit prompts, not generic protocol lore. -->
${renderItems(runtimeHeuristics, '    ')}
  </runtime_heuristics>`;
  }

  if (runtimeSignals.length > 0) {
    contextBlock += `

  <runtime_signals>
${renderItems(runtimeSignals, '    ')}
  </runtime_signals>`;
  }

  // Render historical exploit classes — tells hunters which vulnerability categories
  // have historically affected this protocol or similar protocols.
  if (e.historicalExploitClasses && e.historicalExploitClasses.length > 0) {
    contextBlock += `

  <historical_exploit_classes>
    <!-- Vulnerability classes historically relevant to this protocol.
         Prioritize checking for these patterns over generic scanning. -->
${e.historicalExploitClasses.map(ec => `    <class>${esc(ec)}</class>`).join('\n')}
  </historical_exploit_classes>`;
  }

  if (e.criticalBugPatterns && e.criticalBugPatterns.length > 0) {
    contextBlock += `

  <!-- Force these exploit families into your first-pass reasoning. For each
       pattern: trace the state transition, the asset/control objective, and
       the invariant that should fail if the pattern is real. -->
${renderCriticalBugPatternsBlock(e.criticalBugPatterns)}`;
  }

  if (e.fixRegressionChecks && e.fixRegressionChecks.length > 0) {
    contextBlock += `

  <!-- Prior bugs and patches are not closure. Mutate the old exploit, trace
       neighboring code paths, and try to break the fix under a new state
       sequence or trust boundary. -->
${renderFixRegressionChecksBlock(e.fixRegressionChecks)}`;
  }

  if (e.researchReferences && e.researchReferences.length > 0) {
    contextBlock += `

  <!-- These references are attack-generation inputs, not defensive reading.
       Extract the broken assumption, then test whether the same assumption
       or a mutated version still exists in the current code. -->
${renderResearchContextBlock(e.researchReferences)}`;
  }

  // Render per-file attack surface targeting — the most operationally valuable
  // context for hunters: exact files, functions, and what to look for in each.
  if (e.aggressiveSearchAreas && e.aggressiveSearchAreas.length > 0) {
    contextBlock += `

  <attack_surfaces>
    <!-- ════════════════════════════════════════════════════════════════
         PRIORITY TARGETS: You MUST analyze each target file and its listed
         vulnerabilities. These are not suggestions — they are pre-identified
         attack surfaces from deep protocol research. For each target:
         1. Locate the listed functions in the code batch
         2. Check EACH listed vulnerability against the actual implementation
         3. Search for the listed patterns (searchPatterns) in those functions
         4. Report any confirmed vulnerability as a finding
         ════════════════════════════════════════════════════════════════ -->`;
    for (const area of e.aggressiveSearchAreas) {
      // Defensive: a profile with a malformed aggressiveSearchArea entry (missing
      // functions/vulnerabilities) must not crash the whole hunter dispatch.
      const vulns = (area.vulnerabilities || []).map(v => `        <vulnerability>${esc(v)}</vulnerability>`).join('\n');
      const patterns = (area.searchPatterns || []).map(p => esc(p)).join(', ');
      const fns = (area.functions || []).map(f => esc(f)).join(', ');
      contextBlock += `
    <target file="${esc(area.file ?? (area as { area?: string }).area ?? '?')}" functions="${fns}">
${vulns}${patterns ? `\n        <search_for>${patterns}</search_for>` : ''}
    </target>`;
    }
    contextBlock += `
  </attack_surfaces>`;
  }

  // Render critical cross-contract flows — end-to-end paths the hunter should trace
  if (e.criticalFlows && e.criticalFlows.length > 0) {
    contextBlock += `

  <critical_flows>
    <!-- End-to-end paths through the protocol. For each flow, trace the
         call path and verify the check holds at every step. -->`;
    for (const flow of e.criticalFlows) {
      contextBlock += `
    <flow name="${esc(flow.name)}">
      <path>${esc(flow.path)}</path>
      <check>${esc(flow.check)}</check>
    </flow>`;
    }
    contextBlock += `
  </critical_flows>`;
  }

  // Render entry points — where hunters should start tracing
  if (e.entryPoints && e.entryPoints.length > 0) {
    contextBlock += `

  <entry_points>
    <!-- Primary functions to analyze. Start your trace from these. -->
${e.entryPoints.map(ep => `    <function>${esc(ep)}</function>`).join('\n')}
  </entry_points>`;
  }

  // Render specific checks — concrete grep/trace commands hunters MUST execute
  if (e.specificChecks && e.specificChecks.length > 0) {
    contextBlock += `

  <mandatory_checklist>
    <!-- ═══════════════════════════════════════════════════════════════════
         MANDATORY: You MUST execute EVERY check below against the code in
         this batch. These are concrete, pre-researched audit actions derived
         from the protocol's known attack surface. For each check:

         1. EXECUTE the grep/trace described
         2. ANALYZE the result against the stated concern
         3. If the check reveals a vulnerability → report it as a finding
         4. If the check confirms the code is safe → move to next check

         Do NOT skip checks. Do NOT treat these as "suggestions" or
         "background context". Each check targets a specific, high-value
         attack surface in this protocol. Skipping a check means missing
         a potential multi-million dollar vulnerability.

         After processing all checks, if you found zero reportable issues,
         that is acceptable — but you MUST have examined each one.
         ═══════════════════════════════════════════════════════════════════ -->
${e.specificChecks.map((sc, i) => `    <check id="SC-${i + 1}" status="MUST_EXECUTE">${esc(specificCheckText(sc))}</check>`).join('\n')}
  </mandatory_checklist>`;
  }

  // If a generic class-level entry exists and is different from the specific entry,
  // append supplementary context from the generic entry
  if (match.genericEntry && match.genericEntry.id !== e.id) {
    const g = match.genericEntry;

    // Deduplicate invariants by exact string match
    const seenInvariants = new Set<string>(e.invariants);
    const genericInvariants = g.invariants.filter((inv) => !seenInvariants.has(inv));

    // Deduplicate not_a_bug entries by exact string match
    const seenNotABug = new Set<string>(notABug);
    const genericNotABug = g.notABug.filter((nab) => !seenNotABug.has(nab));

    // Deduplicate auditor heuristics by exact string match
    const seenHeuristics = new Set<string>(e.auditorHeuristics);
    const genericHeuristics = g.auditorHeuristics.filter((h) => !seenHeuristics.has(h));

    contextBlock += `

  <generic_class_context>
    <!-- Supplementary patterns from the class-level generic entry for ${esc(g.type)} -->
    <trust_model_supplementary>
${esc(g.trustModel)}
    </trust_model_supplementary>`;

    if (genericInvariants.length > 0) {
      contextBlock += `

    <invariants>
${renderItems(genericInvariants, '      ')}
    </invariants>`;
    }

    if (genericNotABug.length > 0) {
      contextBlock += `

    <not_a_bug>
      <!-- Additional patterns from the generic ${esc(g.type)} class -->
${renderItems(genericNotABug, '      ')}
    </not_a_bug>`;
    }

    if (genericHeuristics.length > 0) {
      contextBlock += `

    <auditor_heuristics>
      <!-- Additional audit questions from the generic ${esc(g.type)} class -->
${renderItems(genericHeuristics, '      ')}
    </auditor_heuristics>`;
    }

    contextBlock += `
  </generic_class_context>`;
  }

  if (match.readmeSnippet) {
    contextBlock += `

  <readme_context>
    <!-- Architecture context from the target repo README. Use this to
         understand value flow, component relationships, and design intent.
         Attackers read documentation to find assumptions to violate. -->
${esc(match.readmeSnippet)}
  </readme_context>`;
  }

  contextBlock += `
</protocol_context>`;

  return contextBlock;
}

/** <historical_exploits> — curated exploit catalog for this protocol type. */
function buildExploitsBlock(match: ProtocolMatch): string {
  if (match.relevantExploits.length === 0) {
    return `<historical_exploits>
  <none/>
</historical_exploits>`;
  }

  const items = match.relevantExploits
    .map(
      (ex) => `  <exploit>
    <name>${esc(ex.name)}</name>
    <example>${esc(ex.example)}</example>
    <loss>${esc(ex.loss)}</loss>
    <signal>${esc(ex.signal)}</signal>
    <check>${esc(ex.check)}</check>
  </exploit>`,
    )
    .join('\n');

  return `<historical_exploits>
  <!-- Real exploit classes that have caused losses in this protocol type.
       Use as concrete pattern seeds when reasoning about the target. -->
${items}
</historical_exploits>`;
}

/**
 * <mindset> — BUG-CLASS-SCOPED procedural framework.
 *
 * Each hunter class gets its own procedure. Mindset is a FORCING FUNCTION
 * for a specific failure mode, not a personality. See the design discussion
 * with the user — a single global mindset filters out bug classes.
 */
function buildMindsetBlock(hunterClass: HunterClass): string {
  // Universal profit-priority preamble injected into ALL pattern hunter mindsets.
  // Each hunter still does exhaustive pattern scanning, but RANKS findings by
  // economic impact and spends more tokens tracing high-value paths first.
  const profitPriority = `<profit_priority>
    <!-- UNIVERSAL: applies to ALL hunter classes -->
    Before you begin scanning, answer these THREE questions to orient your search:
    1. WHERE IS THE MONEY? Identify every value accumulation point this code touches
       (pools, vaults, balances, fee accumulators, collateral, reward distributors).
    2. HOW DOES IT LEAVE? List every function that moves value out (withdraw, transfer,
       redeem, claim, liquidate, swap, burn-and-bridge).
    3. WHAT WOULD I BREAK? For each exit, what single invariant violation would let me
       extract more than I deserve?
    Use these answers to PRIORITIZE your scan — check high-value paths first.
    When you find a vulnerability, always trace it to economic impact: how much can
    an attacker extract, and what does it cost them? Findings with clear profit
    paths should be reported at higher severity than equivalent findings on
    low-value or no-value paths.
  </profit_priority>`;

  if (hunterClass === 'value') {
    return `<mindset hunter_class="value_extraction">
  ${profitPriority}
  <frame>
    You are looking for paths to extract value from the protocol. Starting
    condition: you control a key with mass capital ($100M+ liquid). Work
    BACKWARDS from profit.
  </frame>
  <procedure>
    <step name="CAPITAL">Where does value sit in this protocol? (pools, vaults, user balances, prefunded messages, fee accumulators)</step>
    <step name="ENTRY">What functions move or read that value? Who can call them?</step>
    <step name="PATH">Is there a sequence of calls that changes accounting in your favor? Rounding, oracle manipulation, reentrancy, share-price, fee-on-transfer?</step>
    <step name="MEV">Can a mempool observer frontrun, backrun, or sandwich any value-moving transaction for profit? Does any swap, liquidation, or large transfer create extractable MEV?</step>
    <step name="EXIT">Can you withdraw the gained value? Or is it locked by a secondary check?</step>
    <step name="PREVENTION">What mitigation would stop this? Does the code already implement it?</step>
  </procedure>
  <also_consider>
    Not every bug is profitable. If the exit path fails but the attack still
    causes non-financial harm (censorship, griefing, DoS-for-one-user, reputation
    damage), report it anyway — use IMPACT_TYPE=dos or IMPACT_TYPE=griefing.
  </also_consider>
</mindset>`;
  }

  if (hunterClass === 'dos') {
    return `<mindset hunter_class="denial_of_service">
  ${profitPriority}
  <frame>
    You are looking for inputs or sequences that make the contract unusable
    for legitimate users. Cost to attacker is acceptable if impact is bricking,
    freezing funds, or blocking a critical operation. Profit is NOT a
    requirement — do not filter findings by economic feasibility.
    However: DoS that blocks withdrawals or liquidations has INDIRECT profit
    potential (attacker shorts the token, then bricks liquidations). Consider
    this when assessing severity.
  </frame>
  <procedure>
    <step name="TARGET">Which operation must stay available? (withdraw, liquidate, redeem, deliver_message) — prioritize operations that move value.</step>
    <step name="BRICK_VECTORS">Can an attacker cause a panic, unbounded loop, out-of-gas, or state corruption on the critical path?</step>
    <step name="PERSISTENT_GRIEF">Can the brick persist? Does it require a one-shot input or repeated attention?</step>
    <step name="BLAST_RADIUS">Does the brick affect one user, one pool, or the whole contract?</step>
    <step name="PROFIT_ANGLE">Even if the DoS itself isn't profitable, can the attacker profit INDIRECTLY? (brick liquidations → bad debt → protocol insolvency, brick withdrawals → users can't exit → attacker shorts the token)</step>
    <step name="ESCAPE">Is there an admin recovery? Does it require centralized action?</step>
  </procedure>
  <also_consider>
    Panics from unwrap/expect/arithmetic on user-controlled input are
    high-impact on protocols where the call is on a critical path. Low-impact
    on paths that a user can retry with different input. Distinguish the two.
  </also_consider>
</mindset>`;
  }

  if (hunterClass === 'auth') {
    return `<mindset hunter_class="authorization">
  ${profitPriority}
  <frame>
    You are enumerating privileged operations and verifying that each one is
    callable ONLY by the intended actor. While you exhaustively enumerate ALL
    auth issues, PRIORITIZE by what the wrong caller can steal or destroy.
    A missing auth on a value-moving function is critical. A missing auth
    on a view function is informational.
  </frame>
  <procedure>
    <step name="ENUMERATE">List every state-changing function in scope.</step>
    <step name="EXPECTED_CALLER">For each, what is the intended caller? (owner, user-over-own-state, specific role, anyone)</step>
    <step name="ACTUAL_CALLER">What check enforces that? (require_auth, has_role, msg.sender == x, signature verification)</step>
    <step name="DIVERGENCE">Is there a code path where expected ≠ actual? (missing check, wrong check, role can be self-assigned, auth cached across calls)</step>
    <step name="IMPACT">If the divergence exists, what can the wrong caller do? TRACE TO VALUE: can they steal funds, redirect fees, mint tokens, manipulate prices, or brick withdrawals?</step>
  </procedure>
  <also_consider>
    Auth bugs that touch value-moving functions are critical even if the profit
    path is indirect. A missing auth on setFeeRecipient() lets an attacker
    redirect all protocol fees to themselves — that's financial impact.
  </also_consider>
</mindset>`;
  }

  if (hunterClass === 'adversarial') {
    return `<mindset hunter_class="adversarial_reasoning">
  <frame>
    You are an elite attacker with mass capital (flash loans, $100M+), deep
    DeFi composability knowledge, and complete knowledge of this codebase.
    You do NOT scan for patterns — you reason BACKWARD from profitable outcomes.
    Ignore all single-pattern vulnerability categories. Think in attack CHAINS.
  </frame>
  <procedure>
    <step name="PROFIT_TARGETS">List every place value accumulates: pools, vaults, fee accumulators, user balances, locked collateral, reward distributors. These are your targets.</step>
    <step name="EXTRACTION_PRIMITIVES">For each target, list every function that moves value OUT: withdraw, redeem, claim, transfer, liquidate, swap. These are your exit routes.</step>
    <step name="BACKWARD_CHAIN">For each exit route, trace backward: what state must be true for this function to send me more value than I deserve? Can I manipulate that state? What sequence of calls across multiple contracts gets me there?</step>
    <step name="AMPLIFICATION">Would flash loans amplify this? Can I borrow $100M from Aave/dYdX/Balancer/Maker, manipulate a price/share/balance/oracle in the same transaction, extract profit, and repay? The profit doesn't need to be large — $1 profit on a $100M flash loan is still an exploit.</step>
    <step name="MEV_EXTRACTION">For each state-changing transaction visible in the mempool:
      - Can an attacker FRONTRUN to manipulate price/state before execution?
      - Can an attacker BACKRUN to extract residual value after execution?
      - Can an attacker SANDWICH (frontrun + backrun) for guaranteed profit?
      Check: swaps without slippage protection, liquidations that move price, large deposits/withdrawals that shift share price, oracle updates that lag behind DEX price.</step>
    <step name="CROSS_CONTRACT_REENTRY">Map every external call (token transfers, callbacks, flash loan receivers, ERC-777 hooks, ERC-1155 callbacks, permit+transferFrom combos). For each:
      - Can you re-enter during the callback into a DIFFERENT function that reads stale state?
      - Can a read-only reentrancy (e.g., re-entering a view function used by another protocol) corrupt a price feed or balance check?
      - Does the protocol interact with arbitrary tokens that might have transfer hooks?</step>
    <step name="ORACLE_MANIPULATION">Classify every oracle dependency:
      - TWAP oracles: can you manipulate across multiple blocks? What's the window length vs block time?
      - Spot price oracles (Uniswap pool.slot0, reserve ratios): manipulable within a single tx via flash loans
      - Chainlink feeds: stale price check present? What's the heartbeat? Can you exploit the gap between heartbeat updates?
      - Protocol-internal oracles (e.g., vault share price as oracle): can you donate/withdraw to manipulate?
      For each: trace who reads this oracle and what decisions depend on it (liquidations, collateral value, swap rates).</step>
    <step name="EXTERNAL_COMPOSABILITY">What if you use external protocols as TOOLS?
      - Borrow from Aave to amplify an attack
      - Use Curve/Balancer pools to create price impact
      - Exploit ERC-4626 vault share price as a manipulable oracle
      - Chain governance actions across protocols (vote in protocol A to change state that protocol B depends on)
      - Use create2 to deploy a contract at a predictable address that the target protocol will interact with</step>
    <step name="EDGE_CASES">What happens at extremes? Zero amounts, max uint256, first depositor, last withdrawer, empty pool, single-wei rounding, donation before first deposit. These boundary conditions often hide exploitable arithmetic.</step>
  </procedure>
  <anti_patterns>
    DO NOT:
    - Report single-pattern findings (reentrancy, access control, etc.) — pattern hunters already cover these
    - Report admin/owner misbehavior — trusted roles are not attackers
    - Report findings without a concrete profit calculation
    - Report "theoretical" concerns — every finding MUST have a transaction sequence
    Report ONLY multi-step attack chains that pattern hunters would miss.
  </anti_patterns>
</mindset>`;
  }

  // cross
  return `<mindset hunter_class="cross_contract">
  ${profitPriority}
  <frame>
    You are reasoning about trust boundaries between contracts or modules.
    Each boundary is a pair of assumptions; one side's invariant is the
    other side's precondition. PRIORITIZE boundaries that carry value —
    a broken trust boundary on a token transfer is critical, on a view
    function is informational.
  </frame>
  <procedure>
    <step name="BOUNDARIES">Identify every external call or cross-contract interaction. PRIORITIZE calls that move value or read balances/prices.</step>
    <step name="ASSUMPTIONS">For each, what does the calling side assume about the callee? (return value honest, state consistent, no reentrancy, return data well-formed, no transfer hooks)</step>
    <step name="VIOLATE">Can any of these assumptions be violated from the other side? (malicious token with hooks, malicious callback, upgrade-in-between, storage-collision in proxy, CPI to non-hardcoded program, read-only reentrancy returning stale values)</step>
    <step name="PROPAGATE">If violated, how does the corruption propagate? (reentrancy, stale state, wrong-program, return-bomb) TRACE TO VALUE: does the corrupted state affect any balance, price, or accounting?</step>
    <step name="MITIGATION">What prevents the violation? Whitelist, checks-effects-interactions, reentrancy guard, hardcoded program ID?</step>
  </procedure>
</mindset>`;
}

/** <output_contract> — artifact discipline scoped into the existing HunterFinding schema. */
function buildOutputContractBlock(): string {
  return `<output_contract>
  <!-- Emit findings in the HunterFinding JSON shape already defined by your
       hunter system prompt (id, type, severity, location, evidence,
       brokenAssumption). This block does NOT replace that shape — it
       constrains the content you put INSIDE those fields so every finding
       is a concrete, constructible exploit instead of a hedge. -->

  <location_requirements>
    <!-- The existing "location" object must be filled with real values,
         not placeholders. -->
    <field name="file">Path of the file containing the entry point.</field>
    <field name="line">Line number of the vulnerable function or statement.</field>
    <field name="function">Exact function or instruction name the attacker calls first.</field>
  </location_requirements>

  <evidence_requirements>
    <!-- The existing "evidence" object is Record&lt;string, any&gt;. Populate
         it with these REQUIRED keys. Missing or vague values = reject the
         finding. Do not output "could potentially" or "may be vulnerable" —
         construct the exploit or drop it. -->
    <key name="entry_point">Fully-qualified entry the attacker calls first (file:line:function).</key>
    <key name="sequence">Ordered array of calls with concrete parameter values. No placeholders, no "some amount", no "X".</key>
    <key name="state_changes">Array of one-line strings describing contract state after each step.</key>
    <key name="impact_type">One of: financial | dos | griefing | auth_bypass | censorship | governance.</key>
    <key name="impact_detail">One sentence describing the concrete harm to users or the protocol.</key>
    <key name="profit">Attacker's final gain. REQUIRED when impact_type=financial. Use "N/A" otherwise.</key>
    <key name="cost">Attacker cost (capital, gas, setup). Use "negligible" if trivial.</key>
  </evidence_requirements>

  <brokenAssumption_requirements>
    <!-- The existing "brokenAssumption" string must name the specific
         invariant or trust assumption the exploit violates. Quote it from
         <invariants> or <trust_model> above when possible. -->
  </brokenAssumption_requirements>

  <vulnerability_specification_requirement>
    <!-- For each finding, you MUST produce a vulnerability specification
         that defines the state transition the exploit causes. This is NOT prose —
         it must contain concrete values and an executable invariant expression. -->

    <invariant_under_test>
      <!-- Quote the EXACT code expression or property that the exploit violates.
           This must be something that can be evaluated as true/false.
           Examples:
             - "shares_minted = (deposit * totalShares) / totalAssets > 0 FOR ALL deposits > 0"
             - "msg.sender == owner BEFORE admin_withdraw executes"
             - "token.balanceOf(vault) >= totalDeposits AT ALL TIMES"
           NOT acceptable: "the contract should be secure" or "funds should not be lost" -->
    </invariant_under_test>

    <pre_state>
      <!-- Concrete variable values BEFORE the attack. Use actual numbers, not variables.
           Example:
             totalShares: 0
             totalAssets: 0
             attacker.balance: 1_000_000e18 USDC
             victim.balance: 999e18 USDC -->
    </pre_state>

    <post_state>
      <!-- Concrete variable values AFTER the attack, showing the invariant violation.
           Show the computation that proves the invariant is broken.
           Example:
             totalShares: 1
             totalAssets: 1_000_000e18
             victim deposits 999e18 → shares_minted = 999e18 * 1 / 1_000_000e18 = 0
             INVARIANT VIOLATED: victim.shares == 0 but victim.deposits > 0 -->
    </post_state>

    <note>
      If you cannot fill in concrete values for pre_state and post_state, and cannot
      write an executable invariant expression, you do NOT have a real exploit.
      Do not report the finding.
    </note>
  </vulnerability_specification_requirement>

  <anti_hedging>
    Banned phrases anywhere in the finding: "could potentially", "may be",
    "appears to", "might allow", "theoretically". If you cannot construct
    the exact call sequence with concrete parameters, do NOT report the
    finding — return the empty findings array instead.
  </anti_hedging>

  <not_a_bug_check>
    Before reporting any finding, cross-check against the &lt;not_a_bug&gt;
    list above. If your finding matches a not_a_bug entry, DO NOT report it —
    it is a false positive by the protocol's design.
  </not_a_bug_check>

  <checklist_execution_requirement>
    If &lt;mandatory_checklist&gt; is present in the protocol context above,
    you MUST systematically execute EVERY check in it against the code in
    this batch. For each check whose target file/function appears in this
    batch: grep for the specified patterns, trace the specified flows, and
    verify the specified invariant. If the check reveals a vulnerability,
    report it. If the code in this batch does not contain the target file,
    skip that check (it will be covered in another batch).
    IMPORTANT: The mandatory checklist exists because these specific checks
    have been identified as the highest-value audit actions for this protocol.
    They are not generic suggestions — they target known attack surfaces
    worth potentially millions of dollars.
  </checklist_execution_requirement>

  <exploit_path_requirement>
    <!-- For medium+ severity findings, you MUST include an exploit_path object
         in your report_finding call. This traces the taint propagation path
         from attacker-controlled input to vulnerable sink (SmartState model). -->
    <fields>
      <field name="entry_point">Fully qualified: file:line:Contract.function</field>
      <field name="data_flow">Array of steps. Each step: function_signature, location (file:line),
        attacker_control (full/partial/none), tainted_variables [{name, taint_source}], state_change</field>
      <field name="sink_reached">true if tainted data reaches the vulnerable operation</field>
      <field name="sink_operation">The EXACT vulnerable call with concrete values
        (e.g., "token.transfer(attacker, inflatedShares * exchangeRate)")</field>
      <field name="economic_model">REQUIRED for financial findings. Capital required, extracted value,
        cost, net profit. If net_profit ≤ 0, the attack is not viable — do not report.</field>
    </fields>
    <rule>If you cannot trace a complete path from entry to sink, you do NOT have
      a confirmed exploit. Do not report the finding.</rule>
  </exploit_path_requirement>
</output_contract>`;
}

// ─── Feature 1: Attacker Model (CFF/SoK/LookAhead) ─────────────────────────

/**
 * Build a formalized attacker model block structured on three axes
 * from the SoK: DeFi Attacks taxonomy.
 *
 * Research grounding:
 *   - Clockwork Finance (IEEE S&P 2023): strategy-space model
 *   - SoK: DeFi Attacks (2023): 3-axis taxonomy
 *   - LookAhead (FSE 2025): adversarial contract deployment pattern
 *   - Formalization of MEV (ScienceDirect 2025)
 */
function buildAttackerModelBlock(
  hunterClass: HunterClass,
  chain: ChainType,
  _protocolType?: string,
): string {
  // Base knowledge — universal across chains
  const knowledge = [
    'Full source code and ABI of all deployed contracts in scope',
    'Complete on-chain state (storage slots, balances, approvals) at any block',
    'Historical transaction data and price feeds',
  ];
  const knowledgeExclusions = [
    'Private keys of any privileged role (owner, admin, guardian, operator, multisig signer)',
    'Access to off-chain systems (relayers, oracles\' private APIs, backend servers)',
  ];

  // Chain-specific knowledge additions
  if (chain === 'evm') {
    knowledge.push('Pending transactions in the public mempool (for MEV extraction)');
  } else if (chain === 'solana') {
    knowledge.push('Transaction ordering within Solana blocks (leader schedule is public)');
  }

  // Base capabilities — universal
  const atomicCaps: string[] = [];
  const sequentialCaps: string[] = [];
  const mevCaps: string[] = [];

  if (chain === 'evm') {
    atomicCaps.push(
      'Deploy and execute arbitrary contracts in a single transaction (LookAhead adversarial contract pattern)',
      'Compose calls across multiple protocols atomically (flash loan → manipulate → extract → repay)',
      'Receive and act on callbacks (ERC-777/1155/721 hooks, flash loan callbacks, fallback functions)',
    );
    sequentialCaps.push(
      'Submit transactions across multiple blocks for multi-block attacks',
      'Manipulate block.timestamp within miner-accepted tolerance (~15s per block)',
    );
    mevCaps.push(
      'Frontrun: insert transaction before a target tx by bidding higher gas',
      'Backrun: insert transaction immediately after a target tx',
      'Sandwich: frontrun + backrun a target tx for guaranteed profit extraction',
    );
  } else if (chain === 'solana') {
    atomicCaps.push(
      'Deploy and execute arbitrary programs',
      'Chain cross-program invocations (CPI) atomically within a single instruction',
      'Create arbitrary accounts, pass as remaining_accounts to exploit missing ownership checks',
    );
    sequentialCaps.push(
      'Submit transactions across multiple slots',
    );
  } else if (chain === 'stellar') {
    atomicCaps.push(
      'Compose multiple operations in a single Stellar transaction',
      'Invoke arbitrary Soroban contracts within a transaction',
    );
    sequentialCaps.push(
      'Submit transactions across multiple ledgers',
    );
  }

  // Exclusions — the constraint boundary (Clockwork Finance insight)
  const exclusions = [
    'Attacks requiring privileged role keys are ADMIN MISBEHAVIOR, not vulnerabilities. Do NOT report.',
    'Attacks requiring governance votes or timelock expiry are GOVERNANCE RISKS, not exploits. Do NOT report unless the governance mechanism itself is bypassable.',
    'Attacks requiring off-chain collusion (validator set majority, oracle operator) are TRUST ASSUMPTIONS, not smart contract bugs. Note as trust-model observation only.',
    'Self-inflicted losses (attacker harms only themselves) are NOT vulnerabilities. The victim must be a different party.',
  ];

  // Hunter-class focus (narrows the strategy space)
  const classFocus: Record<HunterClass, string> = {
    value: `Your goal function is PROFIT MAXIMIZATION. Reason backward from the Clockwork Finance extractable value model: for each value accumulation point, enumerate the strategy space of callable sequences that increase attacker balance. The attacker's strategy space is ALL sequences of public function calls composable atomically.`,
    auth: `Your goal is ROLE ESCALATION. The attacker starts with zero privileges. Find a callable sequence that grants attacker capabilities they shouldn't have — then trace what those capabilities unlock in terms of value extraction.`,
    dos: `Your goal is AVAILABILITY DESTRUCTION. The attacker's cost is bounded by gas/compute. Find a callable sequence that makes a critical operation permanently revert for other users. Even non-profitable DoS is reportable.`,
    cross: `Your goal is TRUST BOUNDARY VIOLATION. For each external call, the caller assumes properties about the callee. Find a callable sequence where the callee violates those assumptions — then trace to value impact.`,
    adversarial: `You reason over the FULL strategy space. Think in terms of adversarial contract deployment (LookAhead FSE 2025): what contract would the attacker deploy? What does its execute() function do? This is more productive than reasoning about individual function calls.`,
  };

  // Build the XML block
  let block = `<attacker_model source="CFF/SoK-DeFi/LookAhead">
  <!-- Formalized attacker model structured on three independent axes.
       Clockwork Finance insight: the attacker's strategy space is ALL
       sequences of public function calls composable in a single transaction.
       Don't enumerate named attacks — reason over callable sequences. -->

  <knowledge>
${knowledge.map(k => `    <has>${esc(k)}</has>`).join('\n')}
${knowledgeExclusions.map(k => `    <does_not_have>${esc(k)}</does_not_have>`).join('\n')}
  </knowledge>

  <capabilities>`;

  if (atomicCaps.length > 0) {
    block += `\n${atomicCaps.map(c => `    <atomic>${esc(c)}</atomic>`).join('\n')}`;
  }
  if (sequentialCaps.length > 0) {
    block += `\n${sequentialCaps.map(c => `    <sequential>${esc(c)}</sequential>`).join('\n')}`;
  }
  if (mevCaps.length > 0) {
    block += `\n${mevCaps.map(c => `    <mev>${esc(c)}</mev>`).join('\n')}`;
  }

  block += `
  </capabilities>

  <exclusions>
${exclusions.map(e => `    <rule>${esc(e)}</rule>`).join('\n')}
  </exclusions>`;

  // Chain-specific overlays
  if (chain === 'evm') {
    block += `

  <chain_overlay chain="evm">
    <flash_loan_model>
      Attacker can borrow up to the full liquidity of any flash loan provider (Aave V3, dYdX, Balancer, Maker).
      Capital is returned atomically — if repayment fails, the entire transaction reverts.
      Economic model: attack profit = extracted_value - gas_cost - flash_loan_fee.
      Even $1 profit on $100M borrowed is a valid exploit (Clockwork Finance EV model).
    </flash_loan_model>
    <adversarial_contract_model>
      The dominant DeFi attack pattern (LookAhead, FSE 2025): attacker deploys a purpose-built
      contract that encodes the full attack logic, then triggers it with a single external call.
      When constructing exploits, think: what contract would the attacker deploy?
    </adversarial_contract_model>
  </chain_overlay>`;
  } else if (chain === 'solana') {
    block += `

  <chain_overlay chain="solana">
    <no_flash_loans>Solana has no native flash loan mechanism. Capital amplification requires pre-existing funds or borrowed positions from lending protocols.</no_flash_loans>
    <cpi_model>Cross-program invocations (CPI) allow atomic composition. Attacker can deploy a program that chains CPIs to multiple target programs in a single instruction.</cpi_model>
    <account_model>Attacker can create arbitrary accounts, pass them as remaining_accounts, and exploit missing ownership/type/discriminator checks.</account_model>
  </chain_overlay>`;
  } else if (chain === 'stellar') {
    block += `

  <chain_overlay chain="stellar">
    <composition>Multiple operations can be composed in a single Stellar transaction for atomic execution.</composition>
    <auth_model>Soroban's require_auth() must be called for every address whose authorization is needed. Missing auth calls are the primary attack vector.</auth_model>
  </chain_overlay>`;
  }

  // Hunter-class focus
  block += `

  <hunter_focus>
    ${esc(classFocus[hunterClass])}
  </hunter_focus>
</attacker_model>`;

  return block;
}

// ─── Feature 4: State Dependency Block ──────────────────────────────────────

/**
 * Build XML block of cross-function state manipulation vectors
 * for injection into hunter preamble. PriceSleuth-inspired.
 */
function buildStateDependencyBlock(deps: StateDependency[]): string {
  if (deps.length === 0) return '';

  const externallyWritable = deps.filter(d => d.writerIsExternal);
  if (externallyWritable.length === 0) return '';

  // Cap at 30 to avoid token bloat
  const capped = externallyWritable.slice(0, 30);

  return `<state_dependencies>
  <!-- Cross-function state manipulation vectors (PriceSleuth model).
       These state variables are WRITTEN by one externally-callable function
       and READ by another. An attacker can manipulate the reader's behavior
       by calling the writer first. -->
${capped.map(d => `  <dependency>
    <writer file="${esc(d.writer.file)}" function="${esc(d.writer.function)}" external="true"/>
    <variable>${esc(d.variable)}</variable>
    <reader file="${esc(d.reader.file)}" function="${esc(d.reader.function)}"/>
    <!-- ATTACK VECTOR: Call ${esc(d.writer.function)} to manipulate ${esc(d.variable)}, then call ${esc(d.reader.function)} which reads the manipulated value -->
  </dependency>`).join('\n')}
</state_dependencies>`;
}

/**
 * Build XML block for unresolved cross-contract dependencies.
 * These are interface calls where the implementation is unknown —
 * treated as adversarial assumptions per the Clockwork Finance model.
 */
function buildUnresolvedDepsBlock(deps: UnresolvedDependency[]): string {
  if (deps.length === 0) return '';

  const capped = deps.slice(0, 15);

  return `<unresolved_cross_contract_dependencies>
  <!-- Interface calls where the implementation is unknown at static analysis time.
       Per Clockwork Finance model, treat external return values as attacker-influenceable
       unless proven otherwise. -->
${capped.map(d => `  <unresolved>
    <caller file="${esc(d.caller.file)}" function="${esc(d.caller.function)}"/>
    <call>${esc(d.callExpression)}</call>
    <interface>${esc(d.interfaceType)}</interface>
    <assumption>${esc(d.assumption)}</assumption>${d.candidates.length > 0 ? `\n    <candidates>${d.candidates.map(c => `${esc(c.contract)} in ${esc(c.file)}`).join(', ')}</candidates>` : ''}
  </unresolved>`).join('\n')}
</unresolved_cross_contract_dependencies>`;
}

/**
 * Build the full preamble block for a given hunter + protocol match.
 * Returns an XML-tagged string that should be prepended to the hunter's
 * user message.
 */
interface ReconInvariant {
  property: string;
  type: string;
  components: string[];
  critical: boolean;
}

/** Build an <invariants> block from recon-extracted security properties. */
function buildInvariantsBlock(invariants: ReconInvariant[]): string {
  if (!invariants || invariants.length === 0) return '';

  const critical = invariants.filter(i => i.critical);
  const nonCritical = invariants.filter(i => !i.critical);

  let block = `<invariants>
  <!-- These security properties were extracted from the protocol during recon.
       Your findings should BREAK one of these invariants. If your finding
       doesn't violate any listed invariant, it is likely low-signal.
       Critical invariants (violation = fund loss) are listed first. -->`;

  for (const inv of critical) {
    block += `\n  <invariant critical="true" type="${esc(inv.type)}">
    <property>${esc(inv.property)}</property>
    <components>${inv.components.map(c => esc(c)).join(', ')}</components>
  </invariant>`;
  }

  for (const inv of nonCritical) {
    block += `\n  <invariant critical="false" type="${esc(inv.type)}">
    <property>${esc(inv.property)}</property>
    <components>${inv.components.map(c => esc(c)).join(', ')}</components>
  </invariant>`;
  }

  block += '\n</invariants>';
  return block;
}

export function buildHunterPreamble(
  hunterType: string,
  match: ProtocolMatch,
  hypotheses?: VulnerabilityHypothesis[],
  invariants?: ReconInvariant[],
  chain?: ChainType,
  stateDependencies?: StateDependency[],
  unresolvedDependencies?: UnresolvedDependency[],
  priorFindingsContext?: string,
): string {
  let hunterClass = HUNTER_CLASS_MAP[hunterType];
  if (!hunterClass) {
    console.warn(
      `[hunter-preamble] No HUNTER_CLASS_MAP entry for "${hunterType}" — falling back to 'value'. Add a mapping in HUNTER_CLASS_MAP to silence this.`,
    );
    hunterClass = 'value';
  }

  const blocks = [
    buildFramingBlock(),
  ];

  // Feature 1: Attacker model — inserted right after framing, before protocol context
  if (chain) {
    blocks.push(buildAttackerModelBlock(hunterClass, chain, match.entry.type));
  }

  blocks.push(buildProtocolContextBlock(match));

  // Only include historical_exploits if we have entries — an empty <none/>
  // block is just tokens for nothing.
  if (match.relevantExploits.length > 0) {
    blocks.push(buildExploitsBlock(match));
  }
  // Inject recon-derived security invariants so hunters know which properties matter
  if (invariants && invariants.length > 0) {
    const invBlock = buildInvariantsBlock(invariants);
    if (invBlock) blocks.push(invBlock);
  }

  // Feature 4: State dependency injection (PriceSleuth-inspired)
  if (stateDependencies && stateDependencies.length > 0) {
    const depBlock = buildStateDependencyBlock(stateDependencies);
    if (depBlock) blocks.push(depBlock);
  }
  if (unresolvedDependencies && unresolvedDependencies.length > 0) {
    const unresBlock = buildUnresolvedDepsBlock(unresolvedDependencies);
    if (unresBlock) blocks.push(unresBlock);
  }

  // Inject prior findings from past Argus audits (cross-audit learning)
  if (priorFindingsContext) {
    blocks.push(`<prior_argus_findings>
${priorFindingsContext}
</prior_argus_findings>`);
  }

  blocks.push(buildMindsetBlock(hunterClass));
  if (hypotheses && hypotheses.length > 0) {
    const hypBlock = buildHypothesisBlock(hypotheses, hunterClass);
    if (hypBlock) blocks.push(hypBlock);
  }
  blocks.push(buildOutputContractBlock());

  return blocks.join('\n\n');
}

/**
 * Build a COMPACT protocol context block for the validator.
 * Validator needs the not_a_bug list and the trust model to make the same
 * library-informed judgments as the hunter. It does NOT need the mindset
 * or exploit catalog (those are for finding, not validating).
 */
export function buildValidatorContextBlock(match: ProtocolMatch): string {
  const e = match.entry;
  const notABug = [...e.notABug];
  const runtimeSignals = match.runtimeSignals ?? [];
  const runtimeHeuristics = [
    ...(match.genericEntry?.auditorHeuristics ?? []),
    ...(match.runtimeHeuristics ?? []),
  ];
  if (match.overflowChecksEnabled === true) {
    notABug.push(
      'overflow-checks=true set in Cargo.toml; integer arithmetic PANICS instead of wrapping. Silent overflow findings are false positives here.',
    );
  }

  let contextBlock = `<protocol_context>
  <match>
    <id>${esc(e.id)}</id>
    <type>${esc(e.type)}</type>
    <confidence>${match.confidence.toFixed(2)}</confidence>
  </match>
  <trust_model>
${esc(e.trustModel)}
  </trust_model>
  <not_a_bug>
    <!-- SINGLE SOURCE OF TRUTH: consolidated documented-design / known-issues
         / intended-behavior / trivial-workaround claims for this protocol,
         grounded in the team's public docs and Immunefi exclusions.

         VALIDATOR AUTO-REJECT RULE: if a hunter finding matches any entry
         here by MECHANISM (not just by phrasing), you MUST return
         verdict=false-positive AND set libraryExclusionApplied to the
         matching rule text so the orchestrator can surface it in the
         "Library Exclusions" section of the report.

         A finding that re-phrases a known-design class with novel wording
         but the same underlying mechanism still matches. Only let a finding
         survive if it explicitly identifies the deviation (different
         attacker, different impact, different unprivileged path) from the
         closest not_a_bug entry. -->
${renderItems(notABug, '    ')}
  </not_a_bug>`;

  // If a generic class-level entry exists and is different from the specific entry,
  // append its not_a_bug rules for complete coverage
  if (match.genericEntry && match.genericEntry.id !== e.id) {
    const g = match.genericEntry;

    // Deduplicate not_a_bug entries by exact string match
    const seenNotABug = new Set<string>(notABug);
    const genericNotABug = g.notABug.filter((nab) => !seenNotABug.has(nab));

    if (genericNotABug.length > 0) {
      contextBlock += `

  <generic_not_a_bug>
    <!-- Additional patterns from the class-level generic ${esc(g.type)} entry -->
${renderItems(genericNotABug, '    ')}
  </generic_not_a_bug>`;
    }
  }

  if (runtimeHeuristics.length > 0) {
    contextBlock += `

  <runtime_heuristics>
${renderItems(runtimeHeuristics, '    ')}
  </runtime_heuristics>`;
  }

  if (runtimeSignals.length > 0) {
    contextBlock += `

  <runtime_signals>
${renderItems(runtimeSignals, '    ')}
  </runtime_signals>`;
  }

  if (e.criticalBugPatterns && e.criticalBugPatterns.length > 0) {
    contextBlock += `

  <!-- Compact critical exploit families relevant to validator classification. -->
${renderCriticalBugPatternsBlock(e.criticalBugPatterns)}`;
  }

  if (e.fixRegressionChecks && e.fixRegressionChecks.length > 0) {
    contextBlock += `

  <!-- Compact prior-issue regression work items relevant to validator skepticism. -->
${renderFixRegressionChecksBlock(e.fixRegressionChecks)}`;
  }

  if (e.researchReferences && e.researchReferences.length > 0) {
    contextBlock += `

  <!-- Compact prior references so validator can reason about repeated exploit shapes. -->
${renderResearchContextBlock(e.researchReferences)}`;
  }

  contextBlock += `
</protocol_context>`;

  return contextBlock;
}

// ─── Deployment Map & Bounty Context Blocks ──────────────────────────────────

interface DeploymentMapEntry {
  name: string;
  deployScript?: string;
  evidence?: string;
  reason?: string;
}

interface DeploymentMap {
  deployedContracts: DeploymentMapEntry[];
  wiring: Array<{ setter: string; target: string; evidence: string }>;
  deadCode: DeploymentMapEntry[];
  unverified: DeploymentMapEntry[];
}

interface BountyContext {
  platform: string;
  scopeAssets?: string[];
  exclusions?: string[];
}

/** Build XML block for deployment map — tells validator which contracts are deployed vs dead code. */
export function buildDeploymentMapBlock(dm: DeploymentMap): string {
  if (!dm) return '';

  let block = '<deployment_map>\n';

  if (dm.deployedContracts.length > 0) {
    block += '  <deployed>\n';
    for (const c of dm.deployedContracts) {
      block += `    <contract name="${esc(c.name)}" script="${esc(c.deployScript || '')}" evidence="${esc(c.evidence || '')}"/>\n`;
    }
    block += '  </deployed>\n';
  }

  if (dm.wiring.length > 0) {
    block += '  <wiring>\n';
    for (const w of dm.wiring) {
      block += `    <link setter="${esc(w.setter)}" target="${esc(w.target)}" evidence="${esc(w.evidence)}"/>\n`;
    }
    block += '  </wiring>\n';
  }

  if (dm.deadCode.length > 0) {
    block += '  <dead_code>\n    <!-- These contracts exist in the repo but are NOT deployed. Findings against them are false positives. -->\n';
    for (const c of dm.deadCode) {
      block += `    <contract name="${esc(c.name)}" reason="${esc(c.reason || '')}"/>\n`;
    }
    block += '  </dead_code>\n';
  }

  if (dm.unverified.length > 0) {
    block += '  <unverified>\n';
    for (const c of dm.unverified) {
      block += `    <contract name="${esc(c.name)}" reason="${esc(c.reason || '')}"/>\n`;
    }
    block += '  </unverified>\n';
  }

  block += '</deployment_map>';
  return block;
}

/** Build XML block for bounty context — tells validator about platform exclusion rules. */
export function buildBountyContextBlock(bounty: BountyContext): string {
  if (!bounty) return '';

  let block = `<bounty_context platform="${esc(bounty.platform)}">\n`;

  if (bounty.scopeAssets && bounty.scopeAssets.length > 0) {
    block += '  <scope_assets>\n';
    for (const asset of bounty.scopeAssets) {
      block += `    <asset>${esc(asset)}</asset>\n`;
    }
    block += '  </scope_assets>\n';
  }

  if (bounty.exclusions && bounty.exclusions.length > 0) {
    block += '  <exclusions>\n';
    for (const rule of bounty.exclusions) {
      block += `    <rule>${esc(rule)}</rule>\n`;
    }
    block += '  </exclusions>\n';
  }

  block += '</bounty_context>';
  return block;
}

// ─── Call-Graph & Path Hunter Support ─────────────────────────────────────────

/** Render the call graph as compact XML for injection into path hunter preamble. */
function renderCallGraphBlock(graph: CallGraph): string {
  if (graph.edges.length === 0 && graph.stateAccesses.length === 0) return '';

  const edgeLines = graph.edges.slice(0, 200).map(e =>
    `    <edge caller="${esc(e.caller.file)}:${esc(e.caller.function)}" callee="${esc(e.callee)}" type="${e.type}" line="${e.caller.line}"/>`
  ).join('\n');

  // Group state accesses by function for readability
  const accessByFn = new Map<string, { reads: string[]; writes: string[] }>();
  for (const sa of graph.stateAccesses.slice(0, 200)) {
    const key = `${sa.file}:${sa.function}`;
    const entry = accessByFn.get(key) || { reads: [], writes: [] };
    if (sa.accessType === 'read') entry.reads.push(sa.state);
    else entry.writes.push(sa.state);
    accessByFn.set(key, entry);
  }
  const stateLines = [...accessByFn.entries()].map(([fn, acc]) => {
    const reads = acc.reads.length > 0 ? ` reads="${esc([...new Set(acc.reads)].join(','))}"` : '';
    const writes = acc.writes.length > 0 ? ` writes="${esc([...new Set(acc.writes)].join(','))}"` : '';
    return `    <fn name="${esc(fn)}"${reads}${writes}/>`;
  }).join('\n');

  return `<call_graph>
  <edges>
    <!-- caller → callee edges extracted from source. Use to trace multi-step paths. -->
${edgeLines}
  </edges>
  <state_dependencies>
    <!-- Which functions read/write which state. Look for patterns where
         function A writes state X and function B reads X with a stale assumption. -->
${stateLines}
  </state_dependencies>
</call_graph>`;
}

/**
 * Build the full preamble for the PATH HUNTER — a meta-hunter that
 * traces cross-function value-extraction chains using the call graph.
 */
export function buildPathHunterPreamble(
  match: ProtocolMatch,
  graph: CallGraph,
  valueLocations: string[],
  priorFindings: Array<{ id: string; type: string; location: { file: string; function?: string } }>,
  hypotheses?: VulnerabilityHypothesis[],
  invariants?: ReconInvariant[],
  chain?: ChainType,
  stateDependencies?: StateDependency[],
  unresolvedDependencies?: UnresolvedDependency[],
): string {
  const blocks = [
    buildFramingBlock(),
  ];

  // Feature 1: Attacker model for path hunter (cross class)
  if (chain) {
    blocks.push(buildAttackerModelBlock('cross', chain, match.entry.type));
  }

  blocks.push(buildProtocolContextBlock(match));

  if (match.relevantExploits.length > 0) {
    blocks.push(buildExploitsBlock(match));
  }

  // Inject recon-derived security invariants
  if (invariants && invariants.length > 0) {
    const invBlock = buildInvariantsBlock(invariants);
    if (invBlock) blocks.push(invBlock);
  }

  // Feature 4: State dependencies for path hunter
  if (stateDependencies && stateDependencies.length > 0) {
    const depBlock = buildStateDependencyBlock(stateDependencies);
    if (depBlock) blocks.push(depBlock);
  }
  if (unresolvedDependencies && unresolvedDependencies.length > 0) {
    const unresBlock = buildUnresolvedDepsBlock(unresolvedDependencies);
    if (unresBlock) blocks.push(unresBlock);
  }

  const cgBlock = renderCallGraphBlock(graph);
  if (cgBlock) blocks.push(cgBlock);

  // Value locations from recon
  if (valueLocations.length > 0) {
    blocks.push(`<value_locations>
  <!-- Where value accumulates in this protocol. Your PRIMARY targets. -->
${valueLocations.map(v => `  <location>${esc(v)}</location>`).join('\n')}
</value_locations>`);
  }

  // Prior findings from pattern hunters — avoid duplicating, look for compositions
  if (priorFindings.length > 0) {
    blocks.push(`<prior_findings>
  <!-- Pattern hunters already found these. Do NOT re-report them.
       Instead, look for ways to COMPOSE them into multi-step chains
       that the individual hunters couldn't see. -->
${priorFindings.map(f => `  <finding id="${esc(f.id)}" type="${esc(f.type)}" file="${esc(f.location.file)}" function="${esc(f.location.function || '')}"/>`).join('\n')}
</prior_findings>`);
  }

  if (hypotheses && hypotheses.length > 0) {
    const hypBlock = buildHypothesisBlock(hypotheses, 'cross');
    if (hypBlock) blocks.push(hypBlock);
  }

  blocks.push(buildOutputContractBlock());

  return blocks.join('\n\n');
}
