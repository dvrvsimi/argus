/**
 * notABug matchers — both prose (fuzzy) and typed (structural).
 *
 * One module owns both:
 *   - Prose: `matchesNotABug(finding, string[])` — phrase hits + token overlap
 *     against the curated `ProtocolEntry.notABug: string[]` corpus. Conservative
 *     for high-severity claims; the caller in falsifier.ts decides whether to
 *     auto-kill (low/info), downgrade to needs-context, or auto-reject via the
 *     `citesAuthoritativeDocumentation` tight-match carve-out.
 *   - Typed: `matchNotABugRules(finding, NotABugRule[], ctx)` — structural
 *     gates (protocol/file/attack-class/keywords/function) that score
 *     candidates against explicit `appliesTo` criteria.
 *
 * Both run in parallel from the falsifier. Typed rules supply a clean
 * `killReason` when they match strongly; the prose matcher is the existing
 * fallback. Migration is incremental: prose entries move to typed only after
 * manual verification that the rule kills the intended FP and nothing else.
 */

import type { FindingV2, Severity } from '../types/index.js';
import type {
  NotABugConfidence,
  NotABugRule,
  NotABugRuleAppliesTo,
  NotABugRuleMatch,
} from '../types/notabug-rule.js';

// ─── Shared vocabulary ──────────────────────────────────────────────────────

/**
 * Material-impact terms — used by BOTH matchers' downstream callers to decide
 * whether a notABug match should be acted on (low/info auto-kill) or
 * downgraded (high/critical needs context). A finding claiming theft / drain /
 * accounting violation / replay etc. is not auto-killable even when it matches
 * a by-design rule.
 */
export const MATERIAL_IMPACT_TERMS = [
  'drain',
  'steal',
  'theft',
  'loss',
  'lost funds',
  'extract',
  'extracted',
  'externalize',
  'withdraw',
  'claim',
  'redeem',
  'under-backed',
  'under backed',
  'undercollateralized',
  'under-collateralized',
  'insolvent',
  'insolvency',
  'deficit',
  'protocol-accounting violation',
  'accounting violation',
  'double-settlement',
  'double settlement',
  'double-spend',
  'double spend',
  'undercollection',
  'undercharge',
  'over-credit',
  'over credit',
  'bypass',
  'unauthorized',
  'quorum bypass',
  'replay',
  'duplicate',
];

const DESIGN_ONLY_TERMS = [
  'intentionally',
  'accepted',
  'documented',
  'by design',
  'tradeoff',
  'not a standalone bug',
  'not rewardable',
  'not itself',
  'remain allowed',
  'blocked while',
];

export function containsAny(text: string, terms: string[]): boolean {
  return terms.some((term) => text.includes(term));
}

// ─── Prose matcher (fuzzy) ──────────────────────────────────────────────────

const NOT_A_BUG_STOPWORDS = new Set([
  'about',
  'accepted',
  'affect',
  'after',
  'already',
  'also',
  'and',
  'are',
  'because',
  'before',
  'being',
  'beyond',
  'but',
  'can',
  'cannot',
  'claim',
  'claims',
  'concrete',
  'current',
  'design',
  'does',
  'each',
  'from',
  'have',
  'into',
  'issue',
  'lists',
  'must',
  'need',
  'not',
  'only',
  'path',
  'prove',
  'report',
  'reports',
  'requires',
  'risk',
  'rule',
  'same',
  'should',
  'standalone',
  'that',
  'the',
  'their',
  'them',
  'this',
  'through',
  'unless',
  'with',
  'without',
]);

function tokenizeForNotABug(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/0x[a-f0-9]{8,}/g, ' address ')
    .split(/[^a-z0-9_]+/u)
    .map((token) => token.trim())
    .filter((token) => token.length >= 3 && !NOT_A_BUG_STOPWORDS.has(token));
}

export function phraseHits(rule: string, findingText: string): number {
  return rule
    .toLowerCase()
    .split(/[,;.:\-—()]/u)
    .map((part) => part.trim())
    .filter((part) => part.length >= 12)
    .filter((part) => findingText.includes(part))
    .length;
}

export function tokenOverlapScore(rule: string, findingText: string): {
  overlap: number;
  required: number;
  ratio: number;
} {
  const ruleTokens = [...new Set(tokenizeForNotABug(rule))];
  const findingTokens = new Set(tokenizeForNotABug(findingText));
  const overlap = ruleTokens.filter((token) => findingTokens.has(token)).length;
  const required = Math.min(12, Math.max(3, ruleTokens.length));
  return {
    overlap,
    required,
    ratio: required > 0 ? overlap / required : 0,
  };
}

/**
 * Detects rules that cite AUTHORITATIVE PUBLIC DOCUMENTATION (protocol docs,
 * audit README, Immunefi exclusion, GHSA/CVE). The falsifier auto-rejects
 * even HIGH severity findings when the matched rule cites authoritative docs
 * AND the match is tight (phrase or token overlap above a threshold).
 */
export function citesAuthoritativeDocumentation(rule: string): boolean {
  const r = rule.toLowerCase();
  return (
    /https?:\/\//.test(rule) ||
    /\b(docs?\.[a-z0-9-]+\.[a-z]+|architecture (blog|doc|overview)|design (doc|note|spec)|whitepaper)/.test(r) ||
    /\b(?:[a-z0-9_\-/]*\/)?(audit(?:_readme|_notes|s)?|known[_\-]issues?|security|threat[_\-]model)\.(?:md|txt|rst|adoc)\b/.test(r) ||
    /\bper\s+(?:the\s+)?(?:audit|security|threat[\s-]model|known[\s-]issues?|spec(?:ification)?|whitepaper|design\s+doc)\b/.test(r) ||
    /\b(immunefi\s+(exclusion|known\s+issue|exclude|exclusion\s+list|out[-\s]of[-\s]scope)|pre[-\s]disclosed|ghsa-[a-z0-9-]+|cve-\d{4}-\d+)/.test(r) ||
    /\b(intended\s+(behavior|design|consequence)|documented\s+(design|behavior|as\s+intended|integrator\s+responsibility|trade-?off)|by\s+design|known\s+(design\s+decision|issue|behavior)|design\s+decision)\b/.test(r)
  );
}

function hasRuleExceptionClause(rule: string): boolean {
  return /\b(unless|without|requires|reportability requires|report only if|need(?:s)?(?: to)? prove|must prove)\b/i.test(rule);
}

function describesAllowedTransitionOnly(rule: string): boolean {
  const normalized = rule.toLowerCase();
  return (
    /\b(allowed|blocked|restricted|enabled|disabled|remain allowed|remain blocked)\b/.test(normalized) &&
    !containsAny(normalized, MATERIAL_IMPACT_TERMS)
  );
}

function requiresModelReviewDespiteNotABug(rule: string, findingText: string): boolean {
  const normalizedRule = rule.toLowerCase();
  const findingClaimsMaterialImpact = containsAny(findingText, MATERIAL_IMPACT_TERMS);
  if (!findingClaimsMaterialImpact) return false;

  if (describesAllowedTransitionOnly(normalizedRule)) return true;
  if (hasRuleExceptionClause(normalizedRule) && containsAny(normalizedRule, DESIGN_ONLY_TERMS)) {
    return true;
  }
  return false;
}

/**
 * Check a finding against a prose notABug corpus. Returns the matching rule
 * text or null. Zero-cost pre-filter — skips the LLM call entirely for
 * findings that match curated "by design" patterns.
 */
export function matchesNotABug(
  finding: FindingV2,
  notABugRules: string[],
): string | null {
  if (notABugRules.length === 0) return null;
  const exploitScenario = Array.isArray(finding.exploitScenario)
    ? finding.exploitScenario.join(' ')
    : typeof finding.exploitScenario === 'string'
      ? finding.exploitScenario
      : '';

  const findingText = [
    finding.type,
    finding.description,
    finding.brokenAssumption ?? '',
    exploitScenario,
  ].join(' ').toLowerCase();

  // Pick the BEST-scoring matching rule, not the first. The match set (and thus
  // the suppression rate) is unchanged — but returning the first match let a
  // loosely-related rule shadow a precise, source-cited one (the GraphTokenLock
  // critical was attributed to an unrelated RecurringCollector rule). Specificity
  // order: more literal-phrase hits first, then higher token overlap.
  let best: { rule: string; phraseHits: number; overlap: number } | null = null;
  for (const rule of notABugRules) {
    if (requiresModelReviewDespiteNotABug(rule, findingText)) {
      continue;
    }

    const directPhraseHits = phraseHits(rule, findingText);
    const overlap = tokenOverlapScore(rule, findingText);
    const matches = directPhraseHits >= 1 || (overlap.overlap >= 4 && overlap.ratio >= 0.45);
    if (!matches) continue;

    if (
      best === null ||
      directPhraseHits > best.phraseHits ||
      (directPhraseHits === best.phraseHits && overlap.overlap > best.overlap)
    ) {
      best = { rule, phraseHits: directPhraseHits, overlap: overlap.overlap };
    }
  }

  return best?.rule ?? null;
}

/**
 * Decide whether a matched rule + low/info severity finding can be auto-
 * disproved. Takes pre-computed deployment-check text instead of the full
 * finding so this module stays decoupled from falsifier-only helpers.
 */
export function canAutoDisproveNotABug(
  severity: Severity,
  deploymentCheckText: string,
  matchedRule: string,
): boolean {
  if (severity !== 'low' && severity !== 'info') return false;
  const text = normalize(deploymentCheckText);
  const rule = normalize(matchedRule);
  return rule.length > 0 && text.includes(rule) && !containsAny(text, MATERIAL_IMPACT_TERMS);
}

// ─── Historical-exploit-class matcher ───────────────────────────────────────

/**
 * Tokenize text for bigram extraction. Preserves identifier-token boundaries
 * while stripping low-signal stopwords. Camel/snake case identifiers in the
 * source-cited claim (e.g. `bridgeAsset`, `_setProxiedTokensManagerFromProxy`)
 * are kept as single tokens so they can act as ANCHORS — see anchorIntersect.
 */
function tokenizeForClassMatch(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/0x[a-f0-9]{8,}/g, ' address ')
    .split(/[^a-z0-9_]+/u)
    .filter((t) => t.length >= 3 && !NOT_A_BUG_STOPWORDS.has(t));
}

/**
 * Extract bigrams (adjacent token pairs). Bigrams are MUCH more specific than
 * single tokens for matching: "proxy admin" is 1 bigram, but the words "proxy"
 * and "admin" appear separately in dozens of unrelated classes. A shared
 * bigram is real semantic signal; a shared single token often is not.
 */
function bigrams(tokens: string[]): Set<string> {
  const out = new Set<string>();
  for (let i = 0; i < tokens.length - 1; i++) {
    out.add(`${tokens[i]} ${tokens[i + 1]}`);
  }
  return out;
}

/**
 * Extract "anchor" identifiers — CamelCase / underscore-prefixed function and
 * contract names that are unlikely to recur in unrelated audit classes. If
 * the candidate's claim names `AgglayerBridge.initialize` and a matched class
 * also names `AgglayerBridge.initialize`, that's nearly certain to be the
 * same bug class. Conversely, if neither shares any anchor, even high token
 * overlap is likely incidental keyword bleed.
 */
function anchorTokens(text: string): Set<string> {
  const out = new Set<string>();
  // CamelCase identifiers (≥ 2 capital letters, length ≥ 4)
  const camelRe = /\b([A-Z][a-zA-Z0-9]*[A-Z][a-zA-Z0-9]+)\b/g;
  let m: RegExpExecArray | null;
  while ((m = camelRe.exec(text)) !== null) {
    out.add(m[1].toLowerCase());
  }
  // Underscore-prefixed identifiers (Solidity convention for internal funcs)
  const underRe = /\b(_[a-zA-Z][a-zA-Z0-9_]{3,})\b/g;
  while ((m = underRe.exec(text)) !== null) {
    out.add(m[1].toLowerCase());
  }
  return out;
}

/**
 * Document-frequency table over the historical-class corpus. Used to compute
 * IDF on shared tokens between candidate and a class: a token appearing in 1
 * of 29 classes carries ~3.4 nats; a token in all 29 carries 0. The matcher
 * sums IDF over shared bigrams, NOT raw single-token overlap counts — this
 * is what makes "proxy admin upgrade" weigh less than "AgglayerBridge
 * proxiedTokensManager".
 */
function buildBigramDocumentFrequency(classes: string[]): Map<string, number> {
  const df = new Map<string, number>();
  for (const cls of classes) {
    const bgs = bigrams(tokenizeForClassMatch(cls));
    for (const bg of bgs) {
      df.set(bg, (df.get(bg) ?? 0) + 1);
    }
  }
  return df;
}

/**
 * Match a finding against the protocol profile's `historicalExploitClasses`
 * array — short prose strings describing audit findings, post-mortems, and
 * disclosed exploits that already exist in the public record.
 *
 * 2026-06-03 rewrite. The original implementation (single-token Jaccard +
 * phrase hits) over-matched on the Polygon profile — 9 HIGH-severity
 * candidates were wrongly tagged because their claim text shared generic
 * tokens like "bridge", "claim", "proxy", "manager" with audit classes
 * describing DIFFERENT bug mechanisms. The new matcher attacks the
 * over-match at four levels:
 *
 *   1. **Bigrams instead of tokens.** Word-PAIR overlap is much more
 *      specific than single-token overlap. "proxy admin" appears in maybe
 *      20% of classes; "AgglayerBridge proxiedTokensManager" appears in
 *      maybe one.
 *   2. **TF-IDF weighting.** Bigrams that appear in many classes (low
 *      discriminative power) get low weight. Score is the SUM of IDF
 *      across shared bigrams, not a raw count.
 *   3. **Anchor cross-check.** CamelCase identifiers and underscore-prefixed
 *      internal-function names extracted from the candidate must appear in
 *      the matched class for the match to count. No anchor match → reject
 *      even at high IDF (likely incidental keyword bleed).
 *   4. **Disambiguation.** If the second-best class scores within 20% of
 *      the best, the match is ambiguous (the candidate matches multiple
 *      classes similarly) and we refuse to tag.
 *
 * Caller (coordinator audit-rediscovery tagger, falsifier audit-rediscovery
 * gate) FORCES triage on any returned match — re-discoveries of publicly-
 * disclosed bugs never become "confirmed" findings.
 *
 * Protocol-agnostic. Operates only on the candidate's claim text and the
 * profile's class strings.
 *
 * Backward-compatible return shape: callers that previously read
 * `phraseHits` / `overlapRatio` / `overlapCount` still get those fields,
 * now derived from the bigram path (phraseHits = unique anchor matches,
 * overlapCount = shared bigram count, overlapRatio = bigram-overlap ratio).
 */
export function matchesHistoricalExploitClass(
  finding: {
    type?: string;
    description?: string;
    brokenAssumption?: string;
    exploitScenario?: string | string[];
    references?: string[];
    reasoning?: { evidence_against: string[] };
  },
  classes: string[],
): { class: string; phraseHits: number; overlapRatio: number; overlapCount: number } | null {
  if (!Array.isArray(classes) || classes.length === 0) return null;

  const exploitScenario = Array.isArray(finding.exploitScenario)
    ? finding.exploitScenario.join(' ')
    : typeof finding.exploitScenario === 'string'
      ? finding.exploitScenario
      : '';
  const candidateText = [
    finding.type ?? '',
    finding.description ?? '',
    finding.brokenAssumption ?? '',
    exploitScenario,
    ...(finding.references ?? []),
    ...(finding.reasoning?.evidence_against ?? []),
  ].join(' ');
  if (candidateText.trim().length === 0) return null;

  const candidateTokens = tokenizeForClassMatch(candidateText);
  const candidateBigrams = bigrams(candidateTokens);
  const candidateAnchors = anchorTokens(candidateText);

  // Skip when the candidate is too short to produce a meaningful match.
  // 4 bigrams ≈ 5-6 content tokens minimum. Below that, even a perfect
  // overlap is too thin to call.
  if (candidateBigrams.size < 4) return null;

  const dfBigrams = buildBigramDocumentFrequency(classes);
  const totalClasses = classes.length;

  type Scored = {
    class: string;
    sharedBigrams: number;
    idfSum: number;
    anchorOverlap: number;
    bigramRatio: number;
  };
  const scored: Scored[] = [];

  for (const entry of classes) {
    if (typeof entry !== 'string' || entry.trim().length === 0) continue;

    const classTokens = tokenizeForClassMatch(entry);
    const classBigrams = bigrams(classTokens);
    const classAnchors = anchorTokens(entry);

    let sharedBigrams = 0;
    let idfSum = 0;
    for (const bg of candidateBigrams) {
      if (!classBigrams.has(bg)) continue;
      sharedBigrams++;
      const df = dfBigrams.get(bg) ?? totalClasses;
      // IDF in nats; cap at log(totalClasses) for stability.
      idfSum += Math.log(Math.max(1.001, totalClasses / df));
    }

    let anchorOverlap = 0;
    for (const a of candidateAnchors) {
      if (classAnchors.has(a)) anchorOverlap++;
    }

    const bigramRatio =
      Math.min(candidateBigrams.size, classBigrams.size) > 0
        ? sharedBigrams / Math.min(candidateBigrams.size, classBigrams.size)
        : 0;

    if (sharedBigrams === 0) continue;
    scored.push({ class: entry, sharedBigrams, idfSum, anchorOverlap, bigramRatio });
  }

  if (scored.length === 0) return null;

  scored.sort((a, b) => b.idfSum - a.idfSum || b.sharedBigrams - a.sharedBigrams);
  const best = scored[0];

  // Hard thresholds, tuned to scale with corpus size.
  //
  //   - sharedBigrams >= 2 : need at least two shared word-pairs. One
  //     bigram could be coincidence; two bigrams that survive the IDF
  //     gate below is meaningful.
  //   - idfSum >= max(1.5, log(N) * 1.5) where N = corpus size.
  //     Rationale: in a 3-class test corpus, 2 specific bigrams each
  //     carry log(3) ≈ 1.10 IDF, summing to ~2.2 — passes a 1.66 floor.
  //     In a 29-class polygon corpus, 2 moderately-generic bigrams
  //     (appearing in ~5 of 29 classes) each carry log(29/5) ≈ 1.76,
  //     summing to ~3.52 — fails the 5.06 floor. The 1.5× multiplier on
  //     log(N) tightens as the corpus diversifies, which is exactly
  //     where over-match becomes a problem (more classes → more
  //     surface-vocabulary collisions).
  //   - anchorOverlap >= 1 (when candidate emits any anchors): the
  //     candidate's named identifiers must appear in the matched class.
  //     If candidate cites `_setProxiedTokensManagerFromProxy` but the
  //     matched class doesn't name it, the apparent token overlap is
  //     just shared protocol vocabulary, not the same bug. UNLESS the
  //     candidate emits no anchors at all (very generic text); then we
  //     fall through to idfSum-only — the score must clear the IDF
  //     gate by itself.
  const MIN_BIGRAMS = 2;
  const MIN_IDF = Math.max(1.5, Math.log(Math.max(2, totalClasses)) * 1.5);
  const REQUIRES_ANCHOR = candidateAnchors.size > 0;

  if (best.sharedBigrams < MIN_BIGRAMS) return null;
  if (best.idfSum < MIN_IDF) return null;
  if (REQUIRES_ANCHOR && best.anchorOverlap === 0) return null;

  // Disambiguation: if the second-best class scores within 20% of the
  // best, the match is ambiguous — the candidate's text matches multiple
  // classes similarly, which means the matcher is responding to shared
  // protocol-vocabulary rather than a specific bug class. Don't tag.
  const second = scored[1];
  if (second && (best.idfSum - second.idfSum) / best.idfSum < 0.20) {
    return null;
  }

  return {
    class: best.class,
    phraseHits: best.anchorOverlap,
    overlapRatio: best.bigramRatio,
    overlapCount: best.sharedBigrams,
  };
}

function normalize(value: string | undefined): string {
  return (value ?? '').toLowerCase().replace(/\s+/g, ' ').trim();
}

// ─── Typed matcher (structural) ─────────────────────────────────────────────

const SCORE_WEIGHTS = {
  protocol: 0.30,
  file: 0.30,
  attackClass: 0.20,
  function: 0.20,
  keywords: 0.30,
  keywordsPerHit: 0.10,
  severityCap: 0.05,
} as const;

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const KEYWORD_STOPWORDS = new Set([
  'the', 'a', 'an', 'and', 'or', 'but', 'if', 'then', 'else', 'with', 'without',
  'is', 'are', 'was', 'were', 'be', 'been', 'being', 'has', 'have', 'had',
  'do', 'does', 'did', 'can', 'could', 'should', 'would', 'may', 'might',
  'must', 'shall', 'will', 'this', 'that', 'these', 'those', 'it', 'its',
  'for', 'from', 'to', 'in', 'on', 'of', 'by', 'as', 'at', 'into', 'onto',
  'after', 'before', 'because', 'about', 'over', 'under', 'through',
]);

/**
 * Compile a glob-style file pattern to a RegExp. Supports `*` (any non-slash
 * run), `**` (any character span across slashes), and `**\/` (zero or more
 * path segments — so `**\/Foo.sol` matches both `Foo.sol` and `a/b/Foo.sol`).
 * Patterns starting with `^` are passed through as raw regex.
 */
function compileFilePattern(pattern: string): RegExp {
  if (pattern.startsWith('^')) return new RegExp(pattern);
  const escaped = pattern
    .replace(/[.+?{}()|[\]\\]/g, (m) => '\\' + m)
    .replace(/\*\*\//g, '__DOUBLESTARSLASH__')
    .replace(/\*\*/g, '__DOUBLESTAR__')
    .replace(/\*/g, '[^/]*')
    .replace(/__DOUBLESTARSLASH__/g, '(?:.*/)?')
    .replace(/__DOUBLESTAR__/g, '.*');
  return new RegExp(`^${escaped}$`);
}

function matchesFile(file: string, patterns: string[]): boolean {
  if (patterns.length === 0) return true;
  return patterns.some((p) => compileFilePattern(p).test(file));
}

function matchesProtocol(protocolId: string, protocols: string[]): boolean {
  if (protocols.length === 0) return true;
  return protocols.includes(protocolId);
}

/**
 * Substring match on `finding.type`. The candidate's type is freeform
 * (hunter LLM output), e.g. `unprotected-reinitializer`, `share-accounting-
 * inflation`, `function-selector-collision`. Rules list SHORT substrings
 * that the freeform type is expected to contain (`reinit`, `inflation`,
 * `selector`). One-way substring match: rule class ⊂ finding type.
 */
function matchesAttackClass(type: string, classes: string[]): boolean {
  if (classes.length === 0) return true;
  const t = (type ?? '').toLowerCase();
  return classes.some((c) => t.includes(c.toLowerCase()));
}

function matchesFunction(fn: string | undefined, patterns: string[]): boolean {
  if (patterns.length === 0) return true;
  if (!fn) return false;
  return patterns.some((p) => new RegExp(p, 'i').test(fn));
}

function matchesSeverityCap(severity: Severity, cap: Severity | undefined): boolean {
  if (!cap) return true;
  return SEVERITY_ORDER[severity] <= SEVERITY_ORDER[cap];
}

function tokenizeForKeywords(text: string): Set<string> {
  return new Set(
    text
      .toLowerCase()
      .split(/[^a-z0-9_]+/u)
      .map((t) => t.trim())
      .filter((t) => t.length >= 3 && !KEYWORD_STOPWORDS.has(t)),
  );
}

function candidateText(finding: FindingV2): string {
  const parts: string[] = [
    finding.type ?? '',
    finding.description ?? '',
    finding.brokenAssumption ?? '',
    finding.codeSnippet ?? '',
  ];
  if (Array.isArray(finding.exploitScenario)) parts.push(...finding.exploitScenario);
  else if (typeof finding.exploitScenario === 'string') parts.push(finding.exploitScenario);
  if (Array.isArray(finding.prerequisites)) parts.push(...finding.prerequisites);
  else if (typeof finding.prerequisites === 'string') parts.push(finding.prerequisites);
  if (finding.recommendation) parts.push(finding.recommendation);
  return parts.filter(Boolean).join(' ');
}

function countKeywordHits(text: string, keywords: string[]): {
  hits: number;
  matched: string[];
} {
  if (keywords.length === 0) return { hits: 0, matched: [] };
  const tokens = tokenizeForKeywords(text);
  const lower = text.toLowerCase();
  const matched: string[] = [];
  for (const keyword of keywords) {
    const k = keyword.toLowerCase();
    // Direct single-token hit.
    if (tokens.has(k)) {
      matched.push(keyword);
      continue;
    }
    // Naive plural / singular fold so a rule listing `exception` matches a
    // candidate saying `exceptions` and vice versa. Limited to the trailing-
    // `s` case to avoid English-morphology overreach.
    if (k.endsWith('s') && tokens.has(k.slice(0, -1))) {
      matched.push(keyword);
      continue;
    }
    if (!k.endsWith('s') && tokens.has(k + 's')) {
      matched.push(keyword);
      continue;
    }
    // Multi-token keywords: either space-separated phrase ("fee on transfer")
    // OR hyphenated/compound form ("fee-on-transfer") — both check as
    // substring against the normalized text. Without the hyphen branch,
    // hyphenated keywords are silently inert because the single-token check
    // tokenizes on `-` and the multi-word check requires a literal space.
    if ((k.includes(' ') || k.includes('-')) && lower.includes(k)) {
      matched.push(keyword);
    }
  }
  return { hits: matched.length, matched };
}

export interface MatchNotABugContext {
  protocolId: string;
}

/**
 * Score `finding` against typed `rules`. Sorted descending by score; only
 * matches with `score >= minScore` (default 0.4) returned. A rule is omitted
 * entirely if any non-empty `appliesTo` constraint hard-fails (protocol/file/
 * attackClass/function/severityCap/keywords-with-minHits).
 */
/**
 * Compute the theoretical max score a rule can ever achieve given its
 * `appliesTo` shape — useful for catching silently-inert rules at load
 * time. A rule whose max < the active-match threshold will NEVER fire
 * regardless of input.
 */
export function maxPossibleRuleScore(rule: NotABugRule): number {
  const a = rule.appliesTo ?? {};
  let max = 0;
  if ((a.protocols ?? []).length > 0) max += SCORE_WEIGHTS.protocol;
  if ((a.filePatterns ?? []).length > 0) max += SCORE_WEIGHTS.file;
  if ((a.attackClasses ?? []).length > 0) max += SCORE_WEIGHTS.attackClass;
  if ((a.functionPatterns ?? []).length > 0) max += SCORE_WEIGHTS.function;
  if (a.severityCap) max += SCORE_WEIGHTS.severityCap;
  const keywords = a.descriptionKeywords ?? [];
  if (keywords.length > 0) {
    // Max keyword contribution: min(cap, keywords-listed × per-hit weight)
    max += Math.min(
      SCORE_WEIGHTS.keywords,
      keywords.length * SCORE_WEIGHTS.keywordsPerHit,
    );
  }
  return max;
}

// Module-level dedup so we warn at most once per unique rule id across the
// process lifetime — avoids log spam when matchNotABugRules is called per
// hunter per audit.
const warnedRuleIds = new Set<string>();

/**
 * Emit a console.warn the first time we see a rule whose
 * `maxPossibleRuleScore` is below the active-match threshold. These rules
 * are silently inert: the matcher will never return a score high enough
 * for `pickActiveMatch` to select them, so they ship as dead weight.
 *
 * Threshold defaults to 0.6 (the typical falsifier call site). Pass an
 * override to validate against a different threshold.
 */
export function validateNotABugRulesAtLoad(
  rules: NotABugRule[],
  options?: { activeThreshold?: number; logger?: (msg: string) => void },
): { warnedCount: number } {
  const threshold = options?.activeThreshold ?? 0.6;
  const log = options?.logger ?? ((msg: string) => console.warn(msg));
  let warnedCount = 0;
  for (const rule of rules) {
    if (warnedRuleIds.has(rule.id)) continue;
    const max = maxPossibleRuleScore(rule);
    if (max < threshold) {
      warnedRuleIds.add(rule.id);
      warnedCount++;
      log(
        `[notabug-matcher] DEAD RULE: '${rule.id}' has max-possible score=${max.toFixed(2)} < active threshold ${threshold.toFixed(2)}. ` +
        `Will never fire. Add filePatterns / protocols / attackClasses / functionPatterns to lift the score.`,
      );
    }
  }
  return { warnedCount };
}

export function matchNotABugRules(
  finding: FindingV2,
  rules: NotABugRule[],
  ctx: MatchNotABugContext,
  options?: { minScore?: number; now?: Date; validateAtLoad?: boolean; activeThreshold?: number },
): NotABugRuleMatch[] {
  const minScore = options?.minScore ?? 0.4;
  const now = options?.now ?? new Date();
  const results: NotABugRuleMatch[] = [];

  // Surface dead rules at first use (deduped via module-level warnedRuleIds).
  // Skip for callers that explicitly opt out (e.g. unit tests that want
  // deterministic stderr).
  if (options?.validateAtLoad !== false) {
    validateNotABugRulesAtLoad(rules, {
      activeThreshold: options?.activeThreshold ?? 0.6,
    });
  }

  for (const rule of rules) {
    if (rule.obsoletedAt && new Date(rule.obsoletedAt) <= now) continue;
    const match = scoreRule(finding, rule, ctx);
    if (match && match.score >= minScore) results.push(match);
  }

  results.sort((a, b) => b.score - a.score);
  return results;
}

function scoreRule(
  finding: FindingV2,
  rule: NotABugRule,
  ctx: MatchNotABugContext,
): NotABugRuleMatch | null {
  const applies: NotABugRuleAppliesTo = rule.appliesTo ?? {};
  const matchedFields: NotABugRuleMatch['matchedFields'] = [];
  let score = 0;

  const protocols = applies.protocols ?? [];
  if (protocols.length > 0) {
    if (!matchesProtocol(ctx.protocolId, protocols)) return null;
    score += SCORE_WEIGHTS.protocol;
    matchedFields.push('protocol');
  }

  const filePatterns = applies.filePatterns ?? [];
  if (filePatterns.length > 0) {
    if (!matchesFile(finding.file, filePatterns)) return null;
    score += SCORE_WEIGHTS.file;
    matchedFields.push('file');
  }

  const attackClasses = applies.attackClasses ?? [];
  if (attackClasses.length > 0) {
    if (!matchesAttackClass(finding.type ?? '', attackClasses)) return null;
    score += SCORE_WEIGHTS.attackClass;
    matchedFields.push('attackClass');
  }

  const functionPatterns = applies.functionPatterns ?? [];
  if (functionPatterns.length > 0) {
    if (!matchesFunction(finding.function, functionPatterns)) return null;
    score += SCORE_WEIGHTS.function;
    matchedFields.push('function');
  }

  if (applies.severityCap) {
    if (!matchesSeverityCap(finding.severity, applies.severityCap)) return null;
    score += SCORE_WEIGHTS.severityCap;
    matchedFields.push('severityCap');
  }

  const keywords = applies.descriptionKeywords ?? [];
  let matchedKeywords: string[] = [];
  if (keywords.length > 0) {
    const text = candidateText(finding);
    const { hits, matched } = countKeywordHits(text, keywords);
    const minHits = applies.minKeywordHits ?? 2;
    if (hits < minHits) return null;
    score += Math.min(SCORE_WEIGHTS.keywords, hits * SCORE_WEIGHTS.keywordsPerHit);
    matchedKeywords = matched;
    matchedFields.push('keywords');
  }

  return {
    rule,
    score,
    matchedFields,
    matchedKeywords,
  };
}

/**
 * Pick the highest-scoring rule that meets the requested confidence
 * threshold. Input is expected to be pre-sorted by descending score
 * (`matchNotABugRules` does this). Returns null if no rule clears the bar.
 */
export function pickActiveMatch(
  matches: NotABugRuleMatch[],
  minConfidence: NotABugConfidence = 'medium',
): NotABugRuleMatch | null {
  const confidenceOrder: Record<NotABugConfidence, number> = { low: 0, medium: 1, high: 2 };
  const threshold = confidenceOrder[minConfidence];
  for (const m of matches) {
    if (confidenceOrder[m.rule.confidence] >= threshold) return m;
  }
  return null;
}

// Exported for tests.
export const __test = {
  // prose
  tokenizeForNotABug,
  phraseHits,
  tokenOverlapScore,
  requiresModelReviewDespiteNotABug,
  // typed
  compileFilePattern,
  matchesFile,
  matchesAttackClass,
  countKeywordHits,
  scoreRule,
  warnedRuleIds,
};
