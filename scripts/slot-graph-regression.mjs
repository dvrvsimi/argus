#!/usr/bin/env node
/**
 * Multi-protocol slot-graph regression harness.
 *
 * Runs the slither-based extractor against a fixed set of survey
 * protocols and writes a per-protocol DIGEST to disk:
 *   - artifact stats (slots, writes, reads, pairs, transient, reentrant, callback)
 *   - top-N ranked hypotheses with score breakdowns
 *   - diagnostic bucket counts (silent-walker failures by category)
 *   - toolchain pin (slither + solc versions)
 *
 * Digests are written under `manual-run/slot-graph-regression/<protocol>.json`
 * and the CLI also prints a one-line summary per protocol. Diffing
 * against a previous commit's digests surfaces regressions the unit
 * tests can't catch (e.g. a slither API drift, a heuristic change that
 * silently downscores Midnight's lossFactor pair, etc.).
 *
 * Discipline:
 *   - Run this BEFORE shipping any extractor or ranker change.
 *   - Eyeball each protocol's "Top 5" — if Midnight's
 *     touchMarket→withdraw pair drops out of the top, something broke.
 *   - The diagnostic-bucket section catches silent walker failures the
 *     bucketed `_diag_warn` system now surfaces.
 *
 * Usage:
 *   node scripts/slot-graph-regression.mjs              # all protocols
 *   node scripts/slot-graph-regression.mjs Midnight     # one protocol by name
 *   node scripts/slot-graph-regression.mjs --json       # machine-readable
 *   node scripts/slot-graph-regression.mjs --no-write   # don't write digests
 */

import { readdirSync, statSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..');
const DIGEST_DIR = resolve(REPO_ROOT, 'manual-run', 'slot-graph-regression');

const { loadSlotGraph } = await import(
  resolve(REPO_ROOT, 'dist/src/static-analysis/slot-graph-loader.js')
);
const { rankPairs } = await import(
  resolve(REPO_ROOT, 'dist/src/static-analysis/slot-graph-ranker.js')
);

// Protocols + the subdirectory holding their Solidity sources. Edit
// when adding new survey targets — keep at least 4 representative
// shapes so the harness catches regressions affecting any one family.
const PROTOCOLS = [
  {
    name: 'Midnight',
    path: resolve(REPO_ROOT, 'test/vulnerable-repos/Morpho Midnight'),
    srcDirs: ['src'],
  },
  {
    name: 'Hyperbridge',
    path: resolve(REPO_ROOT, 'test/vulnerable-repos/hyperbridge/evm'),
    srcDirs: ['src'],
  },
  {
    name: 'PolygonAggLayer',
    path: resolve(REPO_ROOT, 'test/vulnerable-repos/foundry-polygon-b7380017b344d329'),
    srcDirs: ['src'],
  },
  {
    name: 'Lombard',
    path: resolve(REPO_ROOT, 'test/vulnerable-repos/lombard-evm'),
    srcDirs: ['contracts'],
  },
];

// ── CLI flag parsing ──────────────────────────────────────────────────
const args = process.argv.slice(2);
const wantJson = args.includes('--json');
const noWrite = args.includes('--no-write');
const onlyNames = args.filter((a) => !a.startsWith('--'));

// ── Walk a directory tree skipping noise (node_modules, lib, etc.) ────
function walkSol(dir, repoRoot, out = []) {
  let entries;
  try { entries = readdirSync(dir); } catch { return out; }
  for (const e of entries) {
    if (
      e.startsWith('.') ||
      ['node_modules', 'lib', 'test', 'tests', 'out', 'forge-cache', 'cache'].includes(e)
    ) continue;
    const full = resolve(dir, e);
    let st;
    try { st = statSync(full); } catch { continue; }
    if (st.isDirectory()) walkSol(full, repoRoot, out);
    else if (e.endsWith('.sol')) out.push(full.slice(repoRoot.length + 1));
  }
  return out;
}

function bucketDiagnostics(diagnostics) {
  const buckets = {};
  for (const d of diagnostics) {
    const m = (d.message || '').match(/^\[([^\]]+)\]/);
    const key = m ? m[1] : '(unbucketed)';
    if (!buckets[key]) {
      buckets[key] = { level: d.level, count: 0, sample: d.message };
    }
    buckets[key].count++;
  }
  return buckets;
}

function digestOf(name, artifact, ranked, elapsed) {
  const transientSlots = artifact.slots.filter((s) => s.isTransient).length;
  return {
    protocol: name,
    elapsed_ms: elapsed,
    schema: artifact.schemaVersion,
    slither: artifact.slitherVersion,
    counts: {
      slots: artifact.slots.length,
      transient_slots: transientSlots,
      writes: artifact.writes.length,
      reads: artifact.reads.length,
      pairs: artifact.pairs.length,
      reentrant_pairs: artifact.pairs.filter((p) => p.reentrant).length,
      callback_pairs: artifact.pairs.filter((p) => p.viaCallback).length,
      transient_pairs: artifact.pairs.filter((p) => p.slotIsTransient).length,
    },
    site_flags: {
      attacker_dispatch_writes: artifact.writes.filter((w) => w.hasAttackerControlledDispatch).length,
      attacker_dispatch_reads: artifact.reads.filter((r) => r.hasAttackerControlledDispatch).length,
      privileged_writes: artifact.writes.filter((w) => w.isPrivileged).length,
      privileged_reads: artifact.reads.filter((r) => r.isPrivileged).length,
      assembly_writes: artifact.writes.filter((w) => w.viaAssembly).length,
      delegatecall_writes: artifact.writes.filter((w) => w.viaDelegatecall).length,
    },
    diagnostics: bucketDiagnostics(artifact.diagnostics),
    top_hypotheses: ranked.slice(0, 10).map((h) => ({
      score: h.score,
      slot: h.pair.slotId,
      write: `${h.pair.write.contract}.${h.pair.write.function}@${h.pair.write.file}:${h.pair.write.line}`,
      read: `${h.pair.read.contract}.${h.pair.read.function}@${h.pair.read.file}:${h.pair.read.line}`,
      flags: [
        h.pair.reentrant ? 'reentrant' : null,
        h.pair.viaCallback ? 'callback' : null,
        h.pair.slotIsTransient ? 'transient' : null,
      ].filter(Boolean),
      rules: h.scoreBreakdown.map((c) => ({ rule: c.rule, delta: c.delta })),
    })),
  };
}

function shortSummary(digest, failureReason) {
  if (failureReason) {
    return `${digest.protocol.padEnd(20)} FAILED (${failureReason})`;
  }
  const c = digest.counts;
  const sf = digest.site_flags;
  return `${digest.protocol.padEnd(20)} ` +
    `slots=${c.slots} (${c.transient_slots}T) ` +
    `pairs=${c.pairs} (${c.reentrant_pairs}R/${c.callback_pairs}C/${c.transient_pairs}T) ` +
    `dispatch=${sf.attacker_dispatch_writes}W/${sf.attacker_dispatch_reads}R ` +
    `priv=${sf.privileged_writes}W ` +
    `time=${digest.elapsed_ms}ms`;
}

function topPreview(digest, n = 5) {
  return digest.top_hypotheses.slice(0, n).map((h) =>
    `  [${h.score}] ${h.slot} | ${h.write} → ${h.read}`,
  );
}

// ── Main ──────────────────────────────────────────────────────────────
const targets = onlyNames.length > 0
  ? PROTOCOLS.filter((p) => onlyNames.includes(p.name))
  : PROTOCOLS;

if (targets.length === 0) {
  console.error(`No matching protocols. Available: ${PROTOCOLS.map((p) => p.name).join(', ')}`);
  process.exit(2);
}

if (!noWrite) mkdirSync(DIGEST_DIR, { recursive: true });

const allDigests = [];
let anyFailed = false;

for (const t of targets) {
  let scopeFiles = [];
  for (const srcDir of t.srcDirs) {
    scopeFiles = scopeFiles.concat(walkSol(resolve(t.path, srcDir), t.path));
  }
  if (!wantJson) {
    console.error(`\n[${t.name}] ${scopeFiles.length} scope files — extracting...`);
  }

  const t0 = Date.now();
  let outcome;
  try {
    outcome = await loadSlotGraph({
      repoPath: t.path,
      scopeFiles,
      forceRefresh: true,
      timeoutMs: 5 * 60 * 1000,
    });
  } catch (e) {
    outcome = { ok: false, failure: { reason: 'crashed', detail: String(e) } };
  }
  const elapsed = Date.now() - t0;

  let digest;
  if (!outcome.ok) {
    anyFailed = true;
    const reason = outcome.failure?.reason ?? 'unknown';
    const detail = (outcome.failure?.detail ?? '').slice(0, 400);
    digest = {
      protocol: t.name,
      elapsed_ms: elapsed,
      failure: { reason, detail },
    };
    if (!wantJson) {
      console.error(shortSummary({ protocol: t.name, elapsed_ms: elapsed }, reason));
      if (detail) console.error('  detail: ' + detail);
    }
  } else {
    const { artifact } = outcome.result;
    const ranked = rankPairs(artifact.pairs, { maxHypotheses: 10 });
    digest = digestOf(t.name, artifact, ranked, elapsed);
    if (!wantJson) {
      console.error(shortSummary(digest));
      for (const line of topPreview(digest, 5)) console.error(line);
      const diag = digest.diagnostics;
      const issueBuckets = Object.entries(diag).filter(
        ([, b]) => b.level === 'warn' || b.level === 'error',
      );
      if (issueBuckets.length > 0) {
        console.error('  diagnostic buckets:');
        for (const [k, b] of issueBuckets) {
          console.error(`    [${b.level}] ${k}: ${b.count}`);
        }
      }
    }
  }

  if (!noWrite) {
    const digestPath = resolve(DIGEST_DIR, `${t.name}.json`);
    writeFileSync(digestPath, JSON.stringify(digest, null, 2) + '\n');
  }
  allDigests.push(digest);
}

if (wantJson) {
  console.log(JSON.stringify(allDigests, null, 2));
} else {
  console.error(
    `\n${targets.length} protocol(s) processed — ` +
    `${anyFailed ? 'SOME FAILED' : 'all OK'}`,
  );
  if (!noWrite) {
    console.error(`Digests written to ${DIGEST_DIR}`);
  }
}

process.exit(anyFailed ? 1 : 0);
