/**
 * precision-probe — run a structural detector against a real codebase and print its leads.
 *
 * This is the validation harness the recent-hack detectors depend on (see
 * docs/blockers-recent-hack-classes.md). It replaces the throwaway probes used during
 * development so results are REPRODUCIBLE on resume.
 *
 * Usage:
 *   npx tsx scripts/precision-probe.ts guard-asymmetry   <repoPath>
 *   npx tsx scripts/precision-probe.ts liability-omission <repoPath>
 *   npx tsx scripts/precision-probe.ts approval-drain     <foundryRootPath> [--globs 'src/**\/*.sol']
 *
 * - guard-asymmetry / liability-omission use the RELATIONAL graph (regex extractor, no Slither).
 *   `repoPath` is any directory of .sol files.
 * - approval-drain uses the SLOT graph (needs Slither installed). `repoPath` must be a foundry/
 *   hardhat project ROOT (has foundry.toml). `--globs` defaults to 'src/**\/*.sol'.
 *
 * Expected baselines (audited Polymarket, 2026-06-08):
 *   guard-asymmetry   polymarket-v2-deployed/src           -> 0 leads (clean precision)
 *   liability-omission polymarket-v2-deployed/src           -> 0 leads (non-vault; not a real test)
 *   approval-drain    polymarket-v2-deployed                -> 9 leads (BLOCKED: A1+A2, see doc)
 */

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

function walkSol(dir: string, acc: string[] = []): string[] {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    const s = statSync(p);
    if (s.isDirectory()) {
      if (/node_modules|\.git|\/test|^test$|lib|out|cache|mocks?/i.test(e)) continue;
      walkSol(p, acc);
    } else if (p.endsWith('.sol') && !/\.t\.sol$|Test|Mock/.test(p)) {
      acc.push(p);
    }
  }
  return acc;
}

async function relationalDetector(detector: 'guard-asymmetry' | 'liability-omission', root: string): Promise<void> {
  const { extractRepoGraph } = await import('../src/context/relational-extract.js');
  const files = walkSol(root).map((p) => ({ path: p.replace(`${root}/`, ''), content: readFileSync(p, 'utf8') }));
  const graph = await extractRepoGraph(files, {} as never);
  const fns = [...graph.nodes.values()].filter((n) => n.kind === 'function').length;
  if (detector === 'guard-asymmetry') {
    const { findGuardAsymmetries } = await import('../src/static-analysis/guard-asymmetry.js');
    const leads = findGuardAsymmetries(graph, { minScore: 0.5 });
    console.log(`[guard-asymmetry] files=${files.length} fns=${fns} | LEADS=${leads.length}`);
    for (const l of leads.slice(0, 25)) {
      console.log(`  [${l.score.toFixed(2)}] ${l.sinkKind} "${l.sinkName}": weak=${l.weak.name}(${l.weak.visibility}) vs ${l.strong.name} missing=[${l.missingGuards.join(', ')}]`);
    }
  } else {
    const { findLiabilityOmissions } = await import('../src/static-analysis/liability-omission.js');
    const leads = findLiabilityOmissions(graph, { minScore: 0.5 });
    console.log(`[liability-omission] files=${files.length} fns=${fns} | LEADS=${leads.length}`);
    for (const l of leads.slice(0, 25)) {
      console.log(`  [${l.score.toFixed(2)}] ${l.valuationFn.name} reads "${l.assetSlot}" omits "${l.liabilitySlot}" (writers=${l.liabilityWriters}, mint=${l.mintFn.name})`);
    }
  }
}

async function approvalDrain(root: string, globs: string[]): Promise<void> {
  const { loadSlotGraph } = await import('../src/static-analysis/slot-graph-loader.js');
  const { findApprovalDrains } = await import('../src/static-analysis/approval-drain.js');
  const res = (await loadSlotGraph({ repoPath: root, scopeGlobs: globs })) as {
    ok: boolean; result?: { artifact: { writes: unknown[]; reads: unknown[]; pairs: unknown[] } }; failure?: { reason?: string; detail?: string };
  };
  if (!res.ok || !res.result) {
    console.log(`[approval-drain] slot-graph FAILED: ${res.failure?.reason ?? '?'} ${(res.failure?.detail ?? '').slice(0, 160)}`);
    return;
  }
  const a = res.result.artifact as never as { writes: Array<Record<string, unknown>>; reads: Array<Record<string, unknown>>; pairs: unknown[] };
  const sites = [...a.writes, ...a.reads];
  const dispAll = sites.filter((s) => s.hasAttackerControlledDispatch).length;
  const dispParam = sites.filter((s) => s.dispatchTargetIsParam).length;
  const leads = findApprovalDrains(res.result.artifact as never, { minScore: 0.5 });
  console.log(`[approval-drain] writes=${a.writes.length} reads=${a.reads.length} pairs=${a.pairs.length} | dispatch-sites=${dispAll} param-dispatch-sites=${dispParam} | LEADS=${leads.length}`);
  for (const l of leads.slice(0, 25)) {
    console.log(`  [${l.score.toFixed(2)}] ${l.contract}.${l.function} (${l.visibility}) slot=${l.slotId} vb=${l.valueBearing}`);
  }
}

async function main(): Promise<void> {
  const [detector, root, ...rest] = process.argv.slice(2);
  if (!detector || !root) {
    console.error('usage: npx tsx scripts/precision-probe.ts <guard-asymmetry|liability-omission|approval-drain> <repoPath> [--globs "src/**/*.sol"]');
    process.exit(2);
  }
  const gi = rest.indexOf('--globs');
  const globs = gi >= 0 && rest[gi + 1] ? [rest[gi + 1]] : ['src/**/*.sol'];
  if (detector === 'guard-asymmetry' || detector === 'liability-omission') await relationalDetector(detector, root);
  else if (detector === 'approval-drain') await approvalDrain(root, globs);
  else { console.error(`unknown detector: ${detector}`); process.exit(2); }
}

void main();
