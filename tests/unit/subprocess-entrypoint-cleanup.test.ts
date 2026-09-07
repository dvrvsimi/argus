import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, expect, it } from 'vitest';

import { runTargetProcess, type TargetProcessResult } from '../../src/utils/subprocess.js';

// Only synthetic processes and newly created roots are owned by this fixture.
const disposableRoots: string[] = [];
afterEach(async () => {
  for (const root of disposableRoots.splice(0)) {
    for (const name of ['descendant', 'leader', 'worker']) {
      const pid = Number(await readFile(join(root, `${name}.pid`), 'utf8').catch(() => ''));
      if (Number.isSafeInteger(pid) && pid > 1) {
        try { process.kill(pid, 'SIGKILL'); } catch { /* exact test process already exited */ }
      }
    }
    await rm(root, { recursive: true, force: true });
  }
});

it.skipIf(process.platform === 'win32').each(['timeout', 'cancelled'] as const)(
  'awaits same-group cleanup before an immediate entrypoint exit after %s', async (mode) => {
    const root = await mkdtemp(join(tmpdir(), 'argus-subprocess-entrypoint-'));
    disposableRoots.push(root);
    const workerPath = join(root, 'worker.mjs');
    const runnerPath = new URL('../../src/utils/subprocess.ts', import.meta.url).href;
    const leader = `
      const { spawn } = require('node:child_process');
      const { writeFileSync } = require('node:fs');
      writeFileSync(${JSON.stringify(join(root, 'leader.pid'))}, String(process.pid));
      const descendant = spawn(process.execPath, ['-e', "process.on('SIGTERM', () => {}); process.stdout.write('ready'); setInterval(() => {}, 1000);"], { stdio: ['ignore', 'pipe', 'ignore'] });
      writeFileSync(${JSON.stringify(join(root, 'descendant.pid'))}, String(descendant.pid));
      descendant.stdout.once('data', () => {
        process.stdout.write('synthetic-ready');
        process.stderr.write('synthetic-error');
        writeFileSync(${JSON.stringify(join(root, 'descendant.ready'))}, 'ready');
      });
      setInterval(() => {}, 1000);
    `;
    await writeFile(workerPath, `
      import { readFile, writeFile } from 'node:fs/promises';
      import { runTargetProcess } from ${JSON.stringify(runnerPath)};
      await writeFile(${JSON.stringify(join(root, 'worker.pid'))}, String(process.pid));
      const controller = new AbortController();
      const pending = runTargetProcess({
        command: process.execPath, args: ['-e', ${JSON.stringify(leader)}],
        cwd: ${JSON.stringify(root)}, env: {},
        timeoutMs: ${mode === 'timeout' ? 2000 : 10000}, signal: controller.signal,
        capture: 'full', maxCaptureBytes: 8,
      });
      let cancelledAt;
      if (${JSON.stringify(mode)} === 'cancelled') {
        const readinessDeadline = Date.now() + 5000;
        while (!await readFile(${JSON.stringify(join(root, 'descendant.ready'))}, 'utf8').catch(() => '')) {
          if (Date.now() > readinessDeadline) throw new Error('synthetic-readiness-timeout');
          await new Promise((resolve) => setTimeout(resolve, 10));
        }
        cancelledAt = Date.now();
        controller.abort(new Error('synthetic-cancellation'));
      }
      const result = await pending;
      await writeFile(${JSON.stringify(join(root, 'result.json'))}, JSON.stringify({ result,
        cancellationElapsedMs: cancelledAt === undefined ? null : Date.now() - cancelledAt }));
      // The production research doer also exits immediately after awaiting work.
      process.exit(0);
    `);
    const worker = await runTargetProcess({
      command: process.execPath, args: ['--import', 'tsx', workerPath],
      cwd: fileURLToPath(new URL('../..', import.meta.url)), env: { NODE_NO_WARNINGS: '1' },
      timeoutMs: 15_000, capture: 'full', maxCaptureBytes: 1024,
    });
    expect(worker.status).toBe('ok');
    const { result, cancellationElapsedMs } = JSON.parse(await readFile(join(root, 'result.json'), 'utf8')) as {
      result: TargetProcessResult; cancellationElapsedMs: number | null;
    };
    expect(result.status).toBe(mode);
    expect(result.signal).toBe('SIGTERM');
    expect(result.stdout).toBe('syntheti');
    expect(result.stderr).toBe('syntheti');
    expect(result.stdoutBytes).toBe(Buffer.byteLength('synthetic-ready'));
    expect(result.stderrBytes).toBe(Buffer.byteLength('synthetic-error'));
    expect(result.stdoutTruncated).toBe(true);
    expect(result.stderrTruncated).toBe(true);
    if (mode === 'timeout') expect(result.durationMs).toBeGreaterThanOrEqual(3400);
    else expect(cancellationElapsedMs).toBeGreaterThanOrEqual(1400);
    const descendantPid = Number(await readFile(join(root, 'descendant.pid'), 'utf8'));
    expect(descendantPid).toBeGreaterThan(1);
    await expect.poll(() => {
      try { process.kill(descendantPid, 0); return true; } catch { return false; }
    }, { timeout: 2000 }).toBe(false);
  }, 20_000,
);
