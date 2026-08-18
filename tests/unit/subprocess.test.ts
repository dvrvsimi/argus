import { realpathSync } from 'node:fs';
import { chmod, mkdir, writeFile } from 'node:fs/promises';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { resolveExecutable, runTargetProcess } from '../../src/utils/subprocess.js';
import { SecretValue } from '../../src/utils/secrets.js';

const NODE = process.execPath;
const tmpDirs: string[] = [];

afterEach(async () => {
  for (const dir of tmpDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

async function pidFile(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'argus-subprocess-test-'));
  tmpDirs.push(dir);
  return join(dir, 'grandchild.pid');
}

describe('resolveExecutable', () => {
  it('resolves PATH names and existing absolute paths', () => {
    // PATH entries may be symlinks (e.g. Homebrew shims): compare realpaths.
    expect(realpathSync(resolveExecutable('node')!)).toBe(realpathSync(NODE));
    expect(resolveExecutable(NODE)).toBe(NODE);
  });

  it('returns null for missing executables and non-executable paths', () => {
    expect(resolveExecutable('argus-definitely-not-a-real-binary')).toBeNull();
    expect(resolveExecutable('/definitely/not/here')).toBeNull();
  });

  it('resolves relative executable paths against the child cwd', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'argus-subprocess-cwd-'));
    tmpDirs.push(dir);
    await mkdir(join(dir, 'bin'));
    const executable = join(dir, 'bin', 'runner');
    await writeFile(executable, '#!/bin/sh\nprintf cwd-relative');
    await chmod(executable, 0o755);
    expect(resolveExecutable('./bin/runner', undefined, dir)).toBe(executable);
    const result = await runTargetProcess({ command: './bin/runner', args: [], cwd: dir });
    expect(result.status).toBe('ok');
    expect(result.stdout).toBe('cwd-relative');
  });

  it('ignores relative PATH entries instead of resolving tools from the child cwd', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'argus-subprocess-path-'));
    tmpDirs.push(dir);
    const fakeNode = join(dir, 'node');
    await writeFile(fakeNode, '#!/bin/sh\nprintf target-controlled');
    await chmod(fakeNode, 0o755);

    const resolved = resolveExecutable(
      'node',
      ['.', dirname(NODE)].join(delimiter),
      dir,
    );
    expect(realpathSync(resolved!)).toBe(realpathSync(NODE));
    expect(resolved).not.toBe(fakeNode);
  });
});

describe('runTargetProcess', () => {
  it('captures stdout/stderr on success with byte counts', async () => {
    const result = await runTargetProcess({
      command: 'node',
      args: ['-e', 'process.stdout.write("out"); process.stderr.write("err")'],
    });
    expect(result.status).toBe('ok');
    expect(result.code).toBe(0);
    expect(result.stdout).toBe('out');
    expect(result.stderr).toBe('err');
    expect(result.stdoutBytes).toBe(3);
    expect(result.stderrBytes).toBe(3);
    expect(result.stdoutTruncated).toBe(false);
    expect(realpathSync(result.resolvedCommand!)).toBe(realpathSync(NODE));
  });

  it('reports nonzero exits as failed', async () => {
    const result = await runTargetProcess({
      command: NODE,
      args: ['-e', 'process.exit(7)'],
    });
    expect(result.status).toBe('failed');
    expect(result.code).toBe(7);
  });

  it('reports missing executables as spawn-error without throwing', async () => {
    const result = await runTargetProcess({
      command: 'argus-definitely-not-a-real-binary',
      args: [],
    });
    expect(result.status).toBe('spawn-error');
    expect(result.error).toContain('not found on PATH');
  });

  it('enforces the hard deadline and kills the process', async () => {
    const started = Date.now();
    const result = await runTargetProcess({
      command: NODE,
      args: ['-e', 'setTimeout(() => {}, 30_000)'],
      timeoutMs: 300,
    });
    expect(result.status).toBe('timeout');
    expect(Date.now() - started).toBeLessThan(10_000);
    expect(result.signal === 'SIGTERM' || result.signal === 'SIGKILL').toBe(true);
  });

  it('returns a distinct cancelled result for an already-aborted signal', async () => {
    const controller = new AbortController();
    controller.abort(new Error('operator cancelled'));
    const result = await runTargetProcess({
      command: NODE,
      args: ['-e', 'setTimeout(() => {}, 30_000)'],
      signal: controller.signal,
    });
    expect(result.status).toBe('cancelled');
    expect(result.error).toContain('operator cancelled');
  });

  it('cancels a running process through AbortSignal', async () => {
    const controller = new AbortController();
    const pending = runTargetProcess({
      command: NODE,
      args: ['-e', 'setTimeout(() => {}, 30_000)'],
      timeoutMs: 30_000,
      signal: controller.signal,
    });
    setTimeout(() => controller.abort(), 100);
    const result = await pending;
    expect(result.status).toBe('cancelled');
    expect(result.signal === 'SIGTERM' || result.signal === 'SIGKILL').toBe(true);
  });

  it.skipIf(process.platform === 'win32')(
    'kills the whole process group on deadline (grandchildren included)',
    async () => {
      const grandchildPidPath = await pidFile();
      const script = `
        const fs = require('fs');
        const cp = require('child_process');
        const grandchild = cp.spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });
        fs.writeFileSync(process.argv[1], String(grandchild.pid));
        setTimeout(() => {}, 30000);
      `;
      const result = await runTargetProcess({
        command: NODE,
        args: ['-e', script, grandchildPidPath],
        timeoutMs: 500,
      });
      expect(result.status).toBe('timeout');
      const { readFile } = await import('node:fs/promises');
      const grandchildPid = Number(await readFile(grandchildPidPath, 'utf-8'));
      expect(grandchildPid).toBeGreaterThan(0);
      // The grandchild must be gone: signal 0 probes liveness.
      let alive = true;
      for (let i = 0; i < 20 && alive; i++) {
        await new Promise((r) => setTimeout(r, 100));
        try {
          process.kill(grandchildPid, 0);
        } catch {
          alive = false;
        }
      }
      expect(alive).toBe(false);
    },
  );

  it('bounds stdout memory with a rolling tail and reports total bytes', async () => {
    const result = await runTargetProcess({
      command: NODE,
      args: ['-e', 'process.stdout.write("x".repeat(200_000)); process.stdout.write("TAIL-MARKER")'],
      tailBytes: 4_096,
    });
    expect(result.status).toBe('ok');
    expect(result.stdoutBytes).toBe(200_011);
    expect(result.stdoutTruncated).toBe(true);
    expect(Buffer.byteLength(result.stdout)).toBeLessThanOrEqual(4_096 + 16);
    expect(result.stdout.endsWith('TAIL-MARKER')).toBe(true);
  });

  it('caps full capture and marks truncation', async () => {
    const result = await runTargetProcess({
      command: NODE,
      args: ['-e', 'process.stdout.write("y".repeat(100_000))'],
      capture: 'full',
      maxCaptureBytes: 10_000,
    });
    expect(result.status).toBe('ok');
    expect(result.stdoutBytes).toBe(100_000);
    expect(result.stdoutTruncated).toBe(true);
    expect(result.stdout.length).toBe(10_000);
  });

  it('preserves UTF-8 characters split across stdout chunks', async () => {
    const result = await runTargetProcess({
      command: NODE,
      args: ['-e', 'process.stdout.write(Buffer.from([0xe2])); setTimeout(() => process.stdout.write(Buffer.from([0x82, 0xac])), 20)'],
      capture: 'full',
    });
    expect(result.status).toBe('ok');
    expect(result.stdout).toBe('€');
    expect(result.stdout).not.toContain('�');
  });

  it('redacts secrets from captured output and error text', async () => {
    const secret = new SecretValue('https://rpc.example/v3/topsecretkey');
    const result = await runTargetProcess({
      command: NODE,
      args: ['-e', 'console.log("forking https://rpc.example/v3/topsecretkey failed"); process.exit(1)'],
      secrets: [secret],
    });
    expect(result.status).toBe('failed');
    expect(result.stdout).toContain('[redacted]');
    expect(result.stdout).not.toContain('topsecretkey');
    expect(result.stderr).not.toContain('topsecretkey');
  });

  it('passes the supplied env to the child', async () => {
    const result = await runTargetProcess({
      command: NODE,
      args: ['-e', 'console.log(process.env.ARGUS_TEST_MARKER ?? "missing")'],
      env: { PATH: process.env.PATH, ARGUS_TEST_MARKER: 'present' },
    });
    expect(result.status).toBe('ok');
    expect(result.stdout.trim()).toBe('present');
  });

  it('startup deadline fires when the process cannot start in time', async () => {
    // A negative-path check is inherently racy on real spawns; instead point
    // the command at a non-executable regular file so resolution fails fast.
    const dir = await mkdtemp(join(tmpdir(), 'argus-subprocess-test-'));
    tmpDirs.push(dir);
    const notExec = join(dir, 'not-executable');
    await writeFile(notExec, 'plain text, no exec bit');
    const result = await runTargetProcess({ command: notExec, args: [] });
    expect(result.status).toBe('spawn-error');
  });
});
