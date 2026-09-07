import { EventEmitter } from 'node:events';
import { PassThrough, Writable } from 'node:stream';
import { mkdtemp, realpath, writeFile, readFile, rm, access } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { CodexRuntime } from '../../src/providers/codex-sandbox.js';

const state = vi.hoisted(() => ({ nextAccount: 'synthetic-account', launches: [] as Array<{ args: string[]; options: any; methods: string[] }> }));
const verifyRuntime = vi.hoisted(() => vi.fn(async () => {}));
vi.mock('../../src/providers/codex-sandbox.js', () => ({ verifyCodexRuntime: verifyRuntime }));
vi.mock('node:child_process', () => ({ spawn: vi.fn((_binary: string, args: string[], options: any) => {
  const process = new EventEmitter() as any;
  process.stdout = new PassThrough(); process.stderr = new PassThrough();
  const launch = { args, options, methods: [] as string[] }; state.launches.push(launch);
  process.stdin = new Writable({ write(chunk, _encoding, callback) {
    const message = JSON.parse(chunk.toString());
    if (message.method) launch.methods.push(message.method);
    const respond = async () => {
      if (message.method === 'account/read') {
        const jwt = `e30.${Buffer.from(JSON.stringify({ exp: 4102444800 })).toString('base64url')}.synthetic`;
        await writeFile(join(options.env.CODEX_HOME, 'auth.json'), JSON.stringify({ auth_mode: 'chatgpt',
          tokens: { account_id: state.nextAccount, access_token: jwt, refresh_token: 'SYNTHETIC_ROTATED_REFRESH' } }));
      }
      if (message.id !== undefined) process.stdout.write(JSON.stringify({ id: message.id,
        result: message.method === 'account/read' ? { account: { type: 'chatgpt' } } : {} }) + '\n');
    };
    void respond().then(() => callback(), callback);
  } });
  process.kill = () => { process.stdout.end(); process.stderr.end(); queueMicrotask(() => process.emit('close', 0)); return true; };
  return process;
}) }));

import { createCodexCredentialSource } from '../../src/providers/codex-auth.js';
const roots: string[] = [];
afterEach(async () => {
  state.nextAccount = 'synthetic-account'; state.launches.length = 0;
  verifyRuntime.mockReset().mockResolvedValue(undefined);
  await Promise.all(roots.splice(0).map(root => rm(root, { recursive: true, force: true })));
});
async function fixture() {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'argus-auth-refresh-test-'))); roots.push(root);
  const path = join(root, 'auth.json');
  await writeFile(path, JSON.stringify({ auth_mode: 'chatgpt', tokens: { account_id: 'synthetic-account',
    access_token: 'e30.eyJleHAiOjF9.synthetic', refresh_token: 'SYNTHETIC_ORIGINAL_REFRESH' } }), { mode: 0o600 });
  return { root, path };
}

describe('source-blind managed Codex refresh helper', () => {
  it('refreshes only in isolated auth state and writes back the same selected account', async () => {
    const f = await fixture();
    const credential = await createCodexCredentialSource(f.path)({ executable: '/synthetic/codex' } as CodexRuntime);
    expect(credential.surface).toBe('chatgpt');
    expect(state.launches).toHaveLength(1);
    expect(verifyRuntime).toHaveBeenCalledTimes(2);
    const launch = state.launches[0];
    expect(launch.methods).toEqual(['initialize', 'initialized', 'account/read']);
    expect(launch.options.env.HOME).toBe(launch.options.env.CODEX_HOME);
    expect(launch.options.env.CODEX_HOME).not.toBe(f.root);
    expect(JSON.stringify(launch.args)).not.toContain('SYNTHETIC_ORIGINAL_REFRESH');
    expect(Object.keys(launch.options.env).sort()).toEqual(['CODEX_HOME', 'HOME', 'PATH', 'TMPDIR']);
    expect(JSON.parse(await readFile(f.path, 'utf8')).tokens.refresh_token).toBe('SYNTHETIC_ROTATED_REFRESH');
    await expect(access(launch.options.env.CODEX_HOME)).rejects.toThrow();
  });

  it('rejects a helper account substitution without overwriting the original', async () => {
    const f = await fixture(); const before = await readFile(f.path, 'utf8');
    state.nextAccount = 'different-account';
    await expect(createCodexCredentialSource(f.path)({ executable: '/synthetic/codex' } as CodexRuntime)).rejects.toThrow('unavailable or changed');
    expect(await readFile(f.path, 'utf8')).toBe(before);
  });

  it('serializes concurrent audit refreshes of the same selected login', async () => {
    const f = await fixture();
    await Promise.all([createCodexCredentialSource(f.path), createCodexCredentialSource(f.path)]
      .map(source => source({ executable: '/synthetic/codex' } as CodexRuntime)));
    expect(state.launches).toHaveLength(1);
  });

  it('rejects runtime drift before granting the helper credential access', async () => {
    const f = await fixture(); const before = await readFile(f.path, 'utf8');
    verifyRuntime.mockRejectedValueOnce(new Error('synthetic runtime drift'));
    await expect(createCodexCredentialSource(f.path)({ executable: '/synthetic/codex' } as CodexRuntime)).rejects.toThrow('unavailable or changed');
    expect(state.launches).toHaveLength(0);
    expect(await readFile(f.path, 'utf8')).toBe(before);
  });

  it('rejects runtime drift during refresh before writing back credentials', async () => {
    const f = await fixture(); const before = await readFile(f.path, 'utf8');
    verifyRuntime.mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('synthetic runtime drift'));
    await expect(createCodexCredentialSource(f.path)({ executable: '/synthetic/codex' } as CodexRuntime)).rejects.toThrow('unavailable or changed');
    expect(state.launches).toHaveLength(1);
    expect(await readFile(f.path, 'utf8')).toBe(before);
    await expect(access(state.launches[0].options.env.CODEX_HOME)).rejects.toThrow();
  });
});
