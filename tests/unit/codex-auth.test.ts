import { mkdtemp, realpath, writeFile, rm, symlink, link } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createCodexCredentialSource, hasCodexCredentialSignal } from '../../src/providers/codex-auth.js';
import type { CodexRuntime } from '../../src/providers/codex-sandbox.js';

const roots: string[] = [];
const runtime = {} as CodexRuntime; // Never used: these fresh fixture tokens require no refresh.
const token = (marker: string) => `${Buffer.from('{}').toString('base64url')}.${Buffer.from(JSON.stringify({ exp: 4102444800, marker })).toString('base64url')}.synthetic`;
const chat = (account = 'synthetic-account', marker = 'synthetic-access') => ({ auth_mode: 'chatgpt',
  tokens: { access_token: token(marker), refresh_token: 'SYNTHETIC_REFRESH', account_id: account } });
async function fixture(value: unknown) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'argus-codex-auth-test-')));
  roots.push(root);
  const path = join(root, 'auth.json');
  await writeFile(path, JSON.stringify(value), { mode: 0o600 });
  return { root, path };
}
afterEach(async () => { vi.restoreAllMocks(); await Promise.all(roots.splice(0).map(path => rm(path, { recursive: true, force: true }))); });

describe('Codex trusted credential selection', () => {
  it('preserves the selected subscription surface and pins the account across token rotation', async () => {
    const f = await fixture(chat());
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('unexpected external call'));
    const source = createCodexCredentialSource(f.path);
    const initial = await source(runtime);
    expect(initial.surface).toBe('chatgpt');
    expect(initial.baseUrl).toBe('https://chatgpt.com/backend-api/codex');
    expect(initial.headers['ChatGPT-Account-Id']).toBe('synthetic-account');
    await writeFile(f.path, JSON.stringify(chat('synthetic-account', 'rotated-access')));
    const rotated = await source(runtime);
    expect(rotated.identity).toBe(initial.identity);
    expect(rotated.headers.Authorization).not.toBe(initial.headers.Authorization);
    await writeFile(f.path, JSON.stringify(chat('different-account')));
    await expect(source(runtime)).rejects.toThrow('unavailable or changed');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('preserves explicit API-key selection rather than silently switching billing surfaces', async () => {
    const f = await fixture({ auth_mode: 'apikey', OPENAI_API_KEY: 'SYNTHETIC_API_KEY', tokens: chat().tokens });
    const source = createCodexCredentialSource(f.path);
    expect((await source(runtime)).surface).toBe('api-key');
    await writeFile(f.path, JSON.stringify(chat()));
    await expect(source(runtime)).rejects.toThrow('unavailable or changed');
  });

  it.each([
    {}, { tokens: { access_token: 'synthetic-no-account' } },
    { OPENAI_API_KEY: 'SYNTHETIC_KEY', tokens: chat().tokens },
    { auth_mode: 'unknown-surface', OPENAI_API_KEY: 'SYNTHETIC_KEY' },
  ])('rejects incomplete or ambiguous native credentials without exposing their content %#', async value => {
    const f = await fixture(value);
    expect(hasCodexCredentialSignal(f.path)).toBe(false);
    const error = await createCodexCredentialSource(f.path)(runtime).catch(error => error);
    expect(String(error)).not.toContain('SYNTHETIC_KEY');
    expect(String(error)).toContain('unavailable');
  });

  it.each(['symlink', 'hardlink'])('rejects a %s credential alias', async mode => {
    const f = await fixture(chat());
    const alias = join(f.root, 'alias.json');
    if (mode === 'symlink') await symlink(f.path, alias); else await link(f.path, alias);
    expect(hasCodexCredentialSignal(alias)).toBe(false);
    await expect(createCodexCredentialSource(alias)(runtime)).rejects.toThrow('unavailable');
  });
});
