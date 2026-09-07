/** Trusted credential capability. Never import this module into a model worker. */
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { lstatSync, readFileSync } from 'node:fs';
import { lstat, mkdtemp, readFile, realpath, rm, writeFile, rename } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { ARGUS_CODEX_CLIENT, CodexRpc, codexFailure, record } from './codex-protocol.js';
import { verifyCodexRuntime, type CodexRuntime } from './codex-sandbox.js';

// Refresh tokens may rotate. Serialize the selected file across concurrent
// audit instances, without keeping credentials or completed sessions here.
const credentialQueues = new Map<string, Promise<void>>();

export interface CodexCredential {
  readonly surface: 'chatgpt' | 'api-key';
  readonly identity: string;
  readonly baseUrl: string;
  /** Only the trusted gateway consumes these; never include in diagnostics. */
  readonly headers: Readonly<Record<string, string>>;
}

export function codexAuthPath(): string {
  return join(process.env.CODEX_HOME?.trim() || join(homedir(), '.codex'), 'auth.json');
}

function parseCredential(value: unknown): CodexCredential {
  const auth = record(value);
  const hasKey = typeof auth.OPENAI_API_KEY === 'string' && auth.OPENAI_API_KEY.trim().length > 0;
  const tokens = auth.tokens && typeof auth.tokens === 'object' ? auth.tokens : {};
  const hasToken = typeof tokens.access_token === 'string' && tokens.access_token.length > 0;
  const keySelected = auth.auth_mode === 'apikey' || (!auth.auth_mode && hasKey && !hasToken);
  const chatSelected = auth.auth_mode === 'chatgpt' || (!auth.auth_mode && hasToken && !hasKey);
  if (keySelected && hasKey) return Object.freeze({
    surface: 'api-key', identity: createHash('sha256').update(auth.OPENAI_API_KEY).digest('hex'),
    baseUrl: 'https://api.openai.com/v1', headers: Object.freeze({ Authorization: `Bearer ${auth.OPENAI_API_KEY}` }),
  });
  if (chatSelected && hasToken && typeof tokens.account_id === 'string' && tokens.account_id) {
    return Object.freeze({ surface: 'chatgpt',
      identity: createHash('sha256').update(tokens.account_id).digest('hex'),
      baseUrl: 'https://chatgpt.com/backend-api/codex',
      headers: Object.freeze({ Authorization: `Bearer ${tokens.access_token}`, 'ChatGPT-Account-Id': tokens.account_id }),
    });
  }
  throw codexFailure('authentication', 'Codex login is missing, ambiguous, or unsupported; select a native login with codex login');
}

export function hasCodexCredentialSignal(path = codexAuthPath()): boolean {
  try {
    const stat = lstatSync(path);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > 64 * 1024) return false;
    parseCredential(JSON.parse(readFileSync(path, 'utf8')));
    return true;
  } catch { return false; }
}

function needsRefresh(payload: Record<string, any>): boolean {
  if (!payload.tokens?.access_token) return false;
  try {
    const claims = JSON.parse(Buffer.from(payload.tokens.access_token.split('.')[1], 'base64url').toString('utf8'));
    return typeof claims.exp !== 'number' || claims.exp * 1000 <= Date.now() + 60_000;
  } catch { return true; }
}

/** A source-blind managed-auth helper: only initialize/account/read, never thread/start. */
async function refreshNativeLogin(runtime: CodexRuntime, authPath: string): Promise<void> {
  await verifyCodexRuntime(runtime);
  const scratch = await mkdtemp(join(tmpdir(), 'argus-codex-auth-'));
  try {
    await refreshNativeLoginInWorkspace(runtime, authPath, scratch);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
}

async function refreshNativeLoginInWorkspace(runtime: CodexRuntime, authPath: string, scratch: string): Promise<void> {
  const original = await readFile(authPath);
  const before = await lstat(authPath);
  await writeFile(join(scratch, 'auth.json'), original, { mode: 0o600, flag: 'wx' });
  const child = spawn(runtime.executable, ['app-server', '--stdio', '--strict-config',
    '-c', 'cli_auth_credentials_store="file"', '-c', 'check_for_update_on_startup=false'], {
    cwd: scratch, env: { PATH: '/usr/bin:/bin', HOME: scratch, CODEX_HOME: scratch, TMPDIR: scratch },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const rpc = new CodexRpc(child.stdin, child.stdout, 256 * 1024);
  let stderrBytes = 0;
  child.stderr.on('data', (chunk: Buffer) => {
    stderrBytes += chunk.length;
    if (stderrBytes > 256 * 1024) child.kill('SIGKILL');
  });
  const done = new Promise<void>(resolve => {
    child.once('error', () => { rpc.fail(codexFailure('authentication', 'Codex managed login helper failed')); resolve(); });
    child.once('close', () => resolve());
  });
  const timer = setTimeout(() => {
    rpc.fail(codexFailure('authentication', 'Codex managed login refresh timed out'));
    child.kill('SIGKILL');
  }, 30_000);
  try {
    await rpc.request('initialize', { clientInfo: ARGUS_CODEX_CLIENT, capabilities: {} });
    rpc.notify('initialized');
    const result = record(await rpc.request('account/read', { refreshToken: true }));
    if (result.account?.type !== 'chatgpt') throw new Error('Unexpected auth surface');
    const refreshedPath = join(scratch, 'auth.json');
    const refreshedStat = await lstat(refreshedPath);
    if (!refreshedStat.isFile() || refreshedStat.nlink !== 1 || refreshedStat.size > 64 * 1024) throw new Error('Invalid refreshed login');
    const refreshed = await readFile(refreshedPath);
    const oldCredential = parseCredential(JSON.parse(original.toString('utf8')));
    const newCredential = parseCredential(JSON.parse(refreshed.toString('utf8')));
    const current = await lstat(authPath);
    if (newCredential.identity !== oldCredential.identity || newCredential.surface !== oldCredential.surface
      || current.ino !== before.ino || current.dev !== before.dev || current.nlink !== 1
      || !(await readFile(authPath)).equals(original)) throw new Error('Selected login changed');
    await verifyCodexRuntime(runtime);
    const replacement = `${authPath}.argus-${process.pid}-${Date.now()}`;
    try {
      await writeFile(replacement, refreshed, { mode: 0o600, flag: 'wx' });
      await rename(replacement, authPath);
    } finally { await rm(replacement, { force: true }); }
  } catch {
    throw codexFailure('authentication', 'Codex managed login refresh failed; sign in again with codex login');
  } finally {
    clearTimeout(timer);
    child.kill('SIGKILL');
    await done;
  }
}

/** Audit-local selection is pinned; refresh is serialized, never a surface/account switch. */
export function createCodexCredentialSource(path = codexAuthPath()): (runtime: CodexRuntime) => Promise<CodexCredential> {
  let selected: { identity: string; surface: string; path: string } | undefined;
  let active: Promise<CodexCredential> | undefined;
  return runtime => {
    if (active) return active;
    const predecessor = credentialQueues.get(path) ?? Promise.resolve();
    active = predecessor.then(async () => {
      try {
        const canonical = await realpath(path);
        const stat = await lstat(path);
        if (!stat.isFile() || stat.nlink !== 1 || stat.size > 64 * 1024 || canonical !== path) throw new Error('Unsafe auth path');
        const payload = record(JSON.parse(await readFile(path, 'utf8')));
        let credential = parseCredential(payload);
        if (selected && (selected.path !== canonical || selected.identity !== credential.identity || selected.surface !== credential.surface)) {
          throw new Error('Changed credential selection');
        }
        selected ??= { path: canonical, identity: credential.identity, surface: credential.surface };
        if (credential.surface === 'chatgpt' && needsRefresh(payload)) {
          await refreshNativeLogin(runtime, path);
          credential = parseCredential(JSON.parse(await readFile(path, 'utf8')));
          if (credential.identity !== selected.identity || credential.surface !== selected.surface) throw new Error('Changed account');
        }
        return credential;
      } catch {
        throw codexFailure('authentication', 'Codex selected login is unavailable or changed; check the configured native login');
      }
    }).finally(() => { active = undefined; });
    const tail = active.then(() => {}, () => {});
    credentialQueues.set(path, tail);
    void tail.then(() => { if (credentialQueues.get(path) === tail) credentialQueues.delete(path); });
    return active;
  };
}
