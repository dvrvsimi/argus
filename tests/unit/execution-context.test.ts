import { existsSync, statSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';

import { sanitizedTargetEnv } from '../../src/utils/child-env.js';
import {
  createTargetExecutionContext,
  type TargetExecutionContext,
} from '../../src/utils/execution-context.js';
import { redactSecrets, SecretValue } from '../../src/utils/secrets.js';
import type {
  TargetSandboxBackend,
  TargetSandboxRequest,
  TargetSandboxResult,
} from '../../src/inspection/target-sandbox.js';

const ambient: NodeJS.ProcessEnv = {
  PATH: '/tools/bin',
  HOME: '/users/auditor',
  LANG: 'C.UTF-8',
  TMPDIR: '/tmp/host-tmp',
  SOLC_VERSION: '0.8.24',
  SOLC_PATH: '/users/auditor/.solc-select/artifacts/solc',
  FOUNDRY_DIR: '/users/auditor/.foundry',
  CARGO_HOME: '/users/auditor/.cargo',
  CARGO_TARGET_DIR: '/users/auditor/.cargo-target',
  YARN_CACHE_FOLDER: '/users/auditor/.yarn-cache',
  COREPACK_HOME: '/users/auditor/.corepack',
  PNPM_HOME: '/users/auditor/.pnpm',
  GITHUB_TOKEN: 'github-secret',
  NPM_TOKEN: 'npm-secret',
  MNEMONIC: 'seed words',
  ALCHEMY_URL: 'https://eth.example/key',
  AWS_PROFILE: 'production',
  SSH_AUTH_SOCK: '/tmp/agent.sock',
  HTTP_PROXY: 'http://proxy.example:8080',
  CC: '/host/bin/cc',
  CXX: '/host/bin/cxx',
  LD: '/host/bin/ld',
  SOLC: '/host/bin/solc',
  RUSTC: '/host/bin/rustc',
  RUSTFLAGS: '-C linker=/host/bin/linker',
};

function sandboxRequest(): TargetSandboxRequest {
  const identity = { expectedSha256: 'a'.repeat(64), verifySha256: async () => 'a'.repeat(64) };
  return {
    runner: 'foundry', command: '/bin/forge', args: ['build', '--offline'],
    targetRoot: '/sealed/target', harnessRoot: '/sealed/harness', buildRoot: '/sealed/build',
    scratchRoot: '/sealed/scratch', evidenceRoot: '/sealed/evidence', cwd: '/sealed/harness',
    targetIdentity: identity, harnessIdentity: identity,
  };
}

async function withContext(
  fn: (ctx: TargetExecutionContext) => void | Promise<void>,
): Promise<void> {
  const ctx = await createTargetExecutionContext(ambient);
  const root = ctx.homeDir.replace(/\/home$/, '');
  try {
    await fn(ctx);
  } finally {
    await ctx.dispose();
    expect(existsSync(root)).toBe(false);
  }
}

describe('TargetExecutionContext', () => {
  it('creates a per-audit mkdtemp home and scratch dir with 0700 modes', async () => {
    const ctx = await createTargetExecutionContext(ambient);
    try {
      expect(ctx.homeDir).not.toBe(ambient.HOME);
      expect(ctx.homeDir).toContain('argus-exec-');
      expect(ctx.tempDir).toContain('argus-exec-');
      // The shared per-UID predictable home is no longer used.
      expect(ctx.homeDir).not.toContain('argus-target-home-');
      for (const dir of [ctx.homeDir, ctx.tempDir]) {
        expect(statSync(dir).mode & 0o777).toBe(0o700);
      }
    } finally {
      await ctx.dispose();
    }
  });

  it('envFor(foundry) keeps the allowlist, drops credential roots, redirects home/scratch', async () => {
    await withContext((ctx) => {
      const env = ctx.envFor('foundry');
      expect(env.PATH).toBe('/tools/bin');
      expect(env.LANG).toBe('C.UTF-8');
      expect(env.HOME).toBe(ctx.homeDir);
      expect(env.USERPROFILE).toBe(ctx.homeDir);
      expect(env.XDG_CONFIG_HOME).toBe(`${ctx.homeDir}/.config`);
      expect(env.TMPDIR).toBe(ctx.tempDir);
      // Credential-bearing ambient state never crosses over.
      for (const denied of [
        'GITHUB_TOKEN', 'NPM_TOKEN', 'MNEMONIC', 'ALCHEMY_URL',
        'AWS_PROFILE', 'SSH_AUTH_SOCK', 'HTTP_PROXY',
      ]) {
        expect(env).not.toHaveProperty(denied);
      }
      // Host tool configuration roots are stripped (redirected per runner).
      expect(env.CARGO_HOME).toBeUndefined();
      expect(env.CARGO_TARGET_DIR).toBeUndefined();
      expect(env.YARN_CACHE_FOLDER).toBeUndefined();
      expect(env.COREPACK_HOME).toBeUndefined();
      expect(env.PNPM_HOME).toBeUndefined();
      // SOLC_PATH is never inherited (crytic-compile honors it as the
      // compiler binary); solc resolves via PATH instead.
      expect(env.SOLC_PATH).toBeUndefined();
      for (const compilerChannel of ['CC', 'CXX', 'LD', 'SOLC', 'RUSTC', 'RUSTFLAGS']) {
        expect(env).not.toHaveProperty(compilerChannel);
      }
      // No RPC URL without the typed option.
      expect(env).not.toHaveProperty('RPC_URL');
    });
  });

  it('envFor(foundry) redirects FOUNDRY_DIR into the context — never the host ~/.foundry keystores', async () => {
    await withContext((ctx) => {
      const env = ctx.envFor('foundry');
      expect(env.FOUNDRY_DIR).toBe(`${ctx.homeDir}/foundry`);
      expect(env.FOUNDRY_DIR).not.toBe(ambient.FOUNDRY_DIR);
      // Other runners get no FOUNDRY_DIR at all (host root stripped).
      expect(ctx.envFor('slither').FOUNDRY_DIR).toBeUndefined();
      expect(ctx.envFor('cargo').FOUNDRY_DIR).toBeUndefined();
    });
  });

  it('envFor(cargo) and envFor(anchor) redirect CARGO_HOME into the context', async () => {
    await withContext((ctx) => {
      for (const runner of ['cargo', 'anchor'] as const) {
        const env = ctx.envFor(runner);
        expect(env.CARGO_HOME).toBe(`${ctx.homeDir}/cargo`);
        expect(env.CARGO_HOME).not.toBe(ambient.CARGO_HOME);
        expect(env.CARGO_TARGET_DIR).toBe(`${ctx.tempDir}/cargo-target`);
        expect(env.HOME).toBe(ctx.homeDir);
      }
    });
  });

  it('envFor(npm) points the npm cache and corepack home into the context', async () => {
    await withContext((ctx) => {
      const env = ctx.envFor('npm');
      expect(env.npm_config_cache).toBe(`${ctx.tempDir}/npm-cache`);
      expect(env.COREPACK_HOME).toBe(`${ctx.tempDir}/corepack`);
      expect(env.npm_config_cache).not.toBe(ambient.COREPACK_HOME);
    });
  });

  it('envFor(slither) pins the compiler version and carries no RPC URL', async () => {
    await withContext((ctx) => {
      const env = ctx.envFor('slither', { compilerVersion: '0.8.26' });
      expect(env.SOLC_VERSION).toBe('0.8.26');
      expect(env).not.toHaveProperty('RPC_URL');
    });
  });

  it('rejects malformed compiler versions', async () => {
    await withContext((ctx) => {
      expect(() => ctx.envFor('slither', { compilerVersion: '0.8.26; rm -rf /' })).toThrow(/Invalid compiler version/);
      expect(() => ctx.envFor('slither', { compilerVersion: '' })).toThrow(/Invalid compiler version/);
    });
  });

  it('confines the selected RPC URL to the foundry fork env and redacts it', async () => {
    await withContext((ctx) => {
      const rpcUrl = new SecretValue('https://mainnet.example/v2/supersecretkey');
      const forkEnv = ctx.envFor('foundry', { rpcUrl });
      expect(forkEnv.RPC_URL).toBe('https://mainnet.example/v2/supersecretkey');
      // Other runners from the same context never receive it.
      expect(ctx.envFor('slither')).not.toHaveProperty('RPC_URL');
      expect(ctx.envFor('cargo')).not.toHaveProperty('RPC_URL');
      // Diagnostics redact it.
      expect(ctx.redact(`fork failed for https://mainnet.example/v2/supersecretkey`))
        .toBe('fork failed for [redacted]');
      expect(ctx.redact('unrelated text')).toBe('unrelated text');
    });
  });

  it('refuses to build environments after disposal and disposes idempotently', async () => {
    const ctx = await createTargetExecutionContext(ambient);
    const root = ctx.homeDir.replace(/\/home$/, '');
    await ctx.dispose();
    await ctx.dispose();
    await ctx[Symbol.asyncDispose]();
    expect(existsSync(root)).toBe(false);
    expect(() => ctx.envFor('foundry')).toThrow(/disposed/);
    await expect(ctx.run(sandboxRequest())).rejects.toThrow(/disposed/);
  });

  it('fails closed when no sandbox backend was injected', async () => {
    await withContext(async (ctx) => {
      expect(ctx.sandboxAvailable).toBe(false);
      await expect(ctx.run(sandboxRequest())).rejects.toMatchObject({
        code: 'TARGET_SANDBOX_UNAVAILABLE',
      });
    });
  });

  it('delegates fully bound requests to the injected sandbox without a direct fallback', async () => {
    const expected = { sandboxed: true, status: 'ok' } as unknown as TargetSandboxResult;
    const run = vi.fn<(request: TargetSandboxRequest) => Promise<TargetSandboxResult>>(async () => expected);
    const backend: TargetSandboxBackend = { platform: 'darwin-sandbox-exec', run };
    const ctx = await createTargetExecutionContext(ambient, { sandboxBackend: backend });
    try {
      expect(ctx.sandboxAvailable).toBe(true);
      await expect(ctx.run(sandboxRequest())).resolves.toBe(expected);
      expect(run).toHaveBeenCalledOnce();
      const delegated = run.mock.calls[0]?.[0];
      expect(delegated?.command).toBe('/bin/forge');
      expect(delegated?.env?.HOME).toBe(ctx.homeDir);
      expect(delegated?.env).not.toHaveProperty('GITHUB_TOKEN');
    } finally {
      await ctx.dispose();
    }
  });

  it('merges audit-wide cancellation into every sandbox request', async () => {
    const controller = new AbortController();
    const run = vi.fn<(request: TargetSandboxRequest) => Promise<TargetSandboxResult>>(async () => {
      throw new Error('backend should not run after cancellation');
    });
    const backend: TargetSandboxBackend = { platform: 'darwin-sandbox-exec', run };
    const ctx = await createTargetExecutionContext(ambient, {
      sandboxBackend: backend,
      signal: controller.signal,
    });
    try {
      controller.abort();
      await expect(ctx.run(sandboxRequest())).rejects.toMatchObject({ code: 'ARGUS_AUDIT_CANCELLED' });
      expect(run).not.toHaveBeenCalled();
    } finally {
      await ctx.dispose();
    }
  });

  it('normalizes an active sandbox abort to typed audit cancellation', async () => {
    const controller = new AbortController();
    const run = vi.fn<(request: TargetSandboxRequest) => Promise<TargetSandboxResult>>(async (request) =>
      new Promise((_resolve, reject) => request.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))),
    );
    const backend: TargetSandboxBackend = { platform: 'darwin-sandbox-exec', run };
    const ctx = await createTargetExecutionContext(ambient, { sandboxBackend: backend, signal: controller.signal });
    try {
      const pending = ctx.run(sandboxRequest());
      controller.abort();
      await expect(pending).rejects.toMatchObject({ code: 'ARGUS_AUDIT_CANCELLED' });
    } finally {
      await ctx.dispose();
    }
  });

  it('disposal succeeds even when a writable root was removed underneath', async () => {
    const ctx = await createTargetExecutionContext(ambient);
    // Fault injection: a target build deleted/emptied part of the context.
    await ctx.envFor('cargo');
    const { rm } = await import('node:fs/promises');
    await rm(ctx.tempDir, { recursive: true, force: true });
    await expect(ctx.dispose()).resolves.toBeUndefined();
  });
});

describe('target env override rejection (roadmap §3.2)', () => {
  it.each([
    'HOME', 'PATH', 'TMPDIR', 'XDG_CONFIG_HOME',
    'CARGO_HOME', 'RUSTUP_HOME', 'FOUNDRY_DIR',
    'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES',
    'NODE_OPTIONS', 'GIT_CONFIG_GLOBAL', 'SSH_AUTH_SOCK',
    'AWS_PROFILE', 'NPM_TOKEN', 'OPENAI_API_KEY', 'MNEMONIC',
    'HTTP_PROXY', 'ETH_RPC_URL', 'MAINNET_RPC_URL', 'PROVIDER_URL',
    // Review M3: loader/registry/binary-selection injection channels.
    // RUSTFLAGS/CARGO_ENCODED_RUSTFLAGS moved here from the allow list
    // (deliberate change): `-C linker=` is arbitrary code execution during
    // target builds. SOLC_PATH selects the crytic-compile compiler binary.
    'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'SOLC_PATH',
    'CC', 'CXX', 'LD', 'SOLC', 'RUSTC',
    'NODE_PATH', 'PYTHONHOME',
    'PIP_INDEX_URL', 'PIP_EXTRA_INDEX_URL',
    'npm_config_registry', 'NPM_CONFIG_REGISTRY',
    'CURL_CA_BUNDLE',
  ])('rejects %s', (name) => {
    expect(() => sanitizedTargetEnv({ [name]: 'x' }, ambient)).toThrow(/Refusing target-environment override/);
  });

  it.each(['SOLC_VERSION', 'RPC_URL', 'FOUNDRY_PROFILE'])(
    'allows %s',
    (name) => {
      const env = sanitizedTargetEnv({ [name]: 'x' }, ambient);
      expect(env[name]).toBe('x');
    },
  );

  it('strips host-inherited SOLC_PATH and FOUNDRY_DIR from the base environment', () => {
    const env = sanitizedTargetEnv({}, ambient);
    expect(env).not.toHaveProperty('SOLC_PATH');
    expect(env).not.toHaveProperty('FOUNDRY_DIR');
  });
});

describe('SecretValue / redactSecrets', () => {
  it('never stringifies the raw value', () => {
    const secret = new SecretValue('https://rpc.example/abc123');
    expect(String(secret)).toBe('[redacted]');
    expect(`${secret}`).toBe('[redacted]');
    expect(JSON.stringify({ url: secret })).toBe('{"url":"[redacted]"}');
    expect(secret.expose()).toBe('https://rpc.example/abc123');
  });

  it('rejects empty secrets', () => {
    expect(() => new SecretValue('')).toThrow();
    expect(() => new SecretValue('   ')).toThrow();
  });

  it('redacts every occurrence of every secret, regex-safely', () => {
    const text = 'call https://a.example/k(1)? then https://a.example/k(1)? again, keep https://b.example';
    const out = redactSecrets(text, [new SecretValue('https://a.example/k(1)?')]);
    expect(out).toBe('call [redacted] then [redacted] again, keep https://b.example');
    expect(redactSecrets('plain', [])).toBe('plain');
    expect(redactSecrets('nothing to do', [''])).toBe('nothing to do');
  });
});
