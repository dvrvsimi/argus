import { describe, expect, it } from 'vitest';

import { sanitizedCodexEnv, sanitizedTargetEnv } from '../../src/utils/child-env.js';

describe('child process environment isolation', () => {
  const ambient: NodeJS.ProcessEnv = {
    PATH: '/tools/bin',
    HOME: '/users/auditor',
    LANG: 'C.UTF-8',
    TMPDIR: '/tmp/argus',
    SOLC_VERSION: '0.8.24',
    SOLC_PATH: '/users/auditor/.solc-select/artifacts/solc',
    FOUNDRY_DIR: '/users/auditor/.foundry',
    CARGO_HOME: '/users/auditor/.cargo',
    GITHUB_TOKEN: 'github-secret',
    NPM_TOKEN: 'npm-secret',
    CODECOV_TOKEN: 'codecov-secret',
    MNEMONIC: 'seed words',
    SEED_PHRASE: 'more seed words',
    DATABASE_URL: 'postgres://user:secret@example.test/db',
    ALCHEMY_URL: 'https://eth.example/key',
    INFURA_URL: 'https://eth.example/project',
    AWS_PROFILE: 'production',
    SSH_AUTH_SOCK: '/tmp/agent.sock',
  };

  it('passes compiler necessities but denies ambient credentials by default', () => {
    const env = sanitizedTargetEnv({}, ambient);

    expect(env).toMatchObject({
      PATH: '/tools/bin',
      LANG: 'C.UTF-8',
      TMPDIR: '/tmp/argus',
      SOLC_VERSION: '0.8.24',
      CARGO_HOME: '/users/auditor/.cargo',
    });
    expect(env.HOME).toBeTruthy();
    expect(env.HOME).not.toBe('/users/auditor');
    expect(env.USERPROFILE).toBe(env.HOME);
    expect(env.XDG_CONFIG_HOME).toContain('argus-target-home-');
    expect(env).not.toHaveProperty('GITHUB_TOKEN');
    expect(env).not.toHaveProperty('NPM_TOKEN');
    expect(env).not.toHaveProperty('CODECOV_TOKEN');
    expect(env).not.toHaveProperty('MNEMONIC');
    expect(env).not.toHaveProperty('SEED_PHRASE');
    expect(env).not.toHaveProperty('DATABASE_URL');
    expect(env).not.toHaveProperty('ALCHEMY_URL');
    expect(env).not.toHaveProperty('INFURA_URL');
    expect(env).not.toHaveProperty('AWS_PROFILE');
    expect(env).not.toHaveProperty('SSH_AUTH_SOCK');
    // SOLC_PATH (compiler binary selection) and FOUNDRY_DIR (~/.foundry,
    // including keystores) are never host-inherited (review M2/M3).
    expect(env).not.toHaveProperty('SOLC_PATH');
    expect(env).not.toHaveProperty('FOUNDRY_DIR');
  });

  it('accepts only deliberately supplied non-ambient overrides', () => {
    const env = sanitizedTargetEnv({ RPC_URL: 'http://127.0.0.1:8545' }, ambient);
    expect(env.RPC_URL).toBe('http://127.0.0.1:8545');
  });

  it('lets Codex find its CLI configuration without inheriting provider credentials', () => {
    const env = sanitizedCodexEnv({
      ...ambient,
      CODEX_HOME: '/users/auditor/.codex',
      XDG_CONFIG_HOME: '/users/auditor/.config',
      CODEX_API_KEY: 'codex-secret',
      CODEX_ACCESS_TOKEN: 'access-secret',
      OPENAI_API_KEY: 'openai-secret',
      ANTHROPIC_API_KEY: 'anthropic-secret',
      CODEX_THREAD_ID: 'thread-secret',
    });

    expect(env).toMatchObject({
      PATH: '/tools/bin',
      HOME: '/users/auditor',
      CODEX_HOME: '/users/auditor/.codex',
      XDG_CONFIG_HOME: '/users/auditor/.config',
    });
    expect(env).not.toHaveProperty('CODEX_API_KEY');
    expect(env).not.toHaveProperty('CODEX_ACCESS_TOKEN');
    expect(env).not.toHaveProperty('OPENAI_API_KEY');
    expect(env).not.toHaveProperty('ANTHROPIC_API_KEY');
    expect(env).not.toHaveProperty('CODEX_THREAD_ID');
  });
});
