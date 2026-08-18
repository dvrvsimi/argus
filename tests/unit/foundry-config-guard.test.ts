import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import {
  effectiveFoundryRoot,
  foundryInvocationConfigError,
} from '../../src/utils/foundry-config-guard.js';

const roots: string[] = [];

afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

async function project(config: string): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'argus-foundry-guard-'));
  roots.push(root);
  await writeFile(join(root, 'foundry.toml'), config);
  return root;
}

describe('Foundry invocation config guard', () => {
  it('guards forge test as well as forge build', async () => {
    const root = await project('[profile.default]\nffi = true\n');
    expect(foundryInvocationConfigError(root, ['test', '--match-test', 'testInvariant']))
      .toMatch(/enables ffi/i);
    expect(foundryInvocationConfigError(root, ['build'])).toMatch(/enables ffi/i);
  });

  it('discovers the effective parent project from a nested cwd', async () => {
    const root = await project('[profile.default]\nfs_permissions = [{ access = "read", path = "./" }]\n');
    const nested = join(root, 'test', 'nested');
    await mkdir(nested, { recursive: true });
    expect(effectiveFoundryRoot(nested, ['test'])).toBe(root);
    expect(foundryInvocationConfigError(nested, ['test'])).toMatch(/filesystem permissions/i);
  });

  it('resolves a relative --root against the subprocess cwd', async () => {
    const parent = await mkdtemp(join(tmpdir(), 'argus-foundry-root-'));
    roots.push(parent);
    const root = join(parent, 'project');
    await mkdir(root);
    await writeFile(join(root, 'foundry.toml'), '[profile.default]\nsolc = "./bin/solc"\n');
    expect(effectiveFoundryRoot(parent, ['test', '--root', 'project'])).toBe(root);
    expect(foundryInvocationConfigError(parent, ['test', '--root=project']))
      .toMatch(/path-based compiler/i);
  });

  it('fails closed on malformed --root arguments', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'argus-foundry-root-'));
    roots.push(cwd);
    expect(foundryInvocationConfigError(cwd, ['test', '--root']))
      .toMatch(/requires a path argument/i);
    expect(foundryInvocationConfigError(cwd, ['test', '--root=']))
      .toMatch(/non-empty path/i);
  });
});
