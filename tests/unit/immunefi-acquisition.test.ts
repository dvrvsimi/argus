import { mkdtemp, mkdir, rm, writeFile, readFile } from 'fs/promises';
import { createHash } from 'node:crypto';
import { tmpdir } from 'os';
import { basename, join } from 'path';
import { afterEach, describe, expect, it, vi } from 'vitest';

type SyntheticLookup = (
  hostname: string,
  options: { all: true; verbatim: true },
) => Promise<Array<{ address: string; family: number }>>;
const { lookupMock } = vi.hoisted(() => ({
  lookupMock: vi.fn<SyntheticLookup>(),
}));
vi.mock('node:dns/promises', () => ({
  lookup: lookupMock,
}));
lookupMock.mockResolvedValue([{ address: '93.184.216.34', family: 4 }]);

import {
  normalizeAcquisitionRelativePath,
  prepareImmunefiCodebase as prepareImmunefiCodebaseImpl,
} from '../../src/acquisition/immunefi.js';
import { acquiredCodeDir } from '../../src/runtime/paths.js';
import { TargetInspectionBroker } from '../../src/inspection/target-inspection.js';
import { resolveScopeDeclaration } from '../../src/context/scope-resolver.js';
import { resolveManifestScope } from '../../src/acquisition/acquisition-manifest.js';

const syntheticAcquisitionRoots: string[] = [];

async function prepareImmunefiCodebase(
  ...args: Parameters<typeof prepareImmunefiCodebaseImpl>
): ReturnType<typeof prepareImmunefiCodebaseImpl> {
  const syntheticRoot = process.env.ARGUS_RUNTIME_ROOT;
  if (!syntheticRoot) throw new Error('Synthetic acquisition test requires an isolated runtime identity');
  const syntheticAuditId = `synthetic-${basename(syntheticRoot)}-${args[2]}`;
  syntheticAcquisitionRoots.push(acquiredCodeDir(syntheticAuditId));
  const broker = new TargetInspectionBroker({
    auditId: syntheticAuditId,
    roots: [{ id: 'repo', path: args[1], role: 'target', allowedDirectories: ['.'] }],
    maxReadBytes: 4 * 1024 * 1024,
  });
  const inventory = await broker.inspect({
    operation: 'enumerate',
    rootId: 'repo',
    relativeDir: '.',
    recursive: true,
  });
  if (inventory.status !== 'ok' || inventory.omitted) throw new Error('synthetic sealed inventory failed');
  return prepareImmunefiCodebaseImpl(
    args[0], args[1], syntheticAuditId, args[3],
    {
      files: inventory.entries ?? [],
      async readText(path, maxBytes) {
        const result = await broker.readSource('repo', path, maxBytes);
        return result.status === 'ok' ? result.content : null;
      },
    },
  );
}

function jsonResponse(body: unknown) {
  return {
    ok: true,
    json: async () => body,
  } as Response;
}

describe('immunefi acquisition', () => {
  let runtimeRoot: string | undefined;
  let fetchMock: ReturnType<typeof vi.fn> | undefined;
  const previousRuntimeRoot = process.env.ARGUS_RUNTIME_ROOT;

  afterEach(async () => {
    if (fetchMock) vi.unstubAllGlobals();
    if (previousRuntimeRoot === undefined) delete process.env.ARGUS_RUNTIME_ROOT;
    else process.env.ARGUS_RUNTIME_ROOT = previousRuntimeRoot;
    if (runtimeRoot) await rm(runtimeRoot, { recursive: true, force: true });
    for (const root of syntheticAcquisitionRoots.splice(0)) {
      await rm(root, { recursive: true, force: true });
    }
    runtimeRoot = undefined;
    fetchMock = undefined;
    lookupMock.mockReset();
    lookupMock.mockResolvedValue([{ address: '93.184.216.34', family: 4 }]);
  });

  async function setupTempRepo(prefix: string): Promise<string> {
    runtimeRoot = await mkdtemp(join(tmpdir(), prefix));
    process.env.ARGUS_RUNTIME_ROOT = runtimeRoot;
    const repo = join(runtimeRoot, 'repo');
    await mkdir(repo, { recursive: true });
    return repo;
  }

  function installFetchMock(
    impl: (input: string | URL, init?: RequestInit) => Response | Promise<Response>,
  ): void {
    fetchMock = vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      const isOfficialAssets = url === 'https://immunefi.com/api/programs/demo/assets';
      const presentedInput = isOfficialAssets
        ? 'https://cdn.jsdelivr.net/gh/immunefi-team/bug-bounty-data/project/demo.json'
        : input;
      const response = await impl(presentedInput, init) as Response;
      if (isOfficialAssets) {
        const payload = await response.json() as unknown;
        const assets = Array.isArray(payload)
          ? payload
          : payload && typeof payload === 'object' && Array.isArray((payload as { assets?: unknown }).assets)
            ? (payload as { assets: unknown[] }).assets
            : payload;
        return jsonResponse(assets);
      }
      if (url.includes('/api/v2/smart-contracts/')) {
        const payload = await response.json() as unknown;
        if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
          return jsonResponse({
            is_verified: true,
            is_changed_bytecode: false,
            ...payload,
          });
        }
      }
      return response;
    });
    vi.stubGlobal('fetch', fetchMock);
  }

  it('normalizes explorer source paths without permitting corpus traversal', () => {
    expect(normalizeAcquisitionRelativePath('/contracts/Vault.sol')).toBe('contracts/Vault.sol');
    expect(normalizeAcquisitionRelativePath('contracts/../src/Vault.sol')).toBe('src/Vault.sol');
    expect(normalizeAcquisitionRelativePath('../../outside.sol')).toBeNull();
    expect(normalizeAcquisitionRelativePath('contracts/../../../outside.sol')).toBeNull();
  });

  it('includes primacy-of-impact smart contract assets and resolves them locally', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    await mkdir(join(repo, 'contracts'), { recursive: true });
    await writeFile(join(repo, 'contracts/Foo.sol'), 'contract Foo {}', 'utf-8');
    await writeFile(join(repo, 'contracts/Bar.sol'), 'contract Bar {}', 'utf-8');

    installFetchMock(async () => jsonResponse({
      id: 'demo',
      project: 'Demo',
      assets: [
        { type: 'smart_contract', description: 'Foo.sol', isPrimacyOfImpact: true },
        { type: 'smart_contract', description: 'Bar.sol', isPrimacyOfImpact: false },
      ],
    }));

    const result = await prepareImmunefiCodebase(
      'https://immunefi.com/bug-bounty/demo/scope/',
      repo,
      'audit-local',
    );

    expect(result.mode).toBe('local-only');
    expect(result.resolvedAssets).toHaveLength(2);
    expect(result.detectedScope.inScope).toContain('contracts/Foo.sol');
    expect(result.detectedScope.inScope).toContain('contracts/Bar.sol');
    expect(result.resolvedAssets[0]?.localSourceSha256?.['contracts/Foo.sol'])
      .toBe(createHash('sha256').update('contract Foo {}').digest('hex'));
    expect(fetchMock?.mock.calls[0]?.[0]).toBe('https://immunefi.com/api/programs/demo/assets');
    expect(fetchMock?.mock.calls.some(([url]) => String(url).includes('cdn.jsdelivr.net'))).toBe(false);
    const localIndex = JSON.parse(await readFile(
      join(result.manifestPath, '..', 'acquisition-index.json'),
      'utf-8',
    )) as { suppliedRepositoryPath?: string; entries: Array<{ materializedPath: string | null }> };
    expect(localIndex.suppliedRepositoryPath).toBe(repo);
    expect(localIndex.entries[0]?.materializedPath).toBeNull();
  });

  it('ignores the mirror-only Primacy of Impact pseudo asset', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    await mkdir(join(repo, 'contracts'), { recursive: true });
    await writeFile(join(repo, 'contracts/Foo.sol'), 'contract Foo {}', 'utf-8');

    installFetchMock(async () => jsonResponse({
      id: 'demo',
      project: 'Demo',
      assets: [
        { type: 'smart_contract', description: 'Foo.sol' },
        { type: 'smart_contract', description: 'Primacy of Impact', url: 'https://immunefi.com' },
      ],
    }));

    const result = await prepareImmunefiCodebase(
      'https://immunefi.com/bug-bounty/demo/scope/',
      repo,
      'audit-ignore-pseudo',
    );

    expect(result.mode).toBe('local-only');
    expect(result.resolvedAssets).toHaveLength(1);
    expect(result.resolvedAssets[0]?.assetName).toBe('Foo.sol');
  });

  it('uses only the supplied sealed inventory for pre-materialization local matching', async () => {
    const repo = await setupTempRepo('argus-immunefi-sealed-');
    await mkdir(join(repo, 'contracts'), { recursive: true });
    await writeFile(join(repo, 'contracts', 'Hidden.sol'), 'contract Hidden {}', 'utf-8');
    installFetchMock(async () => jsonResponse({
      id: 'demo',
      project: 'Demo',
      assets: [{ type: 'smart_contract', description: 'Hidden.sol' }],
    }));
    const syntheticAuditId = `synthetic-${basename(runtimeRoot!)}-sealed-hidden`;
    syntheticAcquisitionRoots.push(acquiredCodeDir(syntheticAuditId));
    const readText = vi.fn(async () => null);

    await expect(prepareImmunefiCodebaseImpl(
      'https://immunefi.com/bug-bounty/demo/scope/',
      repo,
      syntheticAuditId,
      undefined,
      { files: [], readText },
    )).rejects.toThrow(/could not be resolved/i);

    expect(readText).not.toHaveBeenCalled();
  });

  it('builds a hybrid corpus from local files plus verified explorer source', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    await mkdir(join(repo, 'contracts'), { recursive: true });
    await writeFile(join(repo, 'contracts/Foo.sol'), 'contract Foo {}', 'utf-8');

    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) {
        return jsonResponse({
          id: 'demo',
          project: 'Demo',
          assets: [
            { type: 'smart_contract', description: 'Foo.sol' },
            {
              type: 'smart_contract',
              description: '',
              url: 'https://scan.example/address/0x00000000000000000000000000000000000000b0',
            },
          ],
        });
      }
      if (url.startsWith('https://scan.example/api?module=contract&action=getsourcecode')) {
        return jsonResponse({
          status: '1',
          result: [{
            ContractName: 'Bar',
            SourceCode: 'pragma solidity ^0.8.0; contract Bar {}',
            ABI: '[]',
            Proxy: '0',
            Implementation: '',
            CompilerVersion: 'v0.8.28+commit',
          }],
        });
      }
      throw new Error(`unexpected url ${url}`);
    });

    const result = await prepareImmunefiCodebase(
      'https://immunefi.com/bug-bounty/demo/scope/',
      repo,
      'audit-hybrid',
    );

    expect(result.mode).toBe('hybrid');
    expect(result.effectiveRepoPath).not.toBe(repo);
    expect(result.effectiveRepoPath).toContain(join('test', 'vulnerable-repos', 'immunefi'));
    expect(result.effectiveRepoPath).toMatch(/audit-hybrid\/corpus$/u);
    expect(result.effectiveRepoPath).not.toContain(join('reports', 'acquired-code'));
    expect(result.detectedScope.inScope).toContain('contracts/Foo.sol');
    const remoteSol = result.detectedScope.inScope.find((path) => path.startsWith('remote/') && path.endsWith('.sol'));
    expect(remoteSol).toBeDefined();
    const remoteContent = await readFile(join(result.effectiveRepoPath, remoteSol!), 'utf-8');
    expect(remoteContent).toContain('contract Bar');
    const acquisitionIndex = JSON.parse(await readFile(
      join(result.effectiveRepoPath, '..', 'acquisition-index.json'),
      'utf-8',
    )) as { acquisitionRoot: string; entries: Array<{ canonicalUrl: string; materializedPath: string | null }> };
    expect(acquisitionIndex.acquisitionRoot).toMatch(/audit-hybrid$/u);
    expect(acquisitionIndex.entries.every((entry) => entry.canonicalUrl.startsWith('https://'))).toBe(true);
    expect(acquisitionIndex.entries.every((entry) => entry.materializedPath === 'corpus')).toBe(true);
  });

  it('supports token explorer URLs and does not trust a same-named local file for a deployed asset', async () => {
    const repo = await setupTempRepo('argus-immunefi-token-');
    await mkdir(join(repo, 'contracts'), { recursive: true });
    await writeFile(join(repo, 'contracts/Bar.sol'), 'contract Bar { uint256 localOnly; }');
    const address = '0x00000000000000000000000000000000000000b0';
    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) return jsonResponse({ assets: [{
        type: 'smart_contract', description: 'Bar.sol', url: `https://scan.example/token/${address}`,
      }] });
      if (url.includes('/api?module=contract&action=getsourcecode')) return jsonResponse({
        result: [{ ContractName: 'Bar', Proxy: '0', SourceCode: 'contract Bar { uint256 deployed; }' }],
      });
      throw new Error(`unexpected URL ${url}`);
    });

    const result = await prepareImmunefiCodebase(
      'https://immunefi.com/bug-bounty/demo/', repo, 'token-address',
    );

    expect(result.mode).toBe('remote-only');
    expect(result.resolvedAssets[0]?.mode).toBe('verified-explorer');
    const entry = result.detectedScope.inScope[0]!;
    expect(await readFile(join(result.effectiveRepoPath, entry), 'utf8')).toContain('uint256 deployed');
  });

  it('follows Blockscout implementations[].address_hash to verified implementation source', async () => {
    const repo = await setupTempRepo('argus-immunefi-blockscout-');
    const proxy = '0x00000000000000000000000000000000000000a1';
    const implementation = '0x00000000000000000000000000000000000000b2';
    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) return jsonResponse({ assets: [{
        type: 'smart_contract', description: 'Vault.sol', url: `https://scan.example/address/${proxy}`,
      }] });
      if (url.includes('/api?')) return jsonResponse({ result: [] });
      if (url.endsWith(`/api/v2/smart-contracts/${proxy}`)) {
        return jsonResponse({ is_proxy: true, implementations: [{ address_hash: implementation }] });
      }
      if (url.endsWith(`/api/v2/smart-contracts/${implementation}`)) {
        return jsonResponse({ name: 'Vault', file_path: 'contracts/Vault.sol', source_code: 'contract Vault {}' });
      }
      throw new Error(`unexpected URL ${url}`);
    });

    const result = await prepareImmunefiCodebase(
      'https://immunefi.com/bug-bounty/demo/', repo, 'blockscout-address-hash',
    );

    expect(result.resolvedAssets[0]?.implementationAddress).toBe(implementation);
    expect(result.detectedScope.inScope[0]).toMatch(/Vault\.sol$/u);
  });

  it.each([
    'http://scan.example/address/0x00000000000000000000000000000000000000b0',
    'https://127.0.0.1/address/0x00000000000000000000000000000000000000b0',
    'https://localhost/address/0x00000000000000000000000000000000000000b0',
  ])('rejects unsafe deployed-source URL %s even when a local filename matches', async (assetUrl) => {
    const repo = await setupTempRepo('argus-immunefi-unsafe-origin-');
    await mkdir(join(repo, 'contracts'), { recursive: true });
    await writeFile(join(repo, 'contracts/Bar.sol'), 'contract Bar {}');
    installFetchMock(async () => jsonResponse({ assets: [{
      type: 'smart_contract', description: 'Bar.sol', url: assetUrl,
    }] }));

    await expect(prepareImmunefiCodebase(
      'https://immunefi.com/bug-bounty/demo/', repo, 'unsafe-origin',
    )).rejects.toThrow(/acquisition is incomplete/u);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('rejects an explorer hostname that resolves to a private address before egress', async () => {
    const repo = await setupTempRepo('argus-immunefi-private-dns-');
    const address = '0x00000000000000000000000000000000000000b0';
    lookupMock.mockResolvedValue([{ address: '127.0.0.1', family: 4 }]);
    installFetchMock(async () => jsonResponse({ assets: [{
      type: 'smart_contract', description: 'Bar.sol', url: `https://scan.example/address/${address}`,
    }] }));

    await expect(prepareImmunefiCodebase(
      'https://immunefi.com/bug-bounty/demo/', repo, 'private-dns-origin',
    )).rejects.toThrow(/acquisition is incomplete/u);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('fails closed on partial local coverage for a multi-name asset without remote recovery', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    await mkdir(join(repo, 'contracts'), { recursive: true });
    await writeFile(join(repo, 'contracts/Foo.sol'), 'contract Foo {}', 'utf-8');

    installFetchMock(async () => jsonResponse({
      id: 'demo',
      project: 'Demo',
      assets: [
        { type: 'smart_contract', description: 'Foo.sol / Bar.sol' },
      ],
    }));

    await expect(
      prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'audit-partial'),
    ).rejects.toThrow(/partially matched locally/i);
  });

  it('keeps remote helpers and dependencies evidence-only through unified scope resolution', async () => {
    const repo = await setupTempRepo('argus-immunefi-dependency-scope-');
    installFetchMock(async (input: string | URL) => {
      if (String(input).includes('/project/demo.json')) return jsonResponse({
        assets: [{ type: 'smart_contract', description: 'Bar.sol',
          url: 'https://scan.example/address/0x00000000000000000000000000000000000000b0' }],
      });
      return jsonResponse({ result: [{ ContractName: 'Bar', Proxy: '0', SourceCode: JSON.stringify({
        sources: {
          'contracts/Bar.sol': { content: 'import "./Helper.sol"; contract Bar {}' },
          'contracts/Helper.sol': { content: 'library Helper {}' },
          '@openzeppelin/contracts/Ownable.sol': { content: 'contract Ownable {}' },
        },
      }) }] });
    });
    const result = await prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'dependency-scope');
    expect(result.detectedScope.inScope).toHaveLength(1);
    expect(result.detectedScope.inScope[0]).toMatch(/contracts\/Bar\.sol$/);
    expect(result.evidenceFiles).toHaveLength(2);
    const resolved = await resolveScopeDeclaration(result.effectiveRepoPath, {
      source: 'synthetic program scope', kind: 'immunefi', platform: 'immunefi', authoritative: true,
      includes: result.detectedScope.inScope, evidenceIncludes: result.evidenceFiles, excludes: [],
    });
    expect(resolved.primaryFiles).toEqual(result.detectedScope.inScope);
    expect(resolved.evidenceFiles.sort()).toEqual(result.evidenceFiles.sort());
  });

  it('rejects a remote bundle with ambiguous deployed entry identity', async () => {
    const repo = await setupTempRepo('argus-immunefi-ambiguous-entry-');
    installFetchMock(async (input: string | URL) => {
      if (String(input).includes('/project/demo.json')) return jsonResponse({
        assets: [{ type: 'smart_contract', description: 'Bar.sol',
          url: 'https://scan.example/address/0x00000000000000000000000000000000000000b0' }],
      });
      return jsonResponse({ result: [{ ContractName: 'Bar', Proxy: '0', SourceCode: JSON.stringify({
        sources: {
          'one/Bar.sol': { content: 'contract Bar {}' },
          'two/Bar.sol': { content: 'contract Bar {}' },
        },
      }) }] });
    });
    await expect(prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'ambiguous-entry'))
      .rejects.toThrow(/unique deployed entry/);
  });

  it.each([false, true])('selects the actual declaration independently of filenames and source order (reverse=%s)', async (reverse) => {
    const repo = await setupTempRepo('argus-immunefi-declaration-entry-');
    const sources = [
      ['contracts/Bar.sol', { content: '// contract Bar {}\nlibrary Helper { string constant LABEL = "contract Bar {}"; }' }],
      ['contracts/Implementation.sol', { content: 'contract Bar {}' }],
    ];
    if (reverse) sources.reverse();
    installFetchMock(async (input: string | URL) => String(input).includes('/project/demo.json')
      ? jsonResponse({ assets: [{ type: 'smart_contract', description: 'Bar.sol',
        url: 'https://scan.example/address/0x00000000000000000000000000000000000000b0' }] })
      : jsonResponse({ result: [{ ContractName: 'Bar', SourceCode: JSON.stringify({ sources: Object.fromEntries(sources) }) }] }));
    const result = await prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'declaration-entry');
    expect(result.detectedScope.inScope[0]).toMatch(/Implementation\.sol$/u);
    expect(result.evidenceFiles[0]).toMatch(/Bar\.sol$/u);
  });

  it.each([
    'contracts/Bar.sol/.', 'contracts/Bar.sol/../Bar.sol', 'CONTRACTS/bar.sol',
    'argus-acquisition.metadata.json', 'bar.abi.json', 'contracts',
    '../outside.txt', 'invalid\u0000.txt',
  ])('rejects conflicting or unsafe written bundle path %j before sealing', async (conflictingPath) => {
    const repo = await setupTempRepo('argus-immunefi-bundle-namespace-');
    installFetchMock(async (input: string | URL) => String(input).includes('/project/demo.json')
      ? jsonResponse({ assets: [{ type: 'smart_contract', description: 'Bar.sol',
        url: 'https://scan.example/address/0x00000000000000000000000000000000000000b0' }] })
      : jsonResponse({ result: [{ ContractName: 'Bar', ABI: '[]', SourceCode: JSON.stringify({ sources: {
        'contracts/Bar.sol': { content: 'contract Bar {}' },
        [conflictingPath]: { content: 'library Replacement {}' },
      } }) }] }));
    await expect(prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'bundle-namespace'))
      .rejects.toThrow(/unsafe or aliased source paths/u);
  });

  it('never overwrites a previously materialized corpus file on a colliding acquisition', async () => {
    const repo = await setupTempRepo('argus-immunefi-exclusive-write-');
    let content = 'contract Bar {}';
    installFetchMock(async (input: string | URL) => String(input).includes('/project/demo.json')
      ? jsonResponse({ assets: [{ type: 'smart_contract', description: 'Bar.sol',
        url: 'https://scan.example/address/0x00000000000000000000000000000000000000b0' }] })
      : jsonResponse({ result: [{ ContractName: 'Bar', SourceCode: JSON.stringify({ sources: {
        'contracts/Bar.sol': { content },
      } }) }] }));
    const acquired = await prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'exclusive-write');
    const entry = join(acquired.effectiveRepoPath, acquired.detectedScope.inScope[0]!);
    content = 'contract Bar { uint256 changed; }';
    await expect(prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'exclusive-write'))
      .rejects.toThrow(/EEXIST/u);
    expect(await readFile(entry, 'utf8')).toBe('contract Bar {}');
  });

  it.each([false, true])('recognizes a storage-layout declaration (explicit metadata=%s)', async (explicit) => {
    const repo = await setupTempRepo('argus-immunefi-layout-entry-');
    installFetchMock(async (input: string | URL) => String(input).includes('/project/demo.json')
      ? jsonResponse({ assets: [{ type: 'smart_contract', description: 'Bar.sol',
        url: 'https://scan.example/address/0x00000000000000000000000000000000000000b0' }] })
      : jsonResponse({ result: [{ ContractName: 'Bar', ...(explicit ? { FileName: 'Implementation.sol' } : {}),
        SourceCode: JSON.stringify({ sources: {
          'Bar.sol': { content: 'library Helper {}' },
          'Implementation.sol': { content: 'pragma solidity ^0.8.29; contract Bar layout /* header */ at 42 {}' },
        } }),
      }] }));
    const result = await prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'layout-entry');
    expect(result.detectedScope.inScope[0]).toMatch(/Implementation\.sol$/u);
    expect(result.evidenceFiles[0]).toMatch(/Bar\.sol$/u);
  });

  it.each(['filename', 'compilation-target', 'blockscout'])('preserves explicit %s entry identity when declarations share a name', async (surface) => {
    const repo = await setupTempRepo('argus-immunefi-explicit-entry-');
    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) return jsonResponse({ assets: [{ type: 'smart_contract', description: 'Bar.sol',
        url: 'https://scan.example/address/0x00000000000000000000000000000000000000b0' }] });
      if (surface === 'blockscout') {
        if (url.includes('/api?')) return jsonResponse({ result: [] });
        return jsonResponse({ name: 'Bar', file_path: 'contracts/Implementation.sol', source_code: 'contract Bar {}',
          additional_sources: [{ file_path: 'contracts/Bar.sol', source_code: 'contract Bar {}' }] });
      }
      return jsonResponse({ result: [{ ContractName: 'Bar',
        ...(surface === 'filename' ? { FileName: 'contracts/Implementation.sol' } : {}),
        SourceCode: JSON.stringify({ sources: {
          'contracts/Bar.sol': { content: 'contract Bar {}' },
          'contracts/Implementation.sol': { content: 'contract Bar {}' },
        }, ...(surface === 'compilation-target' ? { settings: { compilationTarget: { 'contracts/Implementation.sol': 'Bar' } } } : {}) }),
      }] });
    });
    const result = await prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'explicit-entry');
    expect(result.detectedScope.inScope[0]).toMatch(/Implementation\.sol$/u);
    expect(result.evidenceFiles[0]).toMatch(/Bar\.sol$/u);
  });

  it.each(['conflicting-paths', 'conflicting-name', 'duplicate-declarations', 'decoys-only'])('rejects %s entry evidence', async (failure) => {
    const repo = await setupTempRepo('argus-immunefi-invalid-entry-');
    installFetchMock(async (input: string | URL) => {
      if (String(input).includes('/project/demo.json')) return jsonResponse({ assets: [{ type: 'smart_contract', description: 'Bar.sol',
        url: 'https://scan.example/address/0x00000000000000000000000000000000000000b0' }] });
      const content = failure === 'duplicate-declarations' ? 'contract Bar {} contract Bar {}'
        : failure === 'decoys-only' ? '/* contract Bar {} */ library Helper { string constant LABEL = "contract Bar {}"; }'
          : 'contract Bar {}';
      return jsonResponse({ result: [{ ContractName: 'Bar',
        ...(failure === 'conflicting-paths' ? { FileName: 'contracts/Bar.sol', ContractFileName: 'contracts/Implementation.sol' } : {}),
        SourceCode: JSON.stringify({ sources: { 'contracts/Bar.sol': { content } },
          ...(failure === 'conflicting-name' ? { settings: { compilationTarget: { 'contracts/Bar.sol': 'Other' } } } : {}) }),
      }] });
    });
    await expect(prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'invalid-entry'))
      .rejects.toThrow(/conflict|duplicate Solidity|unique deployed entry/u);
  });

  it.each(['field', 'compilation-target', 'missing', 'conflicting-fields'])('requires actual HTML entry identity (%s)', async (identity) => {
    const repo = await setupTempRepo('argus-immunefi-html-entry-');
    const payload = JSON.stringify({ sources: {
      'contracts/Bar.sol': { content: 'library Helper {}' },
      'contracts/Implementation.sol': { content: 'contract Bar {}' },
    }, ...(['compilation-target', 'conflicting-fields'].includes(identity) ? { settings: { compilationTarget: { 'contracts/Implementation.sol': 'Bar' } } } : {}) });
    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) return jsonResponse({ assets: [{ type: 'smart_contract', description: 'Bar.sol',
        url: 'https://scan.example/address/0x00000000000000000000000000000000000000b0' }] });
      if (url.includes('/api')) return jsonResponse({ result: [] });
      return { ok: true, text: async () => `<html><head><title>Helper | Address</title></head><body>
        ${identity === 'field' ? '<h6>Contract Name</h6><h4>Bar</h4>' : ''}
        ${identity === 'conflicting-fields' ? '<h6>Contract Name</h6><h4>Bar</h4><h6>Contract Name</h6><h4>Other</h4>' : ''}
        <script>var editor_contractJsonData = '${payload}';</script></body></html>` } as Response;
    });
    const result = prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'html-entry');
    if (identity === 'missing') await expect(result).rejects.toThrow(/authoritative deployed contract identity/u);
    else if (identity === 'conflicting-fields') await expect(result).rejects.toThrow(/conflicting deployed contract identity/u);
    else {
      const acquired = await result;
      expect(acquired.detectedScope.inScope[0]).toMatch(/Implementation\.sol$/u);
      expect(acquired.evidenceFiles[0]).toMatch(/Bar\.sol$/u);
      const metadata = acquired.resolvedAssets[0]!.files.find((path) => path.endsWith('argus-acquisition.metadata.json'))!;
      expect(JSON.parse(await readFile(join(acquired.effectiveRepoPath, metadata), 'utf8')).entry).toBe('contracts/Implementation.sol');
    }
  });

  it.each([false, true])('roundtrips generated corpus scope and hashes without widening (hybrid=%s)', async (hybrid) => {
    const repo = await setupTempRepo('argus-immunefi-manifest-roundtrip-');
    if (hybrid) {
      await mkdir(join(repo, 'contracts'), { recursive: true });
      // Acquisition already admits sources up to 4MiB; sealing must not reuse
      // the smaller 2MiB import-closure parsing cap.
      await writeFile(join(repo, 'contracts/Foo.sol'), `contract Foo {}\n/*${' '.repeat(2 * 1024 * 1024)}*/`);
    }
    installFetchMock(async (input: string | URL) => String(input).includes('/project/demo.json')
      ? jsonResponse({ assets: [
        ...(hybrid ? [{ type: 'smart_contract', description: 'Foo.sol' }] : []),
        { type: 'smart_contract', description: 'Bar.sol', url: 'https://scan.example/address/0x00000000000000000000000000000000000000b0' },
      ] })
      : jsonResponse({ result: [{ ContractName: 'Bar', SourceCode: JSON.stringify({ sources: {
        'contracts/Bar.sol': { content: 'contract Bar {}' },
        'contracts/Helper.sol': { content: 'library Helper {}' },
      } }) }] }));
    const acquired = await prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'manifest-roundtrip');
    // A child declaration and an unrelated file must not expand the saved corpus partition.
    await mkdir(join(acquired.effectiveRepoPath, 'unrelated'));
    await writeFile(join(acquired.effectiveRepoPath, 'unrelated/Extra.sol'), 'contract Extra {}');
    await writeFile(join(acquired.effectiveRepoPath, 'unrelated/argus-acquisition.json'), JSON.stringify([{ entry: 'Extra.sol' }]));
    const saved = await resolveManifestScope(acquired.effectiveRepoPath, new Set(), { required: true });
    expect(saved.primaryFiles.sort()).toEqual([...acquired.detectedScope.inScope].sort());
    expect(saved.evidenceFiles.sort()).toEqual([...acquired.evidenceFiles].sort());
    expect(saved.resolved!.declaration.source).toContain('https://immunefi.com/bug-bounty/demo/scope/');
    const excluded = new Set([acquired.evidenceFiles[0]!, ...(hybrid ? [acquired.detectedScope.inScope.find((path) => path.includes('Foo.sol'))!] : [])]);
    const narrowed = await resolveManifestScope(acquired.effectiveRepoPath, excluded, { required: true });
    expect(narrowed.primaryFiles.sort()).toEqual(acquired.detectedScope.inScope.filter((path) => !excluded.has(path)).sort());
    expect(narrowed.evidenceFiles).toEqual([]);
    await writeFile(join(acquired.effectiveRepoPath, acquired.evidenceFiles[0]!), 'library Changed {}');
    await expect(resolveManifestScope(acquired.effectiveRepoPath, new Set(), { required: true })).rejects.toThrow(/identity.*stale/u);
  });

  it('does not treat an unresolved repository asset as complete local coverage', async () => {
    const repo = await setupTempRepo('argus-immunefi-partial-repository-');
    await mkdir(join(repo, 'contracts'), { recursive: true });
    await writeFile(join(repo, 'contracts/Foo.sol'), 'contract Foo {}');
    installFetchMock(async () => jsonResponse({ assets: [
      { type: 'smart_contract', description: 'Foo.sol' },
      { type: 'smart_contract', description: 'Bar.sol', url: 'https://github.com/synthetic/other-repo' },
    ] }));
    await expect(prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'partial-repository'))
      .rejects.toThrow(/acquisition is incomplete/);
  });

  it('fails closed when any in-scope smart contract asset remains unresolved', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    await mkdir(join(repo, 'contracts'), { recursive: true });
    await writeFile(join(repo, 'contracts/Foo.sol'), 'contract Foo {}', 'utf-8');

    installFetchMock(async () => jsonResponse({
      id: 'demo',
      project: 'Demo',
      assets: [
        { type: 'smart_contract', description: 'Foo.sol' },
        { type: 'smart_contract', description: 'Bar.sol' },
      ],
    }));

    await expect(
      prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'audit-fail'),
    ).rejects.toThrow(/could not be resolved/i);
  });

  it('resolves aliased explorer hosts via HTML fallback and implementation recursion', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    const proxyAddress = '0x00000000000000000000000000000000000000a1';
    const implementationAddress = '0x00000000000000000000000000000000000000b2';

    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) {
        return jsonResponse({
          id: 'demo',
          project: 'Demo',
          assets: [
            {
              type: 'smart_contract',
              description: 'Collateral Registry',
              url: `https://purrsec.com/address/${proxyAddress}`,
            },
          ],
        });
      }
      if (url.startsWith('https://purrsec.com/api?module=contract&action=getsourcecode')) {
        throw new Error('dead host');
      }
      if (url.startsWith('https://purrsec.com/api/v2/smart-contracts/')) {
        throw new Error('dead host');
      }
      if (url.startsWith('https://purrsec.com/address/')) {
        return {
          ok: false,
          status: 404,
          text: async () => 'not found',
        } as Response;
      }
      if (url.startsWith('https://api.hyperevmscan.io/api?module=contract&action=getsourcecode')) {
        throw new Error('deprecated');
      }
      if (url.startsWith('https://api.hyperevmscan.io/api/v2/smart-contracts/')) {
        throw new Error('missing');
      }
      if (url === `https://hyperevmscan.io/address/${proxyAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html>
              <head><title>Collateral Registry | Address: ${proxyAddress}</title></head>
              <body>
                <div id='divImplementationAddress'><a href='/address/${implementationAddress}'>Implementation</a></div>
              </body>
            </html>
          `,
        } as Response;
      }
      if (url === `https://hyperevmscan.io/address/${implementationAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html>
              <head><title>Collateral Registry | Address: ${implementationAddress}</title></head>
              <body>
                <h6>Contract Name</h6><h4>CollateralRegistry</h4>
                <pre id='js-copytextarea2'>[]</pre>
                <script>
                  var editor_contractJsonData = '{"sources":{"src/CollateralRegistry.sol":{"content":"pragma solidity ^0.8.0; contract CollateralRegistry {}"}}}';
                </script>
              </body>
            </html>
          `,
        } as Response;
      }
      throw new Error(`unexpected url ${url}`);
    });

    const result = await prepareImmunefiCodebase(
      'https://immunefi.com/bug-bounty/demo/scope/',
      repo,
      'audit-html-fallback',
    );

    expect(result.mode).toBe('remote-only');
    expect(result.resolvedAssets).toHaveLength(1);
    expect(result.resolvedAssets[0]?.sourceKind).toBe('explorer-page-html');
    expect(result.resolvedAssets[0]?.implementationAddress).toBe(implementationAddress);
    const remoteSol = result.detectedScope.inScope.find((path) => path.endsWith('CollateralRegistry.sol'));
    expect(remoteSol).toBeDefined();
    const remoteContent = await readFile(join(result.effectiveRepoPath, remoteSol!), 'utf-8');
    expect(remoteContent).toContain('contract CollateralRegistry');
  });

  it('fails closed when only proxy boilerplate is available for a proxy-backed asset', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    const proxyAddress = '0x00000000000000000000000000000000000000f1';
    const implementationAddress = '0x00000000000000000000000000000000000000f2';

    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) {
        return jsonResponse({
          id: 'demo',
          project: 'Demo',
          assets: [
            {
              type: 'smart_contract',
              description: 'Borrower Operations',
              url: `https://purrsec.com/address/${proxyAddress}`,
            },
          ],
        });
      }
      if (url.startsWith('https://api.hyperevmscan.io/api?module=contract&action=getsourcecode')) {
        throw new Error('deprecated');
      }
      if (url.startsWith('https://api.hyperevmscan.io/api/v2/smart-contracts/')) {
        throw new Error('missing');
      }
      if (url === `https://hyperevmscan.io/address/${proxyAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html><body>
              <div id='divImplementationAddress'><a href='/address/${implementationAddress}'>Implementation</a></div>
              <script>var editor_contractJsonData = '{"sources":{"TransparentUpgradeableProxy.sol":{"content":"pragma solidity ^0.8.0; contract TransparentUpgradeableProxy {}"}}}';</script>
            </body></html>
          `,
        } as Response;
      }
      if (url === `https://hyperevmscan.io/address/${implementationAddress}#code`) {
        return {
          ok: true,
          text: async () => `<html><body><script>var editor_contractJsonData = '{}';</script></body></html>`,
        } as Response;
      }
      throw new Error(`unexpected url ${url}`);
    });

    await expect(
      prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'audit-proxy-only'),
    ).rejects.toThrow(/could not be resolved/i);
  });

  it('fails closed when HTML source contains only proxy boilerplate plus settings metadata', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    const proxyAddress = '0x0000000000000000000000000000000000000a11';

    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) {
        return jsonResponse({
          id: 'demo',
          project: 'Demo',
          assets: [
            {
              type: 'smart_contract',
              description: 'Address Registry',
              url: `https://purrsec.com/address/${proxyAddress}`,
            },
          ],
        });
      }
      if (url.startsWith('https://api.hyperevmscan.io/api?module=contract&action=getsourcecode')) {
        throw new Error('deprecated');
      }
      if (url.startsWith('https://api.hyperevmscan.io/api/v2/smart-contracts/')) {
        throw new Error('missing');
      }
      if (url === `https://hyperevmscan.io/address/${proxyAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html><body>
              <script>
                var editor_contractJsonData = '{"language":"Solidity","sources":{"TransparentUpgradeableProxy.sol":{"content":"pragma solidity ^0.8.0; contract TransparentUpgradeableProxy {}"}},"settings":{"optimizer":{"enabled":true}}}';
              </script>
            </body></html>
          `,
        } as Response;
      }
      throw new Error(`unexpected url ${url}`);
    });

    await expect(
      prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'audit-html-proxy-with-settings'),
    ).rejects.toThrow(/could not be resolved/i);
  });

  it('fails closed when an etherscan-style backend only returns proxy source after implementation recursion fails', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    const proxyAddress = '0x0000000000000000000000000000000000000441';
    const implementationAddress = '0x0000000000000000000000000000000000000442';

    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) {
        return jsonResponse({
          id: 'demo',
          project: 'Demo',
          assets: [
            {
              type: 'smart_contract',
              description: 'Trove Manager',
              url: `https://scan.example/address/${proxyAddress}`,
            },
          ],
        });
      }
      if (url === `https://scan.example/api?module=contract&action=getsourcecode&address=${proxyAddress}`) {
        return jsonResponse({
          status: '1',
          result: [{
            ContractName: 'TransparentUpgradeableProxy',
            SourceCode: 'pragma solidity ^0.8.0; contract TransparentUpgradeableProxy {}',
            ABI: '[]',
            Proxy: '1',
            Implementation: implementationAddress,
            CompilerVersion: 'v0.8.28+commit',
          }],
        });
      }
      if (url === `https://scan.example/api?module=contract&action=getsourcecode&address=${implementationAddress}`) {
        return jsonResponse({
          status: '1',
          result: [{
            ContractName: 'TroveManager',
            SourceCode: '',
            ABI: '[]',
            Proxy: '0',
            Implementation: '',
            CompilerVersion: 'v0.8.28+commit',
          }],
        });
      }
      if (url.startsWith('https://scan.example/api/v2/smart-contracts/')) {
        throw new Error('missing');
      }
      if (url.startsWith('https://scan.example/address/')) {
        return {
          ok: false,
          status: 404,
          text: async () => 'not found',
        } as Response;
      }
      throw new Error(`unexpected url ${url}`);
    });

    await expect(
      prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'audit-etherscan-proxy-only'),
    ).rejects.toThrow(/could not be resolved/i);
  });

  it('fails closed when a blockscout backend only returns proxy source after implementation recursion fails', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    const proxyAddress = '0x0000000000000000000000000000000000000551';
    const implementationAddress = '0x0000000000000000000000000000000000000552';

    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) {
        return jsonResponse({
          id: 'demo',
          project: 'Demo',
          assets: [
            {
              type: 'smart_contract',
              description: 'Active Pool',
              url: `https://scan.example/address/${proxyAddress}`,
            },
          ],
        });
      }
      if (url.startsWith('https://scan.example/api?module=contract&action=getsourcecode')) {
        throw new Error('unsupported');
      }
      if (url === `https://scan.example/api/v2/smart-contracts/${proxyAddress}`) {
        return jsonResponse({
          name: 'TransparentUpgradeableProxy',
          is_proxy: true,
          implementation_address: implementationAddress,
          source_code: 'pragma solidity ^0.8.0; contract TransparentUpgradeableProxy {}',
          abi: [],
          compiler_version: 'v0.8.28+commit',
          file_path: 'TransparentUpgradeableProxy.sol',
        });
      }
      if (url === `https://scan.example/api/v2/smart-contracts/${implementationAddress}`) {
        return jsonResponse({
          name: 'ActivePool',
          is_proxy: false,
          implementation_address: '',
          source_code: '',
          abi: [],
          compiler_version: 'v0.8.28+commit',
          file_path: 'ActivePool.sol',
        });
      }
      if (url.startsWith('https://scan.example/address/')) {
        return {
          ok: false,
          status: 404,
          text: async () => 'not found',
        } as Response;
      }
      throw new Error(`unexpected url ${url}`);
    });

    await expect(
      prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'audit-blockscout-proxy-only'),
    ).rejects.toThrow(/could not be resolved/i);
  });

  it('fails closed when a blockscout backend returns proxy infrastructure plus support files', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    const proxyAddress = '0x0000000000000000000000000000000000000661';

    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) {
        return jsonResponse({
          id: 'demo',
          project: 'Demo',
          assets: [
            {
              type: 'smart_contract',
              description: 'Price Feed',
              url: `https://scan.example/address/${proxyAddress}`,
            },
          ],
        });
      }
      if (url.startsWith('https://scan.example/api?module=contract&action=getsourcecode')) {
        throw new Error('unsupported');
      }
      if (url === `https://scan.example/api/v2/smart-contracts/${proxyAddress}`) {
        return jsonResponse({
          name: 'TransparentUpgradeableProxy',
          is_proxy: true,
          implementation_address: '',
          abi: [],
          compiler_version: 'v0.8.28+commit',
          source_code: {
            'contracts/proxy/TransparentUpgradeableProxy.sol': {
              content: 'pragma solidity ^0.8.0; contract TransparentUpgradeableProxy {}',
            },
            'contracts/proxy/ERC1967/ERC1967Proxy.sol': {
              content: 'pragma solidity ^0.8.0; contract ERC1967Proxy {}',
            },
            'contracts/interfaces/IERC1967.sol': {
              content: 'pragma solidity ^0.8.0; interface IERC1967 {}',
            },
            'contracts/utils/Address.sol': {
              content: 'pragma solidity ^0.8.0; library Address {}',
            },
          },
        });
      }
      if (url.startsWith('https://scan.example/address/')) {
        return {
          ok: false,
          status: 404,
          text: async () => 'not found',
        } as Response;
      }
      throw new Error(`unexpected url ${url}`);
    });

    await expect(
      prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'audit-blockscout-proxy-support-only'),
    ).rejects.toThrow(/could not be resolved/i);
  });

  it('fails closed when a similar-match fallback only yields proxy boilerplate', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    const proxyAddress = '0x0000000000000000000000000000000000000111';
    const implementationAddress = '0x0000000000000000000000000000000000000222';
    const similarMatchAddress = '0x0000000000000000000000000000000000000333';

    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) {
        return jsonResponse({
          id: 'demo',
          project: 'Demo',
          assets: [
            {
              type: 'smart_contract',
              description: 'Price Feed',
              url: `https://purrsec.com/address/${proxyAddress}`,
            },
          ],
        });
      }
      if (url.startsWith('https://api.hyperevmscan.io/api?module=contract&action=getsourcecode')) {
        throw new Error('deprecated');
      }
      if (url.startsWith('https://api.hyperevmscan.io/api/v2/smart-contracts/')) {
        throw new Error('missing');
      }
      if (url === `https://hyperevmscan.io/address/${proxyAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html><body>
              <div id='divImplementationAddress'><a href='/address/${implementationAddress}'>Implementation</a></div>
            </body></html>
          `,
        } as Response;
      }
      if (url === `https://hyperevmscan.io/address/${implementationAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html><body>
              <script>var editor_contractJsonData = '{}';</script>
              <span>Similar Match: <a href='/address/${similarMatchAddress}#code'>match</a></span>
            </body></html>
          `,
        } as Response;
      }
      if (url === `https://hyperevmscan.io/address/${similarMatchAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html><body>
              <script>var editor_contractJsonData = '{"sources":{"TransparentUpgradeableProxy.sol":{"content":"pragma solidity ^0.8.0; contract TransparentUpgradeableProxy {}"}}}';</script>
            </body></html>
          `,
        } as Response;
      }
      throw new Error(`unexpected url ${url}`);
    });

    await expect(
      prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'audit-similar-proxy-only'),
    ).rejects.toThrow(/could not be resolved/i);
  });

  it('fails closed when an implementation page falls back to a proxy-only similar match', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    const proxyAddress = '0x0000000000000000000000000000000000000771';
    const implementationAddress = '0x0000000000000000000000000000000000000772';
    const similarMatchAddress = '0x0000000000000000000000000000000000000773';

    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) {
        return jsonResponse({
          id: 'demo',
          project: 'Demo',
          assets: [
            {
              type: 'smart_contract',
              description: 'feUSD',
              url: `https://purrsec.com/address/${proxyAddress}`,
            },
          ],
        });
      }
      if (url.startsWith('https://api.hyperevmscan.io/api?module=contract&action=getsourcecode')) {
        throw new Error('deprecated');
      }
      if (url.startsWith('https://api.hyperevmscan.io/api/v2/smart-contracts/')) {
        throw new Error('missing');
      }
      if (url === `https://hyperevmscan.io/address/${proxyAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html><body>
              <div id='divImplementationAddress'><a href='/address/${implementationAddress}'>Implementation</a></div>
            </body></html>
          `,
        } as Response;
      }
      if (url === `https://hyperevmscan.io/address/${implementationAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html><body>
              <script>var editor_contractJsonData = '{}';</script>
              <span>Similar Match: <a href='/address/${similarMatchAddress}#code'>match</a></span>
            </body></html>
          `,
        } as Response;
      }
      if (url === `https://hyperevmscan.io/address/${similarMatchAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html><body>
              <script>var editor_contractJsonData = '{"sources":{"contracts/proxy/TransparentUpgradeableProxy.sol":{"content":"pragma solidity ^0.8.0; contract TransparentUpgradeableProxy {}"},"contracts/utils/Address.sol":{"content":"pragma solidity ^0.8.0; library Address {}"}}}';</script>
            </body></html>
          `,
        } as Response;
      }
      throw new Error(`unexpected url ${url}`);
    });

    await expect(
      prepareImmunefiCodebase('https://immunefi.com/bug-bounty/demo/scope/', repo, 'audit-implementation-similar-proxy-only'),
    ).rejects.toThrow(/could not be resolved/i);
  });

  it('follows similar-match pages instead of accepting empty {} payloads as source', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');
    const proxyAddress = '0x00000000000000000000000000000000000000c1';
    const implementationAddress = '0x00000000000000000000000000000000000000d2';
    const similarMatchAddress = '0x00000000000000000000000000000000000000e3';

    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) {
        return jsonResponse({
          id: 'demo',
          project: 'Demo',
          assets: [
            {
              type: 'smart_contract',
              description: 'Borrower Operations',
              url: `https://purrsec.com/address/${proxyAddress}`,
            },
          ],
        });
      }
      if (url.startsWith('https://api.hyperevmscan.io/api?module=contract&action=getsourcecode')) {
        throw new Error('deprecated');
      }
      if (url.startsWith('https://api.hyperevmscan.io/api/v2/smart-contracts/')) {
        throw new Error('missing');
      }
      if (url === `https://hyperevmscan.io/address/${proxyAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html><body>
              <div id='divImplementationAddress'><a href='/address/${implementationAddress}'>Implementation</a></div>
            </body></html>
          `,
        } as Response;
      }
      if (url === `https://hyperevmscan.io/address/${implementationAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html><body>
              <script>var editor_contractJsonData = '{}';</script>
              <span>Similar Match: <a href='/address/${similarMatchAddress}#code'>match</a></span>
            </body></html>
          `,
        } as Response;
      }
      if (url === `https://hyperevmscan.io/address/${similarMatchAddress}#code`) {
        return {
          ok: true,
          text: async () => `
            <html><body>
              <h6>Contract Name</h6><h4>BorrowerOperations</h4>
              <script>var editor_contractJsonData = '{"sources":{"src/BorrowerOperations.sol":{"content":"pragma solidity ^0.8.0; contract BorrowerOperations {}"}}}';</script>
            </body></html>
          `,
        } as Response;
      }
      throw new Error(`unexpected url ${url}`);
    });

    const result = await prepareImmunefiCodebase(
      'https://immunefi.com/bug-bounty/demo/scope/',
      repo,
      'audit-similar-match',
    );

    expect(result.resolvedAssets).toHaveLength(1);
    const remoteSol = result.detectedScope.inScope.find((path) => path.endsWith('BorrowerOperations.sol'));
    expect(remoteSol).toBeDefined();
    const remoteContent = await readFile(join(result.effectiveRepoPath, remoteSol!), 'utf-8');
    expect(remoteContent).toContain('contract BorrowerOperations');
  });

  it('keeps duplicate asset labels in separate remote folders', async () => {
    const repo = await setupTempRepo('argus-immunefi-acq-');

    installFetchMock(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/project/demo.json')) {
        return jsonResponse({
          id: 'demo',
          project: 'Demo',
          assets: [
            {
              type: 'smart_contract',
              description: 'Borrower Operations',
              url: 'https://scan.example/address/0x00000000000000000000000000000000000000a1',
            },
            {
              type: 'smart_contract',
              description: 'Borrower Operations',
              url: 'https://scan.example/address/0x00000000000000000000000000000000000000b2',
            },
          ],
        });
      }
      if (url.startsWith('https://scan.example/api?module=contract&action=getsourcecode')) {
        if (url.endsWith('00a1')) {
          return jsonResponse({
            status: '1',
            result: [{
              ContractName: 'BorrowerOperationsA',
              SourceCode: 'pragma solidity ^0.8.0; contract BorrowerOperationsA {}',
              ABI: '[]',
              Proxy: '0',
              Implementation: '',
              CompilerVersion: 'v0.8.28+commit',
            }],
          });
        }
        if (url.endsWith('00b2')) {
          return jsonResponse({
            status: '1',
            result: [{
              ContractName: 'BorrowerOperationsB',
              SourceCode: 'pragma solidity ^0.8.0; contract BorrowerOperationsB {}',
              ABI: '[]',
              Proxy: '0',
              Implementation: '',
              CompilerVersion: 'v0.8.28+commit',
            }],
          });
        }
      }
      throw new Error(`unexpected url ${url}`);
    });

    const result = await prepareImmunefiCodebase(
      'https://immunefi.com/bug-bounty/demo/scope/',
      repo,
      'audit-duplicate-labels',
    );

    expect(result.resolvedAssets).toHaveLength(2);
    const allPaths = result.resolvedAssets.flatMap((asset) => asset.files);
    expect(new Set(allPaths).size).toBe(allPaths.length);
  });
});
