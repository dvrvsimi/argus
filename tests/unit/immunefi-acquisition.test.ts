import { mkdtemp, mkdir, rm, writeFile, readFile } from 'fs/promises';
import { tmpdir } from 'os';
import { basename, join } from 'path';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  normalizeAcquisitionRelativePath,
  prepareImmunefiCodebase as prepareImmunefiCodebaseImpl,
} from '../../src/acquisition/immunefi.js';
import { acquiredCodeDir } from '../../src/runtime/paths.js';
import { TargetInspectionBroker } from '../../src/inspection/target-inspection.js';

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

  afterEach(async () => {
    if (fetchMock) vi.unstubAllGlobals();
    delete process.env.ARGUS_RUNTIME_ROOT;
    if (runtimeRoot) await rm(runtimeRoot, { recursive: true, force: true });
    for (const root of syntheticAcquisitionRoots.splice(0)) {
      await rm(root, { recursive: true, force: true });
    }
    runtimeRoot = undefined;
    fetchMock = undefined;
  });

  async function setupTempRepo(prefix: string): Promise<string> {
    runtimeRoot = await mkdtemp(join(tmpdir(), prefix));
    process.env.ARGUS_RUNTIME_ROOT = runtimeRoot;
    const repo = join(runtimeRoot, 'repo');
    await mkdir(repo, { recursive: true });
    return repo;
  }

  function installFetchMock(impl: Parameters<typeof vi.fn>[0]): void {
    fetchMock = vi.fn(impl);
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
