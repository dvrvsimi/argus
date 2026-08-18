/**
 * Fork-identity preflight (roadmap §6.2).
 *
 * Before any PoC execution, Argus verifies that the configured fork is the
 * chain/block it claims to be and that every configured target carries the
 * expected deployed code — a PoC that ran against the wrong chain, the wrong
 * block, an undeployed address, or a target unrelated to the finding is
 * INCONCLUSIVE (stage 'fork-preflight'), never a proof.
 *
 * The JSON-RPC client is a small injectable seam: production uses
 * {@link createHttpJsonRpcClient} over the configured endpoint; tests inject
 * fakes — no live RPC is ever required.
 *
 * `rpcFingerprint` is a non-secret RPC identity fingerprint (sha256 of
 * host + chainId): it lets two proofs be compared for endpoint identity
 * without ever recording the credential-bearing URL.
 */

import { createHash } from 'crypto';

import { keccak256Hex } from '../utils/keccak.js';
import type { SecretValue } from '../utils/secrets.js';

// ─── Types (roadmap §6.2) ───────────────────────────────────────────────────

export type ForkTargetRole = 'primary-target' | 'proxy' | 'implementation' | 'asset';

export interface ForkIdentityTarget {
  role: ForkTargetRole;
  address: string;
  /** keccak256 of the deployed bytecode at the configured block. */
  codeHash: string;
  /** EIP-1967 implementation address when the target is a proxy. */
  implementation?: string;
}

export interface ForkIdentity {
  chainId: number;
  blockNumber: number;
  blockHash: string;
  /** sha256 over `<rpc-host>#<chainId>` — never the credential-bearing URL. */
  rpcFingerprint: string;
  targets: ForkIdentityTarget[];
}

/** Minimal async JSON-RPC seam. Implementations must return `result` or throw. */
export interface ForkJsonRpcClient {
  call(method: string, params: unknown[]): Promise<unknown>;
}

export type ForkPreflightResult =
  | { ok: true; identity: ForkIdentity }
  | { ok: false; reason: string };

/** Finding shape the preflight needs for target relatedness (PoCFinding-compatible). */
export interface ForkPreflightFinding {
  location: { file: string; function?: string };
  exploit_path: {
    entry_point: string;
    sink_operation: string;
    data_flow: Array<{ function_signature: string; location: string }>;
  };
}

export interface ForkPreflightConfig {
  chainId: number;
  blockNumber: number;
  /** Configured addresses keyed by human-readable name. */
  addresses: Record<string, string>;
  /**
   * Optional expected code hashes (keccak256 of deployed bytecode), keyed by
   * address (lowercase). When supplied for an address, a mismatch is
   * inconclusive ('unexpected codeHash', §6.2).
   */
  expectedCodeHashes?: Record<string, string>;
}

// ─── HTTP client (production path) ──────────────────────────────────────────

/**
 * JSON-RPC over HTTP POST. The URL stays inside the SecretValue; only parsed
 * response payloads flow out. No retries — a preflight transport failure is
 * inconclusive, and callers decide whether to retry the whole attempt.
 */
export function createHttpJsonRpcClient(rpcUrl: SecretValue): ForkJsonRpcClient {
  let nextId = 0;
  return {
    async call(method, params) {
      const response = await fetch(rpcUrl.expose(), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++nextId, method, params }),
      });
      if (!response.ok) {
        throw new Error(`RPC ${method} returned HTTP ${response.status}`);
      }
      const payload = await response.json() as {
        result?: unknown;
        error?: { code?: number; message?: string };
      };
      if (payload.error) {
        throw new Error(`RPC ${method} error ${payload.error.code ?? ''}: ${payload.error.message ?? 'unknown'}`);
      }
      return payload.result;
    },
  };
}

/**
 * Non-secret RPC endpoint identity: sha256 over `<host>#<chainId>`. The full
 * URL (which commonly embeds an API key in the path) is never hashed into or
 * recoverable from the fingerprint.
 */
export function rpcFingerprintFor(rpcUrl: SecretValue, chainId: number): string {
  let host = 'unknown';
  try {
    host = new URL(rpcUrl.expose()).host;
  } catch {
    // validatePoCConfig already rejects unparseable URLs; stay defensive.
  }
  return createHash('sha256').update(`${host}#${chainId}`).digest('hex');
}

// ─── EIP-1967 proxy resolution ──────────────────────────────────────────────

/** bytes32(uint256(keccak256('eip1967.proxy.implementation')) - 1). */
export const EIP1967_IMPLEMENTATION_SLOT =
  '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';

const ZERO_WORD = `0x${'0'.repeat(64)}`;

// ─── Preflight ──────────────────────────────────────────────────────────────

// Mirrors the token heuristic in buildTemplateParams: token-named config
// entries are tracked assets (implicitly finding-related as affected assets).
const ASSET_NAME_PATTERN = /token|erc20|usdc|usdt|dai|weth|wbtc/i;

/**
 * A configured address is related to the finding when a meaningful name token
 * appears in the finding's cited file/function/entry-point/data-flow text, or
 * the entry is an asset (tracked token). A configured address unrelated to
 * the finding makes the preflight inconclusive (§6.2) — a fork bound to the
 * wrong contract cannot prove this claim.
 */
export function addressRelatesToFinding(name: string, finding: ForkPreflightFinding): boolean {
  if (ASSET_NAME_PATTERN.test(name)) return true;
  const haystack = [
    finding.location.file,
    finding.location.function ?? '',
    finding.exploit_path.entry_point,
    finding.exploit_path.sink_operation,
    ...finding.exploit_path.data_flow.map((step) => `${step.function_signature} ${step.location}`),
  ].join(' ').toLowerCase();
  return name
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((token) => token.length >= 3)
    .some((token) => haystack.includes(token));
}

function parseHexQuantity(value: unknown): number | null {
  if (typeof value !== 'string' || !/^0x[0-9a-fA-F]+$/.test(value)) return null;
  const parsed = Number.parseInt(value, 16);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

function asBlockHash(value: unknown): string | null {
  return typeof value === 'string' && /^0x[0-9a-fA-F]{64}$/.test(value) ? value : null;
}

/** JSON-RPC bytecode must be a non-empty, whole-byte hex string. In
 * particular, malformed values such as `0x0` must not be hashed as UTF-8 by
 * the generic Keccak helper and mistaken for deployed code. */
function asDeployedBytecode(value: unknown): string | null {
  return typeof value === 'string' && /^0x(?:[0-9a-fA-F]{2})+$/.test(value)
    ? value
    : null;
}

/**
 * Verify chain/block/code identity of the configured fork BEFORE execution
 * (§6.2). Never throws: every mismatch, transport failure, or malformed
 * response is `{ ok: false }` — the caller records inconclusive/fork-preflight.
 */
export async function performForkPreflight(
  config: ForkPreflightConfig,
  finding: ForkPreflightFinding,
  client: ForkJsonRpcClient,
  rpcUrl: SecretValue,
): Promise<ForkPreflightResult> {
  const blockTag = `0x${config.blockNumber.toString(16)}`;
  const fail = (reason: string): ForkPreflightResult => ({ ok: false, reason });

  let chainIdHex: unknown;
  let block: unknown;
  try {
    chainIdHex = await client.call('eth_chainId', []);
    block = await client.call('eth_getBlockByNumber', [blockTag, false]);
  } catch (error) {
    return fail(`fork preflight RPC failed: ${error instanceof Error ? error.message : String(error)}`);
  }

  const chainId = parseHexQuantity(chainIdHex);
  if (chainId === null) return fail('fork preflight: eth_chainId returned an unparseable value');
  if (chainId !== config.chainId) {
    return fail(`fork preflight: RPC chain id ${chainId} != configured chain id ${config.chainId}`);
  }

  if (block === null || typeof block !== 'object') {
    return fail(`fork preflight: configured block ${config.blockNumber} is not available on this RPC (pruned or wrong endpoint)`);
  }
  const blockHash = asBlockHash((block as { hash?: unknown }).hash);
  const blockNumber = parseHexQuantity((block as { number?: unknown }).number);
  if (!blockHash || blockNumber !== config.blockNumber) {
    return fail(`fork preflight: RPC returned a malformed or mismatched block for ${config.blockNumber}`);
  }

  const entries = Object.entries(config.addresses);
  if (entries.length === 0) {
    return fail('fork preflight: no configured addresses — a fork proof needs at least one finding-related target');
  }

  const targets: ForkIdentityTarget[] = [];
  for (const [name, address] of entries) {
    if (!addressRelatesToFinding(name, finding)) {
      return fail(`fork preflight: configured address ${JSON.stringify(name)} (${address}) is unrelated to the finding`);
    }
    let code: unknown;
    try {
      code = await client.call('eth_getCode', [address, blockTag]);
    } catch (error) {
      return fail(`fork preflight: eth_getCode failed for ${JSON.stringify(name)}: ${error instanceof Error ? error.message : String(error)}`);
    }
    const deployedCode = asDeployedBytecode(code);
    if (!deployedCode) {
      return fail(`fork preflight: no deployed code at ${JSON.stringify(name)} (${address}) at block ${config.blockNumber}`);
    }
    const codeHash = keccak256Hex(deployedCode);
    const expected = config.expectedCodeHashes?.[address.toLowerCase()];
    if (expected && expected.toLowerCase() !== codeHash.toLowerCase()) {
      return fail(`fork preflight: unexpected code hash at ${JSON.stringify(name)} (${address}) — deployed bytecode changed`);
    }

    // EIP-1967: a nonzero implementation slot makes this a proxy; the
    // implementation must itself carry code at the fork block.
    let implementation: string | undefined;
    try {
      const slotValue = await client.call('eth_getStorageAt', [address, EIP1967_IMPLEMENTATION_SLOT, blockTag]);
      if (typeof slotValue === 'string' && /^0x[0-9a-fA-F]{64}$/.test(slotValue) && slotValue.toLowerCase() !== ZERO_WORD) {
        const candidate = `0x${slotValue.slice(-40)}`;
        const implCode = await client.call('eth_getCode', [candidate, blockTag]);
        const deployedImplementationCode = asDeployedBytecode(implCode);
        if (!deployedImplementationCode) {
          return fail(`fork preflight: unresolved proxy ${JSON.stringify(name)} (${address}) — EIP-1967 implementation ${candidate} has no code at block ${config.blockNumber}`);
        }
        implementation = candidate;
        targets.push({ role: 'implementation', address: candidate, codeHash: keccak256Hex(deployedImplementationCode) });
      }
    } catch (error) {
      return fail(`fork preflight: eth_getStorageAt failed for ${JSON.stringify(name)}: ${error instanceof Error ? error.message : String(error)}`);
    }

    const role: ForkTargetRole = implementation
      ? 'proxy'
      : ASSET_NAME_PATTERN.test(name)
        ? 'asset'
        : 'primary-target';
    targets.push({ role, address, codeHash, ...(implementation ? { implementation } : {}) });
  }

  if (!targets.some((target) => target.role === 'primary-target' || target.role === 'proxy')) {
    return fail('fork preflight: configured addresses include assets but no finding-related primary target');
  }

  return {
    ok: true,
    identity: {
      chainId,
      blockNumber: config.blockNumber,
      blockHash,
      rpcFingerprint: rpcFingerprintFor(rpcUrl, chainId),
      targets,
    },
  };
}
