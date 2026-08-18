/**
 * Minimal Keccak-256 (Ethereum flavor — original Keccak padding 0x01, NOT the
 * SHA-3 0x06 domain byte) used for fork-identity code hashes and function
 * selectors (roadmap §6.2/§6.3). Implemented here to avoid a new dependency
 * for one hash function; pinned against public test vectors in
 * tests/unit/fork-proof.test.ts (empty-input digest, EIP-1967 slot
 * derivation, ERC-20 transfer selector).
 */

const MASK64 = (1n << 64n) - 1n;

// Rotation offsets r[x][y] (Keccak reference table).
const ROT: ReadonlyArray<readonly number[]> = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];

// Round constants for the 24 rounds of Keccak-f[1600].
const RC: readonly bigint[] = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

function rotl64(value: bigint, shift: number): bigint {
  if (shift === 0) return value;
  const s = BigInt(shift);
  return ((value << s) | (value >> (64n - s))) & MASK64;
}

function keccakF1600(state: bigint[]): void {
  for (const rc of RC) {
    // θ step
    const c: bigint[] = new Array<bigint>(5);
    for (let x = 0; x < 5; x++) {
      c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
      for (let y = 0; y < 5; y++) state[x + 5 * y] ^= d;
    }
    // ρ and π steps
    const b: bigint[] = new Array<bigint>(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[x + 5 * y], ROT[x][y]);
      }
    }
    // χ step
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        state[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y] & MASK64) & b[((x + 2) % 5) + 5 * y]);
      }
    }
    // ι step
    state[0] ^= rc;
  }
}

const RATE_BYTES = 136; // 1088-bit rate for Keccak-256

/**
 * Keccak-256 digest of `data` as a Buffer. Uses the original Keccak padding
 * (0x01 … 0x80), matching Ethereum's `keccak256` builtin.
 */
export function keccak256(data: Buffer | string): Buffer {
  const bytes = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;

  // Multi-rate padding: 0x01, zeros to the rate boundary, final bit 0x80.
  const paddedLength = Math.max(
    RATE_BYTES,
    Math.ceil((bytes.length + 1) / RATE_BYTES) * RATE_BYTES,
  );
  const padded = Buffer.alloc(paddedLength);
  bytes.copy(padded);
  padded[bytes.length] |= 0x01;
  padded[paddedLength - 1] |= 0x80;

  const state: bigint[] = new Array<bigint>(25).fill(0n);
  for (let offset = 0; offset < paddedLength; offset += RATE_BYTES) {
    for (let lane = 0; lane < RATE_BYTES / 8; lane++) {
      state[lane] ^= padded.readBigUInt64LE(offset + lane * 8);
    }
    keccakF1600(state);
  }

  const out = Buffer.alloc(32);
  for (let lane = 0; lane < 4; lane++) {
    out.writeBigUInt64LE(state[lane], lane * 8);
  }
  return out;
}

/** Keccak-256 digest as a 0x-prefixed hex string. Accepts utf8 text or 0x-hex input. */
export function keccak256Hex(data: string): string {
  const buffer = data.startsWith('0x') && /^0x(?:[0-9a-fA-F]{2})*$/.test(data)
    ? Buffer.from(data.slice(2), 'hex')
    : Buffer.from(data, 'utf8');
  return `0x${keccak256(buffer).toString('hex')}`;
}

/** 4-byte function selector for a canonical signature like `transfer(address,uint256)`. */
export function functionSelector(signature: string): string {
  return keccak256Hex(signature).slice(0, 10);
}
