import { bytesToHex, sha256Bytes } from './primitives';

export const ARCHITECT_HANDLE = 'iO33' as const;
export const ARCHITECT_BTC_ADDRESS = '1AK9GWDLoddK9gv89o8YVjz4mLrgFjVyZC' as const;

const BASE58_ALPHABET =
  '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

const BASE58_MAP = new Map<string, bigint>(
  Array.from(BASE58_ALPHABET).map((ch, idx) => [ch, BigInt(idx)])
);

export interface Base58CheckResult {
  valid: boolean;
  address: string;
  network: 'mainnet' | 'testnet' | 'unknown';
  addressType: 'P2PKH' | 'P2SH' | 'unknown';
  versionByteHex: string;
  hash160Hex: string;
  checksumHex: string;
  expectedChecksumHex: string;
  byteLength: number;
  error?: string;
}

/**
 * Decodes a Base58 string into its exact big-endian byte representation,
 * preserving leading '1' characters as 0x00 bytes per Bitcoin Base58Check rules.
 */
export function decodeBase58(input: string): Uint8Array {
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    throw new Error('Empty Base58 input');
  }

  let leadingZeros = 0;
  while (leadingZeros < trimmed.length && trimmed[leadingZeros] === '1') {
    leadingZeros++;
  }

  let acc = 0n;
  for (let i = 0; i < trimmed.length; i++) {
    const digit = BASE58_MAP.get(trimmed[i]);
    if (digit === undefined) {
      throw new Error(`Invalid Base58 character "${trimmed[i]}" at index ${i}`);
    }
    acc = acc * 58n + digit;
  }

  const body: number[] = [];
  while (acc > 0n) {
    body.push(Number(acc & 0xffn));
    acc >>= 8n;
  }
  body.reverse();

  const out = new Uint8Array(leadingZeros + body.length);
  out.set(body, leadingZeros);
  return out;
}

/**
 * Performs strict Bitcoin Base58Check validation:
 *  1. Decodes Base58 alphabet with leading-zero preservation
 *  2. Enforces exact 25-byte payload (1 version + 20 hash160 + 4 checksum)
 *  3. Computes double-SHA-256: SHA256(SHA256(payload[0..21]))[0..4]
 *  4. Verifies exact 32-bit checksum equality and classifies version byte
 */
export function validateBase58CheckBtcAddress(address: string): Base58CheckResult {
  const clean = address.trim();
  try {
    const decoded = decodeBase58(clean);
    if (decoded.length !== 25) {
      return {
        valid: false,
        address: clean,
        network: 'unknown',
        addressType: 'unknown',
        versionByteHex: '',
        hash160Hex: '',
        checksumHex: '',
        expectedChecksumHex: '',
        byteLength: decoded.length,
        error: `Invalid decoded length: expected 25 bytes, got ${decoded.length}`,
      };
    }

    const payload = decoded.subarray(0, 21);
    const checksum = decoded.subarray(21, 25);
    const firstHash = sha256Bytes(payload);
    const doubleHash = sha256Bytes(firstHash);
    const expectedChecksum = doubleHash.subarray(0, 4);

    let checksumMatch = true;
    for (let i = 0; i < 4; i++) {
      if (checksum[i] !== expectedChecksum[i]) {
        checksumMatch = false;
        break;
      }
    }

    const version = payload[0];
    let network: Base58CheckResult['network'] = 'unknown';
    let addressType: Base58CheckResult['addressType'] = 'unknown';
    if (version === 0x00) {
      network = 'mainnet';
      addressType = 'P2PKH';
    } else if (version === 0x05) {
      network = 'mainnet';
      addressType = 'P2SH';
    } else if (version === 0x6f) {
      network = 'testnet';
      addressType = 'P2PKH';
    } else if (version === 0xc4) {
      network = 'testnet';
      addressType = 'P2SH';
    }

    const valid = checksumMatch && network !== 'unknown';
    return {
      valid,
      address: clean,
      network,
      addressType,
      versionByteHex: '0x' + version.toString(16).padStart(2, '0'),
      hash160Hex: bytesToHex(payload.subarray(1, 21)),
      checksumHex: bytesToHex(checksum),
      expectedChecksumHex: bytesToHex(expectedChecksum),
      byteLength: decoded.length,
      error: !checksumMatch
        ? 'Double-SHA-256 Base58Check checksum mismatch'
        : network === 'unknown'
          ? `Unsupported version byte 0x${version.toString(16).padStart(2, '0')}`
          : undefined,
    };
  } catch (err) {
    return {
      valid: false,
      address: clean,
      network: 'unknown',
      addressType: 'unknown',
      versionByteHex: '',
      hash160Hex: '',
      checksumHex: '',
      expectedChecksumHex: '',
      byteLength: 0,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
