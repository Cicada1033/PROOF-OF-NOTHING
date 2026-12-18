/**
 * Cryptographic Forensic Audit Utilities:
 *  1. All 14 ANSI X9.62 binary-field curve seeds embedding ASCII "MinghuaQu" (4D696E676875615175)
 *  2. Schnorr NIZK discrete-log proof generator & verifier for embedded ASCII signatures
 *  3. Interactive IEEE 1363 Fake Seed Forger (demonstrating arbitrary-input loophole)
 *  4. POSIX lrand48()/drand48() 48-bit LCG Timestamp Simulator (Oct 2026 Claude claim mechanics)
 *  5. Live FIPS 186-2 / IEEE 1363 NIST Prime Curve Derivation Verifier (P-192..P-521)
 */

import { bytesToHex, hexToBytes, sha1Bytes, sha1Hex, sha256Hex } from './primitives';

export const MINGHUA_ASCII = 'MinghuaQu';
export const MINGHUA_HEX = '4D696E676875615175';

export interface AnsiSeedRecord {
  curve: string;
  oid: string;
  field: string;
  alignment: 'byte-aligned' | 'nibble-shifted';
  seedHex: string;
  nibbleOffset: number;
}

export const ANSI_X962_MINGHUA_SEEDS: AnsiSeedRecord[] = [
  { curve: 'c2pnb163v3', oid: '1.2.840.10045.3.0.3', field: 'GF(2^163)', alignment: 'byte-aligned', seedHex: '50CBF1D95CA94D696E676875615175F16A36A3B8', nibbleOffset: 12 },
  { curve: 'c2tnb239v1', oid: '1.2.840.10045.3.0.11', field: 'GF(2^239)', alignment: 'byte-aligned', seedHex: 'D34B9A4D696E676875615175CA71B920BFEFB05D', nibbleOffset: 6 },
  { curve: 'c2tnb239v3', oid: '1.2.840.10045.3.0.13', field: 'GF(2^239)', alignment: 'byte-aligned', seedHex: '9E076F4D696E676875615175E11E9FDD77F92041', nibbleOffset: 6 },
  { curve: 'c2onb239v4', oid: '1.2.840.10045.3.0.14', field: 'GF(2^239)', alignment: 'byte-aligned', seedHex: 'F851638CFA4D696E67687561517556513841BFAC', nibbleOffset: 10 },
  { curve: 'c2onb239v5', oid: '1.2.840.10045.3.0.15', field: 'GF(2^239)', alignment: 'byte-aligned', seedHex: '2C04F44D696E676875615175C586B41F6CA150C9', nibbleOffset: 6 },
  { curve: 'c2pnb163v1', oid: '1.2.840.10045.3.0.1', field: 'GF(2^163)', alignment: 'nibble-shifted', seedHex: 'D2C0FB15760860DEF1EEF4D696E6768756151754', nibbleOffset: 21 },
  { curve: 'c2pnb163v2', oid: '1.2.840.10045.3.0.2', field: 'GF(2^163)', alignment: 'nibble-shifted', seedHex: '53814C050D44D696E67687561517580CA4E29FFD', nibbleOffset: 11 },
  { curve: 'c2tnb191v1', oid: '1.2.840.10045.3.0.5', field: 'GF(2^191)', alignment: 'nibble-shifted', seedHex: '4E13CA542744D696E67687561517552F279A8C84', nibbleOffset: 11 },
  { curve: 'c2tnb191v2', oid: '1.2.840.10045.3.0.6', field: 'GF(2^191)', alignment: 'nibble-shifted', seedHex: '0871EF2FEF24D696E6768756151758BEE0D95C15', nibbleOffset: 11 },
  { curve: 'c2tnb191v3', oid: '1.2.840.10045.3.0.7', field: 'GF(2^191)', alignment: 'nibble-shifted', seedHex: 'E053512DC684D696E676875615175067AE786D1F', nibbleOffset: 11 },
  { curve: 'c2onb191v4', oid: '1.2.840.10045.3.0.8', field: 'GF(2^191)', alignment: 'nibble-shifted', seedHex: 'A399387EAE54D696E6768756151750E58B416D57', nibbleOffset: 11 },
  { curve: 'c2onb191v5', oid: '1.2.840.10045.3.0.9', field: 'GF(2^191)', alignment: 'nibble-shifted', seedHex: '2D88F7BC545794D696E676875615175973391555', nibbleOffset: 13 },
  { curve: 'c2tnb239v2', oid: '1.2.840.10045.3.0.12', field: 'GF(2^239)', alignment: 'nibble-shifted', seedHex: '2AA6982FDFA4D696E676875615175D266727277D', nibbleOffset: 11 },
  { curve: 'c2tnb359v1', oid: '1.2.840.10045.3.0.18', field: 'GF(2^359)', alignment: 'nibble-shifted', seedHex: '2B354920B724D696E67687561517585BA1332DC6', nibbleOffset: 11 },
];

export interface ExtractedSignature {
  found: boolean;
  nibbleOffset: number;
  bitShift: number;
  alignment: 'byte-aligned' | 'nibble-shifted';
  prefixHex: string;
  matchedHex: string;
  suffixHex: string;
  decodedAscii: string;
  byteTable: Array<{ char: string; hex: string; binary: string }>;
}

export function extractAsciiSignature(seedHex: string, targetHex = MINGHUA_HEX): ExtractedSignature {
  const upper = seedHex.toUpperCase();
  const target = targetHex.toUpperCase();
  const idx = upper.indexOf(target);
  if (idx === -1) {
    return {
      found: false,
      nibbleOffset: -1,
      bitShift: -1,
      alignment: 'byte-aligned',
      prefixHex: upper,
      matchedHex: '',
      suffixHex: '',
      decodedAscii: '',
      byteTable: [],
    };
  }
  const bytes = hexToBytes(target);
  let decodedAscii = '';
  const byteTable: Array<{ char: string; hex: string; binary: string }> = [];
  for (let i = 0; i < bytes.length; i++) {
    const ch = String.fromCharCode(bytes[i]);
    decodedAscii += ch;
    byteTable.push({
      char: ch,
      hex: bytes[i].toString(16).toUpperCase().padStart(2, '0'),
      binary: bytes[i].toString(2).padStart(8, '0'),
    });
  }
  const alignment = idx % 2 === 0 ? 'byte-aligned' : 'nibble-shifted';
  const bitShift = (upper.length - idx - target.length) * 4;
  return {
    found: true,
    nibbleOffset: idx,
    bitShift,
    alignment,
    prefixHex: upper.slice(0, idx),
    matchedHex: upper.slice(idx, idx + target.length),
    suffixHex: upper.slice(idx + target.length),
    decodedAscii,
    byteTable,
  };
}

// ============================================================================
// Schnorr NIZK Proof for Embedded ASCII Signatures (Port of README Script 1)
// ============================================================================

const SCHNORR_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SCHNORR_G = 2n;
const TARGET_INT = 0x4d696e676875615175n; // "MinghuaQu" (72 bits)
const TARGET_BITS = 72n;

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base: bigint, exp: bigint, m: bigint): bigint {
  let res = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) res = (res * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return res;
}

function bigIntTo32Bytes(v: bigint): Uint8Array {
  const hex = mod(v, 1n << 256n).toString(16).padStart(64, '0');
  return hexToBytes(hex);
}

function schnorrFiatShamirChallenge(
  g: bigint,
  y: bigint,
  r: bigint,
  seedInt: bigint,
  targetInt: bigint
): bigint {
  const buf = new Uint8Array(32 * 5);
  buf.set(bigIntTo32Bytes(g), 0);
  buf.set(bigIntTo32Bytes(y), 32);
  buf.set(bigIntTo32Bytes(r), 64);
  buf.set(bigIntTo32Bytes(seedInt), 96);
  buf.set(bigIntTo32Bytes(targetInt), 128);
  const digestHex = sha256Hex(buf);
  return BigInt('0x' + digestHex) % (SCHNORR_P - 1n);
}

export interface MinghuaSchnorrProof {
  curve: string;
  seedHex: string;
  shiftBits: number;
  statementYHex: string;
  commitmentRHex: string;
  challengeCHex: string;
  responseSHex: string;
}

export function generateMinghuaSchnorrZkp(
  curve: string,
  seedHex: string,
  deterministicNonceHex?: string
): MinghuaSchnorrProof {
  const seedInt = BigInt('0x' + seedHex);
  const seedBits = BigInt(seedHex.length * 4);
  const mask = (1n << TARGET_BITS) - 1n;
  let shiftK: bigint | null = null;
  for (let k = 0n; k <= seedBits - TARGET_BITS; k += 4n) {
    if (((seedInt >> k) & mask) === TARGET_INT) {
      shiftK = k;
      break;
    }
  }
  if (shiftK === null) {
    throw new Error(`Target ASCII "MinghuaQu" not found in ${curve}`);
  }

  const witnessW = mod(seedInt - (TARGET_INT << shiftK), SCHNORR_P - 1n);
  const statementY = modPow(SCHNORR_G, witnessW, SCHNORR_P);

  let nonceV: bigint;
  if (deterministicNonceHex) {
    nonceV = mod(BigInt('0x' + deterministicNonceHex), SCHNORR_P - 2n) + 1n;
  } else {
    const rand = new Uint8Array(32);
    crypto.getRandomValues(rand);
    nonceV = mod(BigInt('0x' + bytesToHex(rand)), SCHNORR_P - 2n) + 1n;
  }

  const commitmentR = modPow(SCHNORR_G, nonceV, SCHNORR_P);
  const challengeC = schnorrFiatShamirChallenge(SCHNORR_G, statementY, commitmentR, seedInt, TARGET_INT);
  const responseS = mod(nonceV + challengeC * witnessW, SCHNORR_P - 1n);

  return {
    curve,
    seedHex: seedHex.toUpperCase(),
    shiftBits: Number(shiftK),
    statementYHex: statementY.toString(16).padStart(64, '0'),
    commitmentRHex: commitmentR.toString(16).padStart(64, '0'),
    challengeCHex: challengeC.toString(16).padStart(64, '0'),
    responseSHex: responseS.toString(16).padStart(64, '0'),
  };
}

export function verifyMinghuaSchnorrZkp(proof: MinghuaSchnorrProof): boolean {
  const seedInt = BigInt('0x' + proof.seedHex);
  const y = BigInt('0x' + proof.statementYHex);
  const r = BigInt('0x' + proof.commitmentRHex);
  const s = BigInt('0x' + proof.responseSHex);
  const c = schnorrFiatShamirChallenge(SCHNORR_G, y, r, seedInt, TARGET_INT);
  const lhs = modPow(SCHNORR_G, s, SCHNORR_P);
  const rhs = mod(r * modPow(y, c, SCHNORR_P), SCHNORR_P);
  return lhs === rhs;
}

// ============================================================================
// Interactive Fake Seed Forger (Demonstrating IEEE 1363 Loophole)
// ============================================================================

export interface ForgedSeedResult {
  asciiPayload: string;
  payloadHex: string;
  alignment: 'byte-aligned' | 'nibble-shifted';
  nibbleOffset: number;
  forgedSeedHex: string;
  prefixHex: string;
  embeddedHex: string;
  suffixHex: string;
  sha1DigestHex: string;
  counterUsed: number;
}

export function forgeAsciiSeed(
  asciiPayload: string,
  alignment: 'byte-aligned' | 'nibble-shifted',
  counter = 0
): ForgedSeedResult {
  const cleaned = asciiPayload.slice(0, 14) || 'MinghuaQu';
  const payloadBytes = new Uint8Array(cleaned.length);
  for (let i = 0; i < cleaned.length; i++) {
    payloadBytes[i] = cleaned.charCodeAt(i) & 0x7f;
  }
  const payloadHex = bytesToHex(payloadBytes).toUpperCase();
  const totalNibbles = 40; // 160-bit seed = 40 hex nibbles
  const available = totalNibbles - payloadHex.length;

  // Deterministic pseudo-random padding derived from counter so user sees how prefix/suffix vary
  // while the exact ASCII string remains frozen inside the 160-bit seed.
  const padSource = sha1Hex(new TextEncoder().encode(`IEEE1363-PAD|${cleaned}|${counter}`)).toUpperCase();
  let prefixLen = Math.min(available, alignment === 'byte-aligned' ? 6 : 11);
  if (alignment === 'byte-aligned' && prefixLen % 2 !== 0) prefixLen = Math.max(0, prefixLen - 1);
  if (alignment === 'nibble-shifted' && prefixLen % 2 === 0 && available >= 1) {
    prefixLen = prefixLen > 0 ? prefixLen - 1 : 1;
  }
  const suffixLen = totalNibbles - prefixLen - payloadHex.length;

  const prefixHex = padSource.slice(0, prefixLen);
  const suffixHex = (padSource + padSource).slice(prefixLen, prefixLen + suffixLen);
  const forgedSeedHex = `${prefixHex}${payloadHex}${suffixHex}`;
  const sha1DigestHex = sha1Hex(hexToBytes(forgedSeedHex)).toUpperCase();

  return {
    asciiPayload: cleaned,
    payloadHex,
    alignment,
    nibbleOffset: prefixLen,
    forgedSeedHex,
    prefixHex,
    embeddedHex: payloadHex,
    suffixHex,
    sha1DigestHex,
    counterUsed: counter,
  };
}

// ============================================================================
// POSIX lrand48() / drand48() 48-Bit LCG Timestamp Simulator
// ============================================================================

const LCG_MULT = 0x5deece66dn;
const LCG_ADD = 0xbn;
const LCG_MASK = (1n << 48n) - 1n;

export interface Lrand48Candidate {
  index: number;
  stateStartHex: string;
  lrandWordsHex: string[];
  seed160Hex: string;
  sha1OfSeedHex: string;
}

/**
 * Simulates POSIX srand48(unixTimestamp) + sequential lrand48() draws producing 160-bit seeds.
 * Demonstrates the ~30-bit entropy window (1997-1998 Unix timestamps) cited in the Oct 2026 Claude claim.
 */
export function generateLrand48Seeds(unixTimestamp: number, count = 5): Lrand48Candidate[] {
  const ts = BigInt(Math.max(0, Math.floor(unixTimestamp))) & 0xffffffffn;
  // POSIX srand48 initializes the 48-bit state to (seedval << 16) | 0x330E
  let state = ((ts << 16n) | 0x330en) & LCG_MASK;

  const nextLrand31 = (): number => {
    state = (LCG_MULT * state + LCG_ADD) & LCG_MASK;
    return Number((state >> 17n) & 0x7fffffffn);
  };

  const results: Lrand48Candidate[] = [];
  for (let i = 0; i < count; i++) {
    const stateStartHex = state.toString(16).toUpperCase().padStart(12, '0');
    const words: number[] = [];
    const wordsHex: string[] = [];
    // Pack 5 x 32-bit values derived from consecutive lrand48 calls into 20 bytes (160 bits)
    const seedBytes = new Uint8Array(20);
    const dv = new DataView(seedBytes.buffer);
    for (let w = 0; w < 5; w++) {
      const val = nextLrand31();
      words.push(val);
      wordsHex.push(val.toString(16).toUpperCase().padStart(8, '0'));
      dv.setUint32(w * 4, val >>> 0, false);
    }
    const seed160Hex = bytesToHex(seedBytes).toUpperCase();
    const sha1OfSeedHex = sha1Hex(seedBytes).toUpperCase();
    results.push({
      index: i + 1,
      stateStartHex,
      lrandWordsHex: wordsHex,
      seed160Hex,
      sha1OfSeedHex,
    });
  }
  return results;
}

// ============================================================================
// FIPS 186-2 / IEEE 1363 NIST Prime Curve Derivation Verifier (P-192..P-521)
// ============================================================================

export interface NistPrimeCurveSpec {
  name: string;
  oid: string;
  bitLength: number;
  primeHex: string;
  seedHex: string;
  expectedAHex: string;
  expectedBHex: string;
  expectedCHex: string;
  bountyEligible: boolean;
  claimedTimestampNote: string;
}

export const NIST_PRIME_CURVES: NistPrimeCurveSpec[] = [
  {
    name: 'P-192',
    oid: '1.2.840.10045.3.1.1',
    bitLength: 192,
    primeHex: 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF',
    seedHex: '3045AE6FC8422F64ED579528D38120EAE12196D5',
    expectedAHex: 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC',
    expectedBHex: '64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1',
    expectedCHex: '3099D2BBBFCB2538542DCD5FB078B6EF5F3D6FE2C745DE65',
    bountyEligible: true,
    claimedTimestampNote: 'Also ANSI X9.62 prime192v1; claimed 1997 lrand48 timestamp',
  },
  {
    name: 'P-224',
    oid: '1.3.132.0.33',
    bitLength: 224,
    primeHex: 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001',
    seedHex: 'BD71344799D5C7FCDC45B59FA3B9AB8F6A948BC5',
    expectedAHex: 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFE',
    expectedBHex: 'B4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4',
    expectedCHex: '5B056C7E11DD68F40469EE7F3C7A7D74F7D121116506D031218291FB',
    bountyEligible: true,
    claimedTimestampNote: 'New in FIPS 186-2; claimed 1997-98 lrand48 timestamp',
  },
  {
    name: 'P-256',
    oid: '1.2.840.10045.3.1.7',
    bitLength: 256,
    primeHex: 'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF',
    seedHex: 'C49D360886E704936A6678E1139D26B7819F7E90',
    expectedAHex: 'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC',
    expectedBHex: '5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B',
    expectedCHex: '7EFBA1662985BE9403CB055C75D4F7E0CE8D84A9C5114ABCAF3177680104FA0D',
    bountyEligible: true,
    claimedTimestampNote: 'Also ANSI X9.62 prime256v1; claimed Aug 16, 1997 candidate #1,842',
  },
  {
    name: 'P-384',
    oid: '1.3.132.0.34',
    bitLength: 384,
    primeHex: 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF',
    seedHex: 'A335926AA319A27A1D00896A6773A4827ACDAC73',
    expectedAHex: 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC',
    expectedBHex: 'B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF',
    expectedCHex: '79D1E655F868F02FFF48DCDEE14151DDB80643C1406D0CA10DFE6FC52009540A495E8042EA5F744F6E184667CC722483',
    bountyEligible: true,
    claimedTimestampNote: 'New in FIPS 186-2; claimed 1997-98 lrand48 timestamp',
  },
  {
    name: 'P-521',
    oid: '1.3.132.0.35',
    bitLength: 521,
    primeHex: '01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF',
    seedHex: 'D09E8800291CB85396CC6717393284AAA0DA64BA',
    expectedAHex: '01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC',
    expectedBHex: '0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00',
    expectedCHex: '00B48BFA5F420A34949539D2BDFC264EEEEB077688E44FBF0AD8F6D0EDB37BD6B533281000518E19F1B9FFBE0FE9ED8A3C2200B8F875E523868C70C1E5BF55BAD637',
    bountyEligible: true,
    claimedTimestampNote: 'New in FIPS 186-2; claimed 1997-98 lrand48 timestamp',
  },
];

function modSqrtTonelliShanks(n: bigint, p: bigint): bigint {
  if (n === 0n) return 0n;
  if (p % 4n === 3n) return modPow(n, (p + 1n) / 4n, p);
  let q = p - 1n;
  let s = 0n;
  while ((q & 1n) === 0n) {
    q >>= 1n;
    s += 1n;
  }
  let z = 2n;
  while (modPow(z, (p - 1n) / 2n, p) !== p - 1n) {
    z += 1n;
  }
  let m = s;
  let c = modPow(z, q, p);
  let t = modPow(n, q, p);
  let r = modPow(n, (q + 1n) / 2n, p);
  while (t !== 1n) {
    let i = 1n;
    let temp = modPow(t, 2n, p);
    while (temp !== 1n) {
      temp = modPow(temp, 2n, p);
      i += 1n;
    }
    const b = modPow(c, 1n << (m - i - 1n), p);
    m = i;
    c = (b * b) % p;
    t = (t * c) % p;
    r = (r * b) % p;
  }
  return r;
}

function bigIntTo20Bytes(v: bigint): Uint8Array {
  const hex = mod(v, 1n << 160n).toString(16).padStart(40, '0');
  return hexToBytes(hex);
}

export interface NistCurveVerificationResult {
  name: string;
  verified: boolean;
  t: number;
  s: number;
  v: number;
  sha1Blocks: Array<{ index: number; inputHex: string; digestHex: string }>;
  derivedCHex: string;
  derivedBHex: string;
  equationSatisfied: boolean; // b^2 * c == -27 (mod p)
}

export function verifyNistPrimeCurve(spec: NistPrimeCurveSpec): NistCurveVerificationResult {
  const p = BigInt('0x' + spec.primeHex);
  const seed = BigInt('0x' + spec.seedHex);
  const expectedA = BigInt('0x' + spec.expectedAHex);
  const expectedB = BigInt('0x' + spec.expectedBHex);
  const expectedC = BigInt('0x' + spec.expectedCHex);

  const t = spec.bitLength;
  const s = Math.floor((t - 1) / 160);
  const v = t - 160 * s;

  const h0Bytes = sha1Bytes(bigIntTo20Bytes(seed));
  const h0Hex = bytesToHex(h0Bytes).toUpperCase();
  const sha1Blocks = [{ index: 0, inputHex: seed.toString(16).toUpperCase().padStart(40, '0'), digestHex: h0Hex }];

  const h0Int = BigInt('0x' + h0Hex);
  let c = (h0Int & ((1n << BigInt(v)) - 1n)) & ~(1n << BigInt(v - 1));

  for (let i = 1; i <= s; i++) {
    const nxt = mod(seed + BigInt(i), 1n << 160n);
    const hiHex = bytesToHex(sha1Bytes(bigIntTo20Bytes(nxt))).toUpperCase();
    sha1Blocks.push({
      index: i,
      inputHex: nxt.toString(16).toUpperCase().padStart(40, '0'),
      digestHex: hiHex,
    });
    c = (c << 160n) | BigInt('0x' + hiHex);
  }
  c = mod(c, p);
  const a = mod(p - 3n, p);
  const cInv = modPow(c, p - 2n, p);
  let b = modSqrtTonelliShanks(mod(-27n * cInv, p), p);
  if (b !== expectedB && p - b === expectedB) {
    b = p - b;
  }

  const equationSatisfied = mod(b * b * c, p) === mod(-27n, p);
  const verified = a === expectedA && b === expectedB && c === expectedC && equationSatisfied;

  return {
    name: spec.name,
    verified,
    t,
    s,
    v,
    sha1Blocks,
    derivedCHex: c.toString(16).toUpperCase(),
    derivedBHex: b.toString(16).toUpperCase(),
    equationSatisfied,
  };
}
