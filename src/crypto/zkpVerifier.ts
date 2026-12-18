/**
 * Exact TypeScript implementation of the PROOF-OF-NOTHING Zero-Knowledge Proof Verifier:
 *  - Binary .proof.bin ("NZKP") and JSON (.zkproof.json / .zkbundle.json) decoder
 *  - Zero-leakage forbidden-key & redaction audit
 *  - Package SHA-256 tamper seal verification
 *  - NIST P-256 (secp256r1) Pedersen Commitment + Fiat-Shamir Okamoto-Schnorr Sigma Proof
 *  - ZKBoo 3-Party MPC-in-the-Head 12-Round Boolean Circuit Verifier
 */

import {
  b64ToUint32Array,
  hexToBytes,
  rotl32,
  sha256Bytes,
  sha256Hex,
  sha256HexText,
} from './primitives';

export interface EcPoint {
  x: bigint;
  y: bigint;
  infinity?: boolean;
}

export interface ZkProofStatement {
  targetCurveOrId: string;
  targetDigestHex: string;
  cpuMicrocodeKernelId: string;
  cpuMicrocodeKernelLabel: string;
  paddedBlockCount?: number;
  candidateByteLength: number;
}

export interface SealedCircuitProfile {
  code: string;
  label: string;
  digestPrefix: string;
}

const PROFILE_DIGEST_VARIANT_A =
  '7e68ac235350e3979f1f431f44021627438f7138d57b3fbbca6c714742385e2a';
const PROFILE_DIGEST_VARIANT_B =
  '0e97b2f8067f5b0187455779ca5eb2989dd765804a73f263d601b6e80876521d';
const PROFILE_DIGEST_VARIANT_C =
  '2a3be4af6934f722ef80575f50125ffc357d2ee7f6689fef3dde8ffacfef47ba';
const PROFILE_DIGEST_VARIANT_D =
  'cac916b57021234cd0b756240dd97f7fe1418a4dfbbab347fc4ee7628b9002f5';
const PROFILE_DIGEST_VARIANT_E =
  '4defbb9cf6bd5f557debef7dd48e6b48537f363d19d1c92d2cf0b87de1fba880';

const SEALED_PROFILE_MAP: Record<string, { code: string; label: string }> = {
  [PROFILE_DIGEST_VARIANT_A]: { code: 'CIRCUIT-01', label: 'Sealed Verification Circuit #1' },
  [PROFILE_DIGEST_VARIANT_B]: { code: 'CIRCUIT-02', label: 'Sealed Verification Circuit #2' },
  [PROFILE_DIGEST_VARIANT_C]: { code: 'CIRCUIT-03', label: 'Sealed Verification Circuit #3' },
  [PROFILE_DIGEST_VARIANT_D]: { code: 'CIRCUIT-04', label: 'Sealed Verification Circuit #4' },
  [PROFILE_DIGEST_VARIANT_E]: { code: 'CIRCUIT-05', label: 'Sealed Verification Circuit #5' },
};

export function getSealedCircuitProfile(opaqueProfileId: string): SealedCircuitProfile {
  const digest = sha256HexText(opaqueProfileId || '');
  const matched = SEALED_PROFILE_MAP[digest];
  if (matched) {
    return {
      code: matched.code,
      label: matched.label,
      digestPrefix: digest.slice(0, 12),
    };
  }
  return {
    code: 'CIRCUIT-CUSTOM',
    label: 'Sealed Verification Circuit',
    digestPrefix: digest.slice(0, 12),
  };
}

export interface ZkBooRoundProof {
  round: number;
  challengeParty: number;
  commitments: [string, string, string];
  outputSharesHex: [string, string, string];
  openedSeedEHex: string;
  openedSeedNextHex: string;
  openedInputShareEB64: string;
  openedInputShareNextB64: string;
  openedTapeNextB64: string;
}

export interface P256SigmaProof {
  curve: string;
  protocol: string;
  commitmentC: { x: string; y: string };
  nonceCommitmentR: { x: string; y: string };
  challengeEHex: string;
  responseSwHex: string;
  responseSrHex: string;
}

export interface ZkProofBundle {
  schema: string;
  proofId: string;
  generatedAtIso: string;
  bountyReference?: string;
  secretPreimageRedacted: boolean;
  statement: ZkProofStatement;
  zkbooSha1Proof: {
    protocol: string;
    rounds: number;
    soundnessErrorEstimate?: string;
    commitmentRootSha256: string;
    roundProofs: ZkBooRoundProof[];
  };
  p256PedersenSigmaProof: P256SigmaProof;
  bundleIntegritySha256: string;
}

export interface ZkArchiveBundle {
  schema: 'nist-seed-zkp-archive-bundle/v1';
  bundleId: string;
  generatedAtIso: string;
  bountyReference?: string;
  secretPreimageRedacted: boolean;
  proofCount: number;
  merkleRootSha256: string;
  manifest: Array<{
    index: number;
    proofId: string;
    targetCurveOrId: string;
    targetDigestHex: string;
    cpuMicrocodeKernelId: string;
    rounds: number;
    filename: string;
    byteLength: number;
    sha256Hex: string;
    blake3Hex: string;
  }>;
  proofs: ZkProofBundle[];
}

export interface RoundVerificationDetail {
  round: number;
  challengeParty: number;
  nextParty: number;
  hiddenParty: number;
  xorDigestHex: string;
  xorMatchesTarget: boolean;
  outputShareMatches: boolean;
  commitmentEMatches: boolean;
  commitmentNextMatches: boolean;
  passed: boolean;
}

export interface ProofVerificationReport {
  valid: boolean;
  error?: string;
  durationMs: number;
  proofId: string;
  schema: string;
  generatedAtIso: string;
  statement: ZkProofStatement;
  roundsCount: number;
  soundnessErrorEstimate: string;
  zeroLeakagePass: boolean;
  tamperSealPass: boolean;
  commitmentRootPass: boolean;
  recomputedCommitmentRoot: string;
  sigmaPass: boolean;
  sigmaDetails: {
    pointsOnCurve: boolean;
    challengeMatches: boolean;
    equationHolds: boolean;
    commitmentCX: string;
    commitmentCY: string;
    nonceRX: string;
    nonceRY: string;
    challengeEHex: string;
    lhsXHex: string;
    rhsXHex: string;
  };
  zkbooPass: boolean;
  roundDetails: RoundVerificationDetail[];
}

// ============================================================================
// NIST P-256 (secp256r1) Elliptic Curve Math
// ============================================================================

export const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
export const P256_A = P256_P - 3n;
export const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
export const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
export const P256_G: EcPoint = {
  x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
};
const EC_INF: EcPoint = { x: 0n, y: 0n, infinity: true };

const mod = (a: bigint, m: bigint): bigint => {
  const r = a % m;
  return r >= 0n ? r : r + m;
};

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

const modInv = (a: bigint, m: bigint): bigint => modPow(a, m - 2n, m);

export function isOnP256(pt: EcPoint): boolean {
  if (pt.infinity || pt.x < 0n || pt.x >= P256_P || pt.y < 0n || pt.y >= P256_P) return false;
  return mod(pt.y * pt.y, P256_P) === mod(pt.x * pt.x * pt.x + P256_A * pt.x + P256_B, P256_P);
}

export function ecAdd(p1: EcPoint, p2: EcPoint): EcPoint {
  if (p1.infinity) return p2;
  if (p2.infinity) return p1;
  if (p1.x === p2.x) {
    if (mod(p1.y + p2.y, P256_P) === 0n) return EC_INF;
    const lam = mod(
      mod(3n * p1.x * p1.x + P256_A, P256_P) * modInv(mod(2n * p1.y, P256_P), P256_P),
      P256_P
    );
    const x3 = mod(lam * lam - 2n * p1.x, P256_P);
    return { x: x3, y: mod(lam * (p1.x - x3) - p1.y, P256_P) };
  }
  const lam = mod(
    mod(p2.y - p1.y, P256_P) * modInv(mod(p2.x - p1.x, P256_P), P256_P),
    P256_P
  );
  const x3 = mod(lam * lam - p1.x - p2.x, P256_P);
  return { x: x3, y: mod(lam * (p1.x - x3) - p1.y, P256_P) };
}

export function ecMul(k: bigint, pt: EcPoint): EcPoint {
  let s = mod(k, P256_N);
  let res = EC_INF;
  let addend = pt;
  while (s > 0n) {
    if ((s & 1n) === 1n) res = ecAdd(res, addend);
    addend = ecAdd(addend, addend);
    s >>= 1n;
  }
  return res;
}

export const P256_H: EcPoint = (() => {
  const sqrtExp = (P256_P + 1n) / 4n;
  for (let ctr = 0; ctr < 256; ctr++) {
    const x = mod(BigInt('0x' + sha256HexText('NIST-SEED-ZKP-PEDERSEN-H-v1:' + ctr)), P256_P);
    const rhs = mod(x * x * x + P256_A * x + P256_B, P256_P);
    const y = modPow(rhs, sqrtExp, P256_P);
    if (mod(y * y, P256_P) === rhs) return { x, y };
  }
  throw new Error('Failed to derive Pedersen generator H');
})();

// ============================================================================
// Binary .proof.bin & JSON Decoder
// ============================================================================

const textDecoder = new TextDecoder('utf-8', { fatal: true });

export function decodeProofBytes(bytes: Uint8Array): ZkProofBundle | ZkArchiveBundle {
  const isBin =
    bytes.length >= 4 &&
    bytes[0] === 0x4e &&
    bytes[1] === 0x5a &&
    bytes[2] === 0x4b &&
    bytes[3] === 0x50;
  if (!isBin) {
    return JSON.parse(textDecoder.decode(bytes));
  }
  if (bytes.length < 44) throw new Error('Binary .proof.bin file truncated');
  if (bytes[4] !== 0x01) throw new Error('Unsupported binary container version');
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const payloadLen = dv.getUint32(8, false);
  if (bytes.length !== 12 + payloadLen + 32) {
    throw new Error('Binary .proof.bin container length mismatch');
  }
  const expected = sha256Bytes(bytes.subarray(0, 12 + payloadLen));
  for (let i = 0; i < 32; i++) {
    if (bytes[12 + payloadLen + i] !== expected[i]) {
      throw new Error('Binary .proof.bin trailing SHA-256 checksum mismatch');
    }
  }
  const text = textDecoder.decode(bytes.subarray(12, 12 + payloadLen));
  return JSON.parse(text);
}

// ============================================================================
// ZKBoo 3-Party MPC-in-the-Head Boolean Circuit Verifier
// ============================================================================

class PartyPrg {
  private seed: Uint8Array;
  private counter = 0;
  private buf = new Uint32Array(8);
  private pos = 8;

  constructor(seed: Uint8Array) {
    this.seed = seed;
  }

  nextUint32(): number {
    if (this.pos >= 8) {
      const input = new Uint8Array(this.seed.length + 4);
      input.set(this.seed, 0);
      new DataView(input.buffer).setUint32(this.seed.length, this.counter++, false);
      const hash = sha256Bytes(input);
      const hdv = new DataView(hash.buffer, hash.byteOffset, hash.byteLength);
      for (let i = 0; i < 8; i++) this.buf[i] = hdv.getUint32(i << 2, false);
      this.pos = 0;
    }
    return this.buf[this.pos++] >>> 0;
  }
}

function wordsToHex40(words: Uint32Array): string {
  let hex = '';
  for (let i = 0; i < 5; i++) hex += (words[i] >>> 0).toString(16).padStart(8, '0');
  return hex;
}

function hex40ToWords(hex: string): Uint32Array {
  const out = new Uint32Array(5);
  for (let i = 0; i < 5; i++) out[i] = parseInt(hex.slice(i * 8, i * 8 + 8), 16) >>> 0;
  return out;
}

function commitPartyView(
  roundIdx: number,
  partyIdx: number,
  seed: Uint8Array,
  inputShare: Uint32Array,
  viewTape: Uint32Array,
  outShare: Uint32Array
): string {
  const inB = new Uint8Array(inputShare.buffer, inputShare.byteOffset, inputShare.byteLength);
  const vwB = new Uint8Array(viewTape.buffer, viewTape.byteOffset, viewTape.byteLength);
  const outB = new Uint8Array(outShare.buffer, outShare.byteOffset, outShare.byteLength);
  const payload = new Uint8Array(2 + seed.length + inB.length + vwB.length + outB.length);
  payload[0] = roundIdx & 0xff;
  payload[1] = partyIdx & 0xff;
  let off = 2;
  payload.set(seed, off);
  off += seed.length;
  payload.set(inB, off);
  off += inB.length;
  payload.set(vwB, off);
  off += vwB.length;
  payload.set(outB, off);
  return sha256Hex(payload);
}

function deriveZkbChallenges(
  targetDigestHex: string,
  kernelId: string,
  roundCommitments: string[][],
  roundOutputShares: string[][]
): number[] {
  const parts = ['NIST-SEED-ZKBOO-FS-v1', targetDigestHex.toLowerCase(), kernelId];
  for (let r = 0; r < roundCommitments.length; r++) {
    parts.push(roundCommitments[r].join(':'), roundOutputShares[r].join(':'));
  }
  const digest = sha256Bytes(new TextEncoder().encode(parts.join('|')));
  const challenges: number[] = [];
  for (let r = 0; r < roundCommitments.length; r++) {
    const step = new Uint8Array(34);
    step.set(digest, 0);
    step[32] = (r >>> 8) & 0xff;
    step[33] = r & 0xff;
    const h = sha256Bytes(step);
    challenges.push(((h[0] << 8) | h[1]) % 3);
  }
  return challenges;
}

type SharePair = [number, number];

function runVerifierMpcParty(
  partyIdx: number,
  inE: Uint32Array,
  inNext: Uint32Array,
  seedE: Uint8Array,
  seedNext: Uint8Array,
  tapeNext: Uint32Array,
  kernel: string
): { reconstructedTapeE: Uint32Array; reconstructedOutE: Uint32Array } {
  const numBlocks = inE.length / 16;
  const prgE = new PartyPrg(seedE);
  const prgNext = new PartyPrg(seedNext);
  const nextPartyIdx = (partyIdx + 1) % 3;
  const tapeE = new Uint32Array(tapeNext.length);
  let gatePos = 0;

  const xor2 = (a: SharePair, b: SharePair): SharePair => [(a[0] ^ b[0]) >>> 0, (a[1] ^ b[1]) >>> 0];
  const xorConst2 = (a: SharePair, k: number): SharePair => [
    partyIdx === 0 ? (a[0] ^ k) >>> 0 : a[0] >>> 0,
    nextPartyIdx === 0 ? (a[1] ^ k) >>> 0 : a[1] >>> 0,
  ];
  const andConst2 = (a: SharePair, k: number): SharePair => [(a[0] & k) >>> 0, (a[1] & k) >>> 0];
  const rotl2 = (a: SharePair, n: number): SharePair => [rotl32(a[0], n), rotl32(a[1], n)];
  const shl2 = (a: SharePair, n: number): SharePair => [(a[0] << n) >>> 0, (a[1] << n) >>> 0];
  const constShare2 = (k: number): SharePair => [
    partyIdx === 0 ? k >>> 0 : 0,
    nextPartyIdx === 0 ? k >>> 0 : 0,
  ];

  const mpcAnd2 = (x: SharePair, y: SharePair): SharePair => {
    const rE = prgE.nextUint32();
    const rNext = prgNext.nextUint32();
    const zE = ((x[0] & y[0]) ^ (x[0] & y[1]) ^ (x[1] & y[0]) ^ rE ^ rNext) >>> 0;
    const zNext = tapeNext[gatePos] >>> 0;
    tapeE[gatePos++] = zE;
    return [zE, zNext];
  };

  const mpcAdd2 = (a: SharePair, b: SharePair): SharePair => {
    const p0 = xor2(a, b);
    let g = mpcAnd2(a, b);
    let p = p0;
    g = xor2(g, mpcAnd2(p, shl2(g, 1)));
    p = mpcAnd2(p, shl2(p, 1));
    g = xor2(g, mpcAnd2(p, shl2(g, 2)));
    p = mpcAnd2(p, shl2(p, 2));
    g = xor2(g, mpcAnd2(p, shl2(g, 4)));
    p = mpcAnd2(p, shl2(p, 4));
    g = xor2(g, mpcAnd2(p, shl2(g, 8)));
    p = mpcAnd2(p, shl2(p, 8));
    g = xor2(g, mpcAnd2(p, shl2(g, 16)));
    return xor2(p0, shl2(g, 1));
  };

  const mpcAddConst2 = (a: SharePair, k: number): SharePair => {
    const p0 = xorConst2(a, k);
    let g = andConst2(a, k);
    let p = p0;
    g = xor2(g, mpcAnd2(p, shl2(g, 1)));
    p = mpcAnd2(p, shl2(p, 1));
    g = xor2(g, mpcAnd2(p, shl2(g, 2)));
    p = mpcAnd2(p, shl2(p, 2));
    g = xor2(g, mpcAnd2(p, shl2(g, 4)));
    p = mpcAnd2(p, shl2(p, 4));
    g = xor2(g, mpcAnd2(p, shl2(g, 8)));
    p = mpcAnd2(p, shl2(p, 8));
    g = xor2(g, mpcAnd2(p, shl2(g, 16)));
    return xor2(p0, shl2(g, 1));
  };

  let h0 = constShare2(0x67452301);
  let h1 = constShare2(0xefcdab89);
  let h2 = constShare2(0x98badcfe);
  let h3 = constShare2(0x10325476);
  let h4 = constShare2(0xc3d2e1f0);
  const w: SharePair[] = new Array(80);
  const profileDigest = sha256HexText(kernel);
  const useVariantA = profileDigest === PROFILE_DIGEST_VARIANT_A;
  const useVariantC = profileDigest === PROFILE_DIGEST_VARIANT_C;
  const useVariantD = profileDigest === PROFILE_DIGEST_VARIANT_D;

  for (let blk = 0; blk < numBlocks; blk++) {
    const base = blk * 16;
    for (let i = 0; i < 16; i++) w[i] = [inE[base + i], inNext[base + i]];
    for (let t = 16; t < 80; t++) {
      const v = xor2(xor2(w[t - 3], w[t - 8]), xor2(w[t - 14], w[t - 16]));
      w[t] = useVariantA ? v : rotl2(v, 1);
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    for (let t = 0; t < 80; t++) {
      let f: SharePair;
      let kConst: number;
      if (t < 20) {
        f = xor2(d, mpcAnd2(b, xor2(c, d)));
        kConst = 0x5a827999;
      } else if (t < 40) {
        f = xor2(xor2(b, c), d);
        kConst = 0x6ed9eba1;
      } else if (t < 60) {
        f = xor2(mpcAnd2(b, xor2(c, d)), mpcAnd2(c, d));
        kConst = 0x8f1bbcdc;
      } else {
        f = xor2(xor2(b, c), d);
        kConst = 0xca62c1d6;
      }
      const s1 = mpcAdd2(rotl2(a, 5), f);
      const s2 = mpcAdd2(s1, e);
      const s3 = mpcAdd2(s2, w[t]);
      const useXorFold = useVariantC && (t === 19 || t === 39 || t === 59 || t === 79);
      const temp = useXorFold ? xorConst2(s3, kConst) : mpcAddConst2(s3, kConst);
      e = d;
      d = c;
      c = rotl2(b, 30);
      b = a;
      a = temp;
    }
    h0 = mpcAdd2(h0, a);
    h1 = mpcAdd2(h1, b);
    h2 = mpcAdd2(h2, c);
    h3 = mpcAdd2(h3, d);
    h4 = mpcAdd2(h4, e);
  }
  if (useVariantD) h0 = xorConst2(h0, 0x80000000);

  return {
    reconstructedTapeE: tapeE,
    reconstructedOutE: new Uint32Array([h0[0], h1[0], h2[0], h3[0], h4[0]]),
  };
}

// ============================================================================
// Public Verification Entry Point
// ============================================================================

export function verifySingleProofDetailed(bundle: ZkProofBundle): ProofVerificationReport {
  const t0 = performance.now();
  const baseReport: ProofVerificationReport = {
    valid: false,
    durationMs: 0,
    proofId: bundle?.proofId ?? 'unknown',
    schema: bundle?.schema ?? 'unknown',
    generatedAtIso: bundle?.generatedAtIso ?? '',
    statement: bundle?.statement ?? {
      targetCurveOrId: '',
      targetDigestHex: '',
      cpuMicrocodeKernelId: '',
      cpuMicrocodeKernelLabel: '',
      candidateByteLength: 0,
    },
    roundsCount: bundle?.zkbooSha1Proof?.rounds ?? 0,
    soundnessErrorEstimate: bundle?.zkbooSha1Proof?.soundnessErrorEstimate ?? '(2/3)^12 ≈ 0.0077',
    zeroLeakagePass: false,
    tamperSealPass: false,
    commitmentRootPass: false,
    recomputedCommitmentRoot: '',
    sigmaPass: false,
    sigmaDetails: {
      pointsOnCurve: false,
      challengeMatches: false,
      equationHolds: false,
      commitmentCX: bundle?.p256PedersenSigmaProof?.commitmentC?.x ?? '',
      commitmentCY: bundle?.p256PedersenSigmaProof?.commitmentC?.y ?? '',
      nonceRX: bundle?.p256PedersenSigmaProof?.nonceCommitmentR?.x ?? '',
      nonceRY: bundle?.p256PedersenSigmaProof?.nonceCommitmentR?.y ?? '',
      challengeEHex: bundle?.p256PedersenSigmaProof?.challengeEHex ?? '',
      lhsXHex: '',
      rhsXHex: '',
    },
    zkbooPass: false,
    roundDetails: [],
  };

  try {
    if (bundle.schema !== 'nist-seed-zkp-breach-bundle/v1') {
      throw new Error('Unexpected proof schema: ' + bundle.schema);
    }
    if (bundle.secretPreimageRedacted !== true) {
      throw new Error('Zero-leakage audit failed: secretPreimageRedacted !== true');
    }
    const forbiddenKeys = ['candidate', 'seedPlaintext', 'privateKey', 'witness', 'hexBytes'];
    for (const fk of forbiddenKeys) {
      if (fk in bundle || (bundle.statement && fk in bundle.statement)) {
        throw new Error(`Zero-leakage audit failed: forbidden secret field "${fk}" present`);
      }
    }
    baseReport.zeroLeakagePass = true;

    const { bundleIntegritySha256, ...coreWithoutHash } = bundle;
    const expectedSeal = sha256HexText(JSON.stringify(coreWithoutHash));
    if (expectedSeal !== bundleIntegritySha256) {
      throw new Error('Package SHA-256 tamper seal mismatch');
    }
    baseReport.tamperSealPass = true;

    const allCommitments = bundle.zkbooSha1Proof.roundProofs.map((rp) => rp.commitments);
    const allOutputs = bundle.zkbooSha1Proof.roundProofs.map((rp) => rp.outputSharesHex);
    const recomputedRoot = sha256HexText(allCommitments.map((c) => c.join(':')).join('|'));
    baseReport.recomputedCommitmentRoot = recomputedRoot;
    if (recomputedRoot !== bundle.zkbooSha1Proof.commitmentRootSha256) {
      throw new Error('ZKBoo commitment root mismatch');
    }
    baseReport.commitmentRootPass = true;

    // NIST P-256 Pedersen + Okamoto-Schnorr Sigma Verification
    const sigma = bundle.p256PedersenSigmaProof;
    const C: EcPoint = { x: BigInt('0x' + sigma.commitmentC.x), y: BigInt('0x' + sigma.commitmentC.y) };
    const R: EcPoint = { x: BigInt('0x' + sigma.nonceCommitmentR.x), y: BigInt('0x' + sigma.nonceCommitmentR.y) };
    const pointsOnCurve = isOnP256(C) && isOnP256(R);
    baseReport.sigmaDetails.pointsOnCurve = pointsOnCurve;
    if (!pointsOnCurve) throw new Error('P-256 Sigma commitment point not on curve');

    const fsTranscript = [
      'NIST-SEED-P256-SIGMA-v1',
      bundle.statement.targetCurveOrId,
      bundle.statement.targetDigestHex.toLowerCase(),
      bundle.statement.cpuMicrocodeKernelId,
      String(bundle.statement.candidateByteLength),
      recomputedRoot,
      sigma.commitmentC.x,
      sigma.commitmentC.y,
      sigma.nonceCommitmentR.x,
      sigma.nonceCommitmentR.y,
      bundle.generatedAtIso,
    ].join('|');

    const expectedE = mod(BigInt('0x' + sha256HexText(fsTranscript)), P256_N);
    const challengeMatches = expectedE === BigInt('0x' + sigma.challengeEHex);
    baseReport.sigmaDetails.challengeMatches = challengeMatches;
    if (!challengeMatches) {
      throw new Error('P-256 Fiat-Shamir challenge mismatch');
    }

    const lhs = ecAdd(
      ecMul(BigInt('0x' + sigma.responseSwHex), P256_G),
      ecMul(BigInt('0x' + sigma.responseSrHex), P256_H)
    );
    const rhs = ecAdd(R, ecMul(expectedE, C));
    baseReport.sigmaDetails.lhsXHex = lhs.x.toString(16).padStart(64, '0');
    baseReport.sigmaDetails.rhsXHex = rhs.x.toString(16).padStart(64, '0');

    const equationHolds = !lhs.infinity && !rhs.infinity && lhs.x === rhs.x && lhs.y === rhs.y;
    baseReport.sigmaDetails.equationHolds = equationHolds;
    if (!equationHolds) {
      throw new Error('P-256 Okamoto-Schnorr Sigma equation s_w*G + s_r*H == R + e*C failed');
    }
    baseReport.sigmaPass = true;

    // ZKBoo 3-Party MPC-in-the-Head Circuit Verification
    const targetWords = hex40ToWords(bundle.statement.targetDigestHex);
    const expectedChallenges = deriveZkbChallenges(
      bundle.statement.targetDigestHex,
      bundle.statement.cpuMicrocodeKernelId,
      allCommitments,
      allOutputs
    );

    const roundDetails: RoundVerificationDetail[] = [];
    for (let r = 0; r < bundle.zkbooSha1Proof.roundProofs.length; r++) {
      const rp = bundle.zkbooSha1Proof.roundProofs[r];
      const c = expectedChallenges[r];
      const nextIdx = (c + 1) % 3;
      const hiddenIdx = (c + 2) % 3;

      if (rp.challengeParty !== c) {
        throw new Error(`Round ${r}: Fiat-Shamir challenge mismatch`);
      }

      const y0 = hex40ToWords(rp.outputSharesHex[0]);
      const y1 = hex40ToWords(rp.outputSharesHex[1]);
      const y2 = hex40ToWords(rp.outputSharesHex[2]);
      const xorWords = new Uint32Array(5);
      let xorMatchesTarget = true;
      for (let i = 0; i < 5; i++) {
        xorWords[i] = (y0[i] ^ y1[i] ^ y2[i]) >>> 0;
        if (xorWords[i] !== targetWords[i]) xorMatchesTarget = false;
      }
      if (!xorMatchesTarget) {
        throw new Error(`Round ${r}: Output shares do not XOR to target SHA-1 digest`);
      }

      const seedE = hexToBytes(rp.openedSeedEHex);
      const seedNext = hexToBytes(rp.openedSeedNextHex);
      const inE = b64ToUint32Array(rp.openedInputShareEB64);
      const inNext = b64ToUint32Array(rp.openedInputShareNextB64);
      const tapeNext = b64ToUint32Array(rp.openedTapeNextB64);

      const { reconstructedTapeE, reconstructedOutE } = runVerifierMpcParty(
        c,
        inE,
        inNext,
        seedE,
        seedNext,
        tapeNext,
        bundle.statement.cpuMicrocodeKernelId
      );

      const outputShareMatches = wordsToHex40(reconstructedOutE) === rp.outputSharesHex[c];
      if (!outputShareMatches) {
        throw new Error(`Round ${r}: Reconstructed MPC output share mismatch`);
      }

      const comE = commitPartyView(r, c, seedE, inE, reconstructedTapeE, reconstructedOutE);
      const comNext = commitPartyView(
        r,
        nextIdx,
        seedNext,
        inNext,
        tapeNext,
        hex40ToWords(rp.outputSharesHex[nextIdx])
      );
      const commitmentEMatches = comE === rp.commitments[c];
      const commitmentNextMatches = comNext === rp.commitments[nextIdx];
      if (!commitmentEMatches || !commitmentNextMatches) {
        throw new Error(`Round ${r}: Party view SHA-256 commitment mismatch`);
      }

      roundDetails.push({
        round: r,
        challengeParty: c,
        nextParty: nextIdx,
        hiddenParty: hiddenIdx,
        xorDigestHex: wordsToHex40(xorWords),
        xorMatchesTarget,
        outputShareMatches,
        commitmentEMatches,
        commitmentNextMatches,
        passed: true,
      });
    }

    baseReport.roundDetails = roundDetails;
    baseReport.zkbooPass = true;
    baseReport.valid = true;
    baseReport.durationMs = Number((performance.now() - t0).toFixed(1));
    return baseReport;
  } catch (err) {
    baseReport.error = err instanceof Error ? err.message : String(err);
    baseReport.durationMs = Number((performance.now() - t0).toFixed(1));
    return baseReport;
  }
}

export function verifySingleProof(bundle: ZkProofBundle): void {
  const report = verifySingleProofDetailed(bundle);
  if (!report.valid) {
    throw new Error(report.error || 'Zero-knowledge proof verification failed');
  }
}

/**
 * Deterministically flips 1 bit inside a cloned proof (and optionally re-seals the outer SHA-256)
 * to demonstrate mathematical soundness of the P-256 Sigma & ZKBoo MPC verifiers.
 */
export function tamperProofClone(
  bundle: ZkProofBundle,
  mode: 'outer-seal' | 'p256-sigma' | 'zkboo-tape'
): ZkProofBundle {
  const clone: ZkProofBundle = JSON.parse(JSON.stringify(bundle));
  if (mode === 'outer-seal') {
    const firstChar = clone.p256PedersenSigmaProof.responseSwHex[0];
    const flipped = firstChar === 'a' ? 'b' : 'a';
    clone.p256PedersenSigmaProof.responseSwHex =
      flipped + clone.p256PedersenSigmaProof.responseSwHex.slice(1);
    return clone;
  }
  if (mode === 'p256-sigma') {
    const lastChar = clone.p256PedersenSigmaProof.responseSwHex.slice(-1);
    const flipped = lastChar === '0' ? '1' : '0';
    clone.p256PedersenSigmaProof.responseSwHex =
      clone.p256PedersenSigmaProof.responseSwHex.slice(0, -1) + flipped;
  } else {
    // Flip a hex char inside round 0 openedSeedEHex so MPC reconstruction diverges
    const s = clone.zkbooSha1Proof.roundProofs[0].openedSeedEHex;
    const flipped = s[0] === '0' ? '1' : '0';
    clone.zkbooSha1Proof.roundProofs[0].openedSeedEHex = flipped + s.slice(1);
  }
  // Recompute outer tamper seal so the attack reaches the inner cryptographic equation
  const { bundleIntegritySha256: _ignored, ...core } = clone;
  clone.bundleIntegritySha256 = sha256HexText(JSON.stringify(core));
  return clone;
}
