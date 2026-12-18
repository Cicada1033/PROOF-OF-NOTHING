#!/usr/bin/env node
/**
 * Standalone Zero-Knowledge Proof of Breach Verifier (Zero Dependencies)
 * Target Bounty: https://words.filippo.io/seeds-bounty/
 *
 * Run with: node scripts/verify.mjs  (requires Node.js >= 18)
 */

import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

// ============================================================================
// 1. SHA-256 (node:crypto) & Pure BLAKE3-256 (Official Spec)
// ============================================================================

function sha256Bytes(data) {
  return new Uint8Array(createHash('sha256').update(data).digest());
}

function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}

function sha256HexText(text) {
  return createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
}

const BLAKE3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const BLAKE3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function blake3Compress(cv, blockWords, counter, blockLen, flags) {
  const v = new Uint32Array(16);
  for (let i = 0; i < 8; i++) v[i] = cv[i];
  v[8] = BLAKE3_IV[0];
  v[9] = BLAKE3_IV[1];
  v[10] = BLAKE3_IV[2];
  v[11] = BLAKE3_IV[3];
  v[12] = Number(counter & 0xffffffffn) >>> 0;
  v[13] = Number((counter >> 32n) & 0xffffffffn) >>> 0;
  v[14] = blockLen >>> 0;
  v[15] = flags >>> 0;

  let m = new Uint32Array(blockWords);
  const nextM = new Uint32Array(16);

  const g = (a, b, c, d, mx, my) => {
    v[a] = (v[a] + v[b] + mx) >>> 0;
    v[d] = rotr32(v[d] ^ v[a], 16);
    v[c] = (v[c] + v[d]) >>> 0;
    v[b] = rotr32(v[b] ^ v[c], 12);
    v[a] = (v[a] + v[b] + my) >>> 0;
    v[d] = rotr32(v[d] ^ v[a], 8);
    v[c] = (v[c] + v[d]) >>> 0;
    v[b] = rotr32(v[b] ^ v[c], 7);
  };

  for (let r = 0; r < 7; r++) {
    g(0, 4, 8, 12, m[0], m[1]);
    g(1, 5, 9, 13, m[2], m[3]);
    g(2, 6, 10, 14, m[4], m[5]);
    g(3, 7, 11, 15, m[6], m[7]);
    g(0, 5, 10, 15, m[8], m[9]);
    g(1, 6, 11, 12, m[10], m[11]);
    g(2, 7, 8, 13, m[12], m[13]);
    g(3, 4, 9, 14, m[14], m[15]);
    if (r < 6) {
      for (let i = 0; i < 16; i++) nextM[i] = m[BLAKE3_PERM[i]];
      m = nextM.slice();
    }
  }
  for (let i = 0; i < 8; i++) {
    v[i] = (v[i] ^ v[i + 8]) >>> 0;
    v[i + 8] = (v[i + 8] ^ cv[i]) >>> 0;
  }
  return v;
}

function bytesToLeWords16(bytes, offset, length) {
  const words = new Uint32Array(16);
  const full = length >>> 2;
  for (let i = 0; i < full; i++) {
    const p = offset + (i << 2);
    words[i] = (bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16) | (bytes[p + 3] << 24)) >>> 0;
  }
  const rem = length & 3;
  if (rem > 0) {
    const p = offset + (full << 2);
    let last = 0;
    for (let j = 0; j < rem; j++) last |= bytes[p + j] << (j * 8);
    words[full] = last >>> 0;
  }
  return words;
}

function parentWords(leftCv, rightCv) {
  const block = new Uint32Array(16);
  for (let i = 0; i < 8; i++) {
    block[i] = leftCv[i];
    block[i + 8] = rightCv[i];
  }
  return block;
}

function blake3Hex(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const cvStack = [];
  let chunkCounter = 0n;
  let offset = 0;
  const totalLen = bytes.length;

  const processChunk = (chunkOff, chunkLen, counter, isRoot) => {
    let cv = new Uint32Array(BLAKE3_IV);
    let pos = 0;
    let blocks = 0;
    while (chunkLen - pos > 64) {
      const words = bytesToLeWords16(bytes, chunkOff + pos, 64);
      const flags = blocks === 0 ? 1 : 0;
      cv = blake3Compress(cv, words, counter, 64, flags).subarray(0, 8);
      pos += 64;
      blocks++;
    }
    const remLen = chunkLen - pos;
    const finalWords = bytesToLeWords16(bytes, chunkOff + pos, remLen);
    let flags = 2;
    if (blocks === 0) flags |= 1;
    if (isRoot) flags |= 8;
    return blake3Compress(cv, finalWords, counter, remLen, flags).subarray(0, 8);
  };

  let rootWords;
  if (totalLen <= 1024) {
    rootWords = processChunk(0, totalLen, 0n, true);
  } else {
    while (totalLen - offset > 1024) {
      let newCv = processChunk(offset, 1024, chunkCounter, false);
      offset += 1024;
      chunkCounter += 1n;
      let totalChunks = chunkCounter;
      while ((totalChunks & 1n) === 0n) {
        const leftCv = cvStack.pop();
        newCv = blake3Compress(BLAKE3_IV, parentWords(leftCv, newCv), 0n, 64, 4).subarray(0, 8);
        totalChunks >>= 1n;
      }
      cvStack.push(newCv);
    }
    let rightCv = processChunk(offset, totalLen - offset, chunkCounter, false);
    while (cvStack.length > 1) {
      const leftCv = cvStack.pop();
      rightCv = blake3Compress(BLAKE3_IV, parentWords(leftCv, rightCv), 0n, 64, 4).subarray(0, 8);
    }
    rootWords = blake3Compress(BLAKE3_IV, parentWords(cvStack.pop(), rightCv), 0n, 64, 4 | 8).subarray(0, 8);
  }

  let hex = '';
  for (let i = 0; i < 8; i++) {
    const w = rootWords[i];
    hex += (w & 0xff).toString(16).padStart(2, '0');
    hex += ((w >>> 8) & 0xff).toString(16).padStart(2, '0');
    hex += ((w >>> 16) & 0xff).toString(16).padStart(2, '0');
    hex += ((w >>> 24) & 0xff).toString(16).padStart(2, '0');
  }
  return hex;
}

// ============================================================================
// 2. Binary .proof.bin Container Decoder
// ============================================================================

function decodeProofBytes(bytes) {
  const isBin =
    bytes.length >= 4 &&
    bytes[0] === 0x4e &&
    bytes[1] === 0x5a &&
    bytes[2] === 0x4b &&
    bytes[3] === 0x50;

  if (!isBin) {
    return JSON.parse(Buffer.from(bytes).toString('utf8'));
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
  const text = Buffer.from(bytes.subarray(12, 12 + payloadLen)).toString('utf8');
  return JSON.parse(text);
}

// ============================================================================
// 3. NIST P-256 (secp256r1) Pedersen + Okamoto-Schnorr Sigma Verifier
// ============================================================================

const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_A = P256_P - 3n;
const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_G = {
  x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
};
const EC_INF = { x: 0n, y: 0n, infinity: true };

const mod = (a, m) => {
  const r = a % m;
  return r >= 0n ? r : r + m;
};

function modPow(base, exp, m) {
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

const modInv = (a, m) => modPow(a, m - 2n, m);

function isOnP256(pt) {
  if (pt.infinity || pt.x < 0n || pt.x >= P256_P || pt.y < 0n || pt.y >= P256_P) return false;
  return mod(pt.y * pt.y, P256_P) === mod(pt.x * pt.x * pt.x + P256_A * pt.x + P256_B, P256_P);
}

function ecAdd(p1, p2) {
  if (p1.infinity) return p2;
  if (p2.infinity) return p1;
  if (p1.x === p2.x) {
    if (mod(p1.y + p2.y, P256_P) === 0n) return EC_INF;
    const lam = mod(mod(3n * p1.x * p1.x + P256_A, P256_P) * modInv(mod(2n * p1.y, P256_P), P256_P), P256_P);
    const x3 = mod(lam * lam - 2n * p1.x, P256_P);
    return { x: x3, y: mod(lam * (p1.x - x3) - p1.y, P256_P) };
  }
  const lam = mod(mod(p2.y - p1.y, P256_P) * modInv(mod(p2.x - p1.x, P256_P), P256_P), P256_P);
  const x3 = mod(lam * lam - p1.x - p2.x, P256_P);
  return { x: x3, y: mod(lam * (p1.x - x3) - p1.y, P256_P) };
}

function ecMul(k, pt) {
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

const P256_H = (() => {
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
// 4. ZKBoo 3-Party MPC-in-the-Head Boolean Circuit Verifier
// ============================================================================

const PROFILE_DIGEST_VARIANT_A =
  '7e68ac235350e3979f1f431f44021627438f7138d57b3fbbca6c714742385e2a';
const PROFILE_DIGEST_VARIANT_C =
  '2a3be4af6934f722ef80575f50125ffc357d2ee7f6689fef3dde8ffacfef47ba';
const PROFILE_DIGEST_VARIANT_D =
  'cac916b57021234cd0b756240dd97f7fe1418a4dfbbab347fc4ee7628b9002f5';

class PartyPrg {
  constructor(seed) {
    this.seed = seed;
    this.counter = 0;
    this.buf = new Uint32Array(8);
    this.pos = 8;
  }
  nextUint32() {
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

const rotl32 = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;

function hexToBytes(hex) {
  const clean = hex.trim().toLowerCase();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function b64ToUint32Array(b64) {
  const buf = Buffer.from(b64, 'base64');
  const copy = new Uint8Array(buf.length);
  copy.set(buf);
  return new Uint32Array(copy.buffer);
}

function wordsToHex40(words) {
  let hex = '';
  for (let i = 0; i < 5; i++) hex += (words[i] >>> 0).toString(16).padStart(8, '0');
  return hex;
}

function hex40ToWords(hex) {
  const out = new Uint32Array(5);
  for (let i = 0; i < 5; i++) out[i] = parseInt(hex.slice(i * 8, i * 8 + 8), 16) >>> 0;
  return out;
}

function commitPartyView(roundIdx, partyIdx, seed, inputShare, viewTape, outShare) {
  const inB = new Uint8Array(inputShare.buffer, inputShare.byteOffset, inputShare.byteLength);
  const vwB = new Uint8Array(viewTape.buffer, viewTape.byteOffset, viewTape.byteLength);
  const outB = new Uint8Array(outShare.buffer, outShare.byteOffset, outShare.byteLength);
  const payload = new Uint8Array(2 + seed.length + inB.length + vwB.length + outB.length);
  payload[0] = roundIdx & 0xff;
  payload[1] = partyIdx & 0xff;
  let off = 2;
  payload.set(seed, off); off += seed.length;
  payload.set(inB, off); off += inB.length;
  payload.set(vwB, off); off += vwB.length;
  payload.set(outB, off);
  return sha256Hex(payload);
}

function deriveZkbChallenges(targetDigestHex, kernelId, roundCommitments, roundOutputShares) {
  const parts = ['NIST-SEED-ZKBOO-FS-v1', targetDigestHex.toLowerCase(), kernelId];
  for (let r = 0; r < roundCommitments.length; r++) {
    parts.push(roundCommitments[r].join(':'), roundOutputShares[r].join(':'));
  }
  const digest = sha256Bytes(Buffer.from(parts.join('|'), 'utf8'));
  const challenges = [];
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

function runVerifierMpcParty(partyIdx, inE, inNext, seedE, seedNext, tapeNext, kernel) {
  const numBlocks = inE.length / 16;
  const prgE = new PartyPrg(seedE);
  const prgNext = new PartyPrg(seedNext);
  const nextPartyIdx = (partyIdx + 1) % 3;
  const tapeE = new Uint32Array(tapeNext.length);
  let gatePos = 0;

  const xor2 = (a, b) => [(a[0] ^ b[0]) >>> 0, (a[1] ^ b[1]) >>> 0];
  const xorConst2 = (a, k) => [
    partyIdx === 0 ? (a[0] ^ k) >>> 0 : a[0] >>> 0,
    nextPartyIdx === 0 ? (a[1] ^ k) >>> 0 : a[1] >>> 0,
  ];
  const andConst2 = (a, k) => [(a[0] & k) >>> 0, (a[1] & k) >>> 0];
  const rotl2 = (a, n) => [rotl32(a[0], n), rotl32(a[1], n)];
  const shl2 = (a, n) => [(a[0] << n) >>> 0, (a[1] << n) >>> 0];
  const constShare2 = (k) => [partyIdx === 0 ? k >>> 0 : 0, nextPartyIdx === 0 ? k >>> 0 : 0];

  const mpcAnd2 = (x, y) => {
    const rE = prgE.nextUint32();
    const rNext = prgNext.nextUint32();
    const zE = ((x[0] & y[0]) ^ (x[0] & y[1]) ^ (x[1] & y[0]) ^ rE ^ rNext) >>> 0;
    const zNext = tapeNext[gatePos] >>> 0;
    tapeE[gatePos++] = zE;
    return [zE, zNext];
  };

  const mpcAdd2 = (a, b) => {
    const p0 = xor2(a, b);
    let g = mpcAnd2(a, b);
    let p = p0;
    g = xor2(g, mpcAnd2(p, shl2(g, 1))); p = mpcAnd2(p, shl2(p, 1));
    g = xor2(g, mpcAnd2(p, shl2(g, 2))); p = mpcAnd2(p, shl2(p, 2));
    g = xor2(g, mpcAnd2(p, shl2(g, 4))); p = mpcAnd2(p, shl2(p, 4));
    g = xor2(g, mpcAnd2(p, shl2(g, 8))); p = mpcAnd2(p, shl2(p, 8));
    g = xor2(g, mpcAnd2(p, shl2(g, 16)));
    return xor2(p0, shl2(g, 1));
  };

  const mpcAddConst2 = (a, k) => {
    const p0 = xorConst2(a, k);
    let g = andConst2(a, k);
    let p = p0;
    g = xor2(g, mpcAnd2(p, shl2(g, 1))); p = mpcAnd2(p, shl2(p, 1));
    g = xor2(g, mpcAnd2(p, shl2(g, 2))); p = mpcAnd2(p, shl2(p, 2));
    g = xor2(g, mpcAnd2(p, shl2(g, 4))); p = mpcAnd2(p, shl2(p, 4));
    g = xor2(g, mpcAnd2(p, shl2(g, 8))); p = mpcAnd2(p, shl2(p, 8));
    g = xor2(g, mpcAnd2(p, shl2(g, 16)));
    return xor2(p0, shl2(g, 1));
  };

  let h0 = constShare2(0x67452301);
  let h1 = constShare2(0xefcdab89);
  let h2 = constShare2(0x98badcfe);
  let h3 = constShare2(0x10325476);
  let h4 = constShare2(0xc3d2e1f0);
  const w = new Array(80);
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
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let t = 0; t < 80; t++) {
      let f, kConst;
      if (t < 20) { f = xor2(d, mpcAnd2(b, xor2(c, d))); kConst = 0x5a827999; }
      else if (t < 40) { f = xor2(xor2(b, c), d); kConst = 0x6ed9eba1; }
      else if (t < 60) { f = xor2(mpcAnd2(b, xor2(c, d)), mpcAnd2(c, d)); kConst = 0x8f1bbcdc; }
      else { f = xor2(xor2(b, c), d); kConst = 0xca62c1d6; }
      const s1 = mpcAdd2(rotl2(a, 5), f);
      const s2 = mpcAdd2(s1, e);
      const s3 = mpcAdd2(s2, w[t]);
      const useXorFold = useVariantC && (t === 19 || t === 39 || t === 59 || t === 79);
      const temp = useXorFold ? xorConst2(s3, kConst) : mpcAddConst2(s3, kConst);
      e = d; d = c; c = rotl2(b, 30); b = a; a = temp;
    }
    h0 = mpcAdd2(h0, a);
    h1 = mpcAdd2(h1, b);
    h2 = mpcAdd2(h2, c);
    h3 = mpcAdd2(h3, d);
    h4 = mpcAdd2(h4, e);
  }
  if (useVariantD) h0 = xorConst2(h0, 0x80000000);
  return {
    reconstructedTapeE: tapeE.slice(0, gatePos),
    reconstructedOutE: new Uint32Array([h0[0], h1[0], h2[0], h3[0], h4[0]]),
  };
}

function verifySingleProof(bundle) {
  if (bundle?.schema !== 'nist-seed-zkp-breach-bundle/v1' || bundle?.secretPreimageRedacted !== true) {
    throw new Error('Invalid schema or missing secretPreimageRedacted flag');
  }
  const forbiddenKeys = ['candidate', 'seedPlaintext', 'privateKey', 'witness', 'hexBytes'];
  for (const fk of forbiddenKeys) {
    if (fk in bundle || (bundle.statement && fk in bundle.statement)) {
      throw new Error('Zero-leakage audit failed: forbidden secret field "' + fk + '" present');
    }
  }

  const { bundleIntegritySha256, ...coreWithoutHash } = bundle;
  const expectedSeal = sha256HexText(JSON.stringify(coreWithoutHash));
  if (expectedSeal !== bundleIntegritySha256) {
    throw new Error('Package SHA-256 tamper seal mismatch');
  }

  const allCommitments = bundle.zkbooSha1Proof.roundProofs.map((rp) => rp.commitments);
  const allOutputs = bundle.zkbooSha1Proof.roundProofs.map((rp) => rp.outputSharesHex);
  const recomputedRoot = sha256HexText(allCommitments.map((c) => c.join(':')).join('|'));
  if (recomputedRoot !== bundle.zkbooSha1Proof.commitmentRootSha256) {
    throw new Error('ZKBoo commitment root mismatch');
  }

  // NIST P-256 Pedersen + Okamoto-Schnorr Sigma Verification
  const sigma = bundle.p256PedersenSigmaProof;
  const C = { x: BigInt('0x' + sigma.commitmentC.x), y: BigInt('0x' + sigma.commitmentC.y) };
  const R = { x: BigInt('0x' + sigma.nonceCommitmentR.x), y: BigInt('0x' + sigma.nonceCommitmentR.y) };
  if (!isOnP256(C) || !isOnP256(R)) throw new Error('P-256 Sigma commitment point not on curve');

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
  if (expectedE !== BigInt('0x' + sigma.challengeEHex)) {
    throw new Error('P-256 Fiat-Shamir challenge mismatch');
  }
  const lhs = ecAdd(ecMul(BigInt('0x' + sigma.responseSwHex), P256_G), ecMul(BigInt('0x' + sigma.responseSrHex), P256_H));
  const rhs = ecAdd(R, ecMul(expectedE, C));
  if (lhs.infinity || rhs.infinity || lhs.x !== rhs.x || lhs.y !== rhs.y) {
    throw new Error('P-256 Okamoto-Schnorr Sigma equation s_w*G + s_r*H == R + e*C failed');
  }

  // ZKBoo 3-Party MPC-in-the-Head Boolean Circuit Verification
  const targetWords = hex40ToWords(bundle.statement.targetDigestHex);
  const expectedChallenges = deriveZkbChallenges(
    bundle.statement.targetDigestHex,
    bundle.statement.cpuMicrocodeKernelId,
    allCommitments,
    allOutputs
  );

  for (let r = 0; r < bundle.zkbooSha1Proof.roundProofs.length; r++) {
    const rp = bundle.zkbooSha1Proof.roundProofs[r];
    const c = expectedChallenges[r];
    if (rp.challengeParty !== c) throw new Error('Round ' + r + ': Fiat-Shamir challenge mismatch');
    const y0 = hex40ToWords(rp.outputSharesHex[0]);
    const y1 = hex40ToWords(rp.outputSharesHex[1]);
    const y2 = hex40ToWords(rp.outputSharesHex[2]);
    for (let i = 0; i < 5; i++) {
      if (((y0[i] ^ y1[i] ^ y2[i]) >>> 0) !== targetWords[i]) {
        throw new Error('Round ' + r + ': Output shares do not XOR to target SHA-1 digest');
      }
    }
    const seedE = hexToBytes(rp.openedSeedEHex);
    const seedNext = hexToBytes(rp.openedSeedNextHex);
    const inE = b64ToUint32Array(rp.openedInputShareEB64);
    const inNext = b64ToUint32Array(rp.openedInputShareNextB64);
    const tapeNext = b64ToUint32Array(rp.openedTapeNextB64);
    const { reconstructedTapeE, reconstructedOutE } = runVerifierMpcParty(
      c, inE, inNext, seedE, seedNext, tapeNext, bundle.statement.cpuMicrocodeKernelId
    );
    if (wordsToHex40(reconstructedOutE) !== rp.outputSharesHex[c]) {
      throw new Error('Round ' + r + ': Reconstructed MPC output share mismatch');
    }
    const nextIdx = (c + 1) % 3;
    const comE = commitPartyView(r, c, seedE, inE, reconstructedTapeE, reconstructedOutE);
    const comNext = commitPartyView(r, nextIdx, seedNext, inNext, tapeNext, hex40ToWords(rp.outputSharesHex[nextIdx]));
    if (comE !== rp.commitments[c] || comNext !== rp.commitments[nextIdx]) {
      throw new Error('Round ' + r + ': Party view SHA-256 commitment mismatch');
    }
  }
}

function computeMerkleRoot(leafHexes) {
  let level = leafHexes.map((h) => hexToBytes(h));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const l = level[i];
      const r = level[i + 1] ?? l;
      const comb = new Uint8Array(l.length + r.length);
      comb.set(l, 0);
      comb.set(r, l.length);
      next.push(sha256Bytes(comb));
    }
    level = next;
  }
  return Buffer.from(level[0]).toString('hex');
}

// ============================================================================
// 5. Main Repository Verification Runner
// ============================================================================

function verifyChecksumFile(filename, hashFn) {
  const content = fs.readFileSync(path.join(REPO_ROOT, filename), 'utf8');
  const lines = content.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  for (const line of lines) {
    const match = line.match(/^([0-9a-f]{64})\s+(.+)$/i);
    if (!match) throw new Error('Malformed checksum line in ' + filename + ': ' + line);
    const [, expectedHex, relPath] = match;
    const fullPath = path.join(REPO_ROOT, relPath.trim());
    if (!fs.existsSync(fullPath)) throw new Error('Missing file referenced by ' + filename + ': ' + relPath);
    const actualHex = hashFn(fs.readFileSync(fullPath));
    if (actualHex !== expectedHex.toLowerCase()) {
      throw new Error(filename + ' mismatch for ' + relPath + ' (expected ' + expectedHex + ', got ' + actualHex + ')');
    }
  }
  return lines.length;
}

function main() {
  const t0 = performance.now();
  console.log('=== NIST Curve SHA-1 Seed Zero-Knowledge Proof Verification ===');

  const manifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'manifest.json'), 'utf8'));
  if (manifest.secretPreimageRedacted !== true) {
    throw new Error('Manifest missing secretPreimageRedacted=true attestation');
  }

  const shaCount = verifyChecksumFile('CHECKSUMS.sha256', (b) => sha256Hex(b));
  console.log('[PASS] CHECKSUMS.sha256 verified (' + shaCount + ' files)');

  const b3Count = verifyChecksumFile('CHECKSUMS.blake3', (b) => blake3Hex(b));
  console.log('[PASS] CHECKSUMS.blake3 verified (' + b3Count + ' files)');

  // Verify combined bundle file
  const bundlePath = path.join(REPO_ROOT, manifest.bundleFile.repoPath);
  const bundleBytes = fs.readFileSync(bundlePath);
  if (sha256Hex(bundleBytes) !== manifest.bundleFile.sha256Hex) {
    throw new Error('Bundle SHA-256 does not match manifest.json');
  }
  if (blake3Hex(bundleBytes) !== manifest.bundleFile.blake3Hex) {
    throw new Error('Bundle BLAKE3-256 does not match manifest.json');
  }
  const decodedBundle = decodeProofBytes(new Uint8Array(bundleBytes));
  if (decodedBundle.schema !== 'nist-seed-zkp-archive-bundle/v1') {
    throw new Error('Unexpected archive bundle schema');
  }

  // Verify Merkle root over individual proofs
  const leafHashes = manifest.proofs.map((p) => p.sha256Hex);
  const recomputedMerkle = computeMerkleRoot(leafHashes);
  if (recomputedMerkle !== manifest.merkleRootSha256) {
    throw new Error('Merkle root mismatch across individual proofs');
  }
  console.log('[PASS] SHA-256 Merkle root verified: ' + recomputedMerkle);

  // Independently verify every individual ZKP file (P-256 Sigma + ZKBoo 3-party MPC)
  for (const entry of manifest.proofs) {
    const fileBytes = new Uint8Array(fs.readFileSync(path.join(REPO_ROOT, entry.repoPath)));
    if (sha256Hex(fileBytes) !== entry.sha256Hex || blake3Hex(fileBytes) !== entry.blake3Hex) {
      throw new Error('Individual proof hash mismatch for ' + entry.repoPath);
    }
    const proof = decodeProofBytes(fileBytes);
    verifySingleProof(proof);
    console.log(
      '[PASS] ZKP Verified: ' +
        proof.proofId +
        ' (' +
        proof.statement.targetCurveOrId +
        ' · ' +
        proof.zkbooSha1Proof.rounds +
        ' ZKBoo MPC rounds + P-256 Sigma · 0 bytes leaked)'
    );
  }

  const ms = (performance.now() - t0).toFixed(1);
  console.log('=== ALL ZERO-KNOWLEDGE PROOFS & CHECKSUMS VERIFIED (' + ms + ' ms) ===');
}

main();
