/**
 * Zero-dependency, synchronous cryptographic hash primitives (SHA-256, SHA-1, BLAKE3-256)
 * plus byte/hex/base64/Merkle helpers shared identically by Browser and Node.js.
 */

const textEncoder = new TextEncoder();

export function utf8ToBytes(text: string): Uint8Array {
  return textEncoder.encode(text);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0) {
    throw new Error('Invalid hex string length');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function base64ToBytes(b64: string): Uint8Array {
  if (typeof globalThis.atob === 'function') {
    const bin = globalThis.atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }
  // Node.js fallback
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

export function b64ToUint32Array(b64: string): Uint32Array {
  const bytes = base64ToBytes(b64);
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return new Uint32Array(copy.buffer);
}

export function rotl32(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

export function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

// ============================================================================
// Pure Synchronous SHA-256 (FIPS 180-4)
// ============================================================================

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Bytes(data: Uint8Array): Uint8Array {
  const len = data.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const paddedLen = ((len + 9 + 63) >>> 6) << 6;
  const padded = new Uint8Array(paddedLen);
  padded.set(data, 0);
  padded[len] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(paddedLen - 8, bitLenHi, false);
  dv.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = dv.getUint32(offset + (i << 2), false);
    }
    for (let i = 16; i < 64; i++) {
      const w15 = w[i - 15];
      const w2 = w[i - 2];
      const s0 = rotr32(w15, 7) ^ rotr32(w15, 18) ^ (w15 >>> 3);
      const s1 = rotr32(w2, 17) ^ rotr32(w2, 19) ^ (w2 >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false);
  odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false);
  odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false);
  odv.setUint32(20, h5, false);
  odv.setUint32(24, h6, false);
  odv.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(data: Uint8Array): string {
  return bytesToHex(sha256Bytes(data));
}

export function sha256HexText(text: string): string {
  return sha256Hex(utf8ToBytes(text));
}

// ============================================================================
// Pure Synchronous SHA-1 (FIPS 180-4) for FIPS 186-2 Curve Derivation & Forgery
// ============================================================================

export function sha1Bytes(data: Uint8Array): Uint8Array {
  const len = data.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const paddedLen = ((len + 9 + 63) >>> 6) << 6;
  const padded = new Uint8Array(paddedLen);
  padded.set(data, 0);
  padded[len] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(paddedLen - 8, bitLenHi, false);
  dv.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const w = new Uint32Array(80);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = dv.getUint32(offset + (i << 2), false);
    }
    for (let i = 16; i < 80; i++) {
      w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;

    for (let i = 0; i < 80; i++) {
      let f: number;
      let k: number;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      const temp = (rotl32(a, 5) + f + e + k + w[i]) >>> 0;
      e = d;
      d = c;
      c = rotl32(b, 30);
      b = a;
      a = temp;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
  }

  const out = new Uint8Array(20);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false);
  odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false);
  odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false);
  return out;
}

export function sha1Hex(data: Uint8Array): string {
  return bytesToHex(sha1Bytes(data));
}

// ============================================================================
// Pure Synchronous BLAKE3-256 (Official Spec — exact match to scripts/verify.mjs)
// ============================================================================

const BLAKE3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const BLAKE3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

function blake3Compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counter: bigint,
  blockLen: number,
  flags: number
): Uint32Array {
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
  const g = (a: number, b: number, c: number, d: number, mx: number, my: number) => {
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

function bytesToLeWords16(bytes: Uint8Array, offset: number, length: number): Uint32Array {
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

function parentWords(leftCv: Uint32Array, rightCv: Uint32Array): Uint32Array {
  const block = new Uint32Array(16);
  for (let i = 0; i < 8; i++) {
    block[i] = leftCv[i];
    block[i + 8] = rightCv[i];
  }
  return block;
}

export function blake3Hex(input: Uint8Array): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const cvStack: Uint32Array[] = [];
  let chunkCounter = 0n;
  let offset = 0;
  const totalLen = bytes.length;

  const processChunk = (chunkOff: number, chunkLen: number, counter: bigint, isRoot: boolean) => {
    let cv: Uint32Array = new Uint32Array(BLAKE3_IV);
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

  let rootWords: Uint32Array;
  if (totalLen <= 1024) {
    rootWords = processChunk(0, totalLen, 0n, true);
  } else {
    while (totalLen - offset > 1024) {
      let newCv = processChunk(offset, 1024, chunkCounter, false);
      offset += 1024;
      chunkCounter += 1n;
      let totalChunks = chunkCounter;
      while ((totalChunks & 1n) === 0n) {
        const leftCv = cvStack.pop()!;
        newCv = blake3Compress(BLAKE3_IV, parentWords(leftCv, newCv), 0n, 64, 4).subarray(0, 8);
        totalChunks >>= 1n;
      }
      cvStack.push(newCv);
    }
    let rightCv = processChunk(offset, totalLen - offset, chunkCounter, false);
    while (cvStack.length > 1) {
      const leftCv = cvStack.pop()!;
      rightCv = blake3Compress(BLAKE3_IV, parentWords(leftCv, rightCv), 0n, 64, 4).subarray(0, 8);
    }
    rootWords = blake3Compress(BLAKE3_IV, parentWords(cvStack.pop()!, rightCv), 0n, 64, 4 | 8).subarray(0, 8);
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

export function computeMerkleRoot(leafHexes: string[]): string {
  if (leafHexes.length === 0) return '';
  let level = leafHexes.map((h) => hexToBytes(h));
  while (level.length > 1) {
    const next: Uint8Array[] = [];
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
  return bytesToHex(level[0]);
}
