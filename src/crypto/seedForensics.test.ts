import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ANSI_X962_MINGHUA_SEEDS,
  MINGHUA_ASCII,
  MINGHUA_HEX,
  NIST_PRIME_CURVES,
  extractAsciiSignature,
  forgeAsciiSeed,
  generateLrand48Seeds,
  generateMinghuaSchnorrZkp,
  verifyMinghuaSchnorrZkp,
  verifyNistPrimeCurve,
} from './seedForensics';

test('all 14 ANSI X9.62 binary-field seeds embed exact ASCII "MinghuaQu" (5 byte-aligned, 9 nibble-shifted)', () => {
  assert.equal(ANSI_X962_MINGHUA_SEEDS.length, 14);
  let byteAligned = 0;
  let nibbleShifted = 0;

  for (const rec of ANSI_X962_MINGHUA_SEEDS) {
    const ext = extractAsciiSignature(rec.seedHex);
    assert.equal(ext.found, true, `Signature missing in ${rec.curve}`);
    assert.equal(ext.decodedAscii, MINGHUA_ASCII);
    assert.equal(ext.matchedHex, MINGHUA_HEX);
    assert.equal(ext.nibbleOffset, rec.nibbleOffset);
    assert.equal(ext.alignment, rec.alignment);
    if (ext.alignment === 'byte-aligned') byteAligned++;
    else nibbleShifted++;
  }

  assert.equal(byteAligned, 5);
  assert.equal(nibbleShifted, 9);
});

test('Schnorr NIZK proof verifies for all 14 ANSI X9.62 MinghuaQu seeds and rejects forged response', () => {
  for (const rec of ANSI_X962_MINGHUA_SEEDS) {
    const proof = generateMinghuaSchnorrZkp(rec.curve, rec.seedHex, '1234567890abcdef1234567890abcdef');
    assert.equal(verifyMinghuaSchnorrZkp(proof), true, `Schnorr NIZK failed for ${rec.curve}`);
  }

  const sample = generateMinghuaSchnorrZkp(
    ANSI_X962_MINGHUA_SEEDS[0].curve,
    ANSI_X962_MINGHUA_SEEDS[0].seedHex,
    'deadbeefcafebabe'
  );
  const tampered = {
    ...sample,
    responseSHex: (sample.responseSHex[0] === '0' ? '1' : '0') + sample.responseSHex.slice(1),
  };
  assert.equal(verifyMinghuaSchnorrZkp(tampered), false);
});

test('interactive IEEE 1363 fake seed forger embeds custom ASCII payload and computes valid 40-char SHA-1', () => {
  const forged = forgeAsciiSeed('MinghuaQu', 'nibble-shifted', 7);
  assert.equal(forged.forgedSeedHex.length, 40);
  assert.equal(forged.sha1DigestHex.length, 40);
  assert.equal(forged.nibbleOffset % 2, 1);
  const ext = extractAsciiSignature(forged.forgedSeedHex);
  assert.equal(ext.found, true);
  assert.equal(ext.decodedAscii, 'MinghuaQu');
});

test('lrand48 timestamp generator deterministically generates 160-bit candidate seeds and SHA-1 digests', () => {
  const run1 = generateLrand48Seeds(871718400, 3); // Aug 16, 1997 UTC
  const run2 = generateLrand48Seeds(871718400, 3);
  assert.deepEqual(run1, run2);
  assert.equal(run1.length, 3);
  for (const c of run1) {
    assert.equal(c.seed160Hex.length, 40);
    assert.equal(c.sha1OfSeedHex.length, 40);
  }
});

test('all 5 NIST prime curves (P-192..P-521) verify FIPS 186-2 SHA-1 derivation and b^2*c == -27 (mod p)', () => {
  assert.equal(NIST_PRIME_CURVES.length, 5);
  for (const spec of NIST_PRIME_CURVES) {
    const res = verifyNistPrimeCurve(spec);
    assert.equal(res.verified, true, `FIPS 186-2 derivation failed for ${spec.name}`);
    assert.equal(res.equationSatisfied, true);
  }
});
