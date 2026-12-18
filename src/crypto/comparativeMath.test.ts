import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeAll14MinghuaSeeds,
  analyzeMinghuaSeedFraud,
  forgeAndTestCustomFakeSeed,
} from './comparativeMath';
import { ANSI_X962_MINGHUA_SEEDS } from './seedForensics';

test('all 14 ANSI X9.62 MinghuaQu seeds fail real randomness, preimage, and ZKP verification', () => {
  const summary = analyzeAll14MinghuaSeeds();
  assert.equal(summary.totalCurves, 14);
  assert.equal(summary.failedCount, 14);
  assert.equal(summary.passedCount, 0);
  assert.equal(summary.byteAlignedCount, 5);
  assert.equal(summary.nibbleShiftedCount, 9);
  assert.ok(summary.combinedLog10Probability < -270, 'Combined probability must be below 10^-270');

  for (const audit of summary.audits) {
    assert.equal(audit.decodedName, 'MinghuaQu');
    assert.equal(audit.injectedHex, '4D696E676875615175');
    assert.equal(audit.nibbles.length, 40);
    assert.equal(audit.onesCount + audit.zerosCount, 160);
    assert.equal(audit.preimageMatchesSeed, false);
    assert.equal(audit.randomnessTestPassed, false);
    assert.equal(audit.zkpVerificationPassed, false);
    assert.equal(audit.overallVerified, false);
    assert.equal(audit.sha1OfMinghuaQuHex.length, 40);
  }
});

test('single curve nibble map highlights exactly 18 hex nibbles (72 bits) spelling MinghuaQu', () => {
  const audit = analyzeMinghuaSeedFraud(ANSI_X962_MINGHUA_SEEDS[0]);
  const highlighted = audit.nibbles.filter((n) => n.isInjectedName);
  assert.equal(highlighted.length, 18);
  const chars = highlighted
    .map((n) => n.asciiCharLabel)
    .filter((c): c is string => c !== null)
    .join('');
  assert.equal(chars, 'MinghuaQu');
  assert.ok(audit.singleSeedChance < 1e-19);
});

test('custom fake seed forger proves naive IEEE 1363 forward hash passes while forensic check catches forgery', () => {
  const res = forgeAndTestCustomFakeSeed('ALICE123', 'nibble-shifted');
  assert.equal(res.forgedSeedHex.length, 40);
  assert.equal(res.downstreamSha1OfSeedHex.length, 40);
  assert.equal(res.passesNaiveIeee1363ForwardHash, true);
  assert.equal(res.passesForensicRandomnessCheck, false);
  assert.notEqual(res.sha1OfInputTextHex, res.forgedSeedHex);
  assert.ok(res.chanceIfRandomLog10 < -15);
});
