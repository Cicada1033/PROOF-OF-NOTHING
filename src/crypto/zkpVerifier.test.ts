import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { blake3Hex, computeMerkleRoot, sha256Hex } from './primitives';
import {
  decodeProofBytes,
  tamperProofClone,
  verifySingleProofDetailed,
  type ZkProofBundle,
} from './zkpVerifier';

const MANIFEST_PATH = path.resolve(process.cwd(), 'manifest.json');
const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));

test('all 5 real PROOF-OF-NOTHING ZKP files pass SHA-256, BLAKE3-256, P-256 Sigma, ZKBoo 12-round MPC, and Merkle root', () => {
  const leafSha256s: string[] = [];

  for (const entry of manifest.proofs) {
    const raw = new Uint8Array(fs.readFileSync(path.resolve(process.cwd(), entry.repoPath)));
    const actualSha256 = sha256Hex(raw);
    const actualBlake3 = blake3Hex(raw);

    assert.equal(actualSha256, entry.sha256Hex, `SHA-256 mismatch on ${entry.repoPath}`);
    assert.equal(actualBlake3, entry.blake3Hex, `BLAKE3-256 mismatch on ${entry.repoPath}`);
    leafSha256s.push(actualSha256);

    const parsed = decodeProofBytes(raw) as ZkProofBundle;
    const report = verifySingleProofDetailed(parsed);

    assert.equal(report.valid, true, `Proof ${entry.proofId} failed: ${report.error}`);
    assert.equal(report.zeroLeakagePass, true);
    assert.equal(report.tamperSealPass, true);
    assert.equal(report.commitmentRootPass, true);
    assert.equal(report.sigmaPass, true);
    assert.equal(report.zkbooPass, true);
    assert.equal(report.roundDetails.length, 12);
    assert.ok(report.roundDetails.every((r) => r.passed));
  }

  const recomputedMerkle = computeMerkleRoot(leafSha256s);
  assert.equal(
    recomputedMerkle,
    '142464f48e67647e8bba4d3e58048fcebd01ecd0c8cc62e35dc34ac2782422a1'
  );
  assert.equal(recomputedMerkle, manifest.merkleRootSha256);
});

test('1-bit tampering in outer seal, P-256 Sigma response, or ZKBoo MPC seed is mathematically rejected', () => {
  const raw = new Uint8Array(
    fs.readFileSync(path.resolve(process.cwd(), manifest.proofs[0].repoPath))
  );
  const proof = decodeProofBytes(raw) as ZkProofBundle;

  const badSeal = verifySingleProofDetailed(tamperProofClone(proof, 'outer-seal'));
  assert.equal(badSeal.valid, false);
  assert.match(badSeal.error ?? '', /tamper seal/i);

  const badSigma = verifySingleProofDetailed(tamperProofClone(proof, 'p256-sigma'));
  assert.equal(badSigma.valid, false);
  assert.match(badSigma.error ?? '', /Okamoto-Schnorr Sigma equation/i);

  const badZkboo = verifySingleProofDetailed(tamperProofClone(proof, 'zkboo-tape'));
  assert.equal(badZkboo.valid, false);
  assert.match(badZkboo.error ?? '', /Round 0:/i);
});
