import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { blake3Hex, sha256Hex } from './primitives';
import {
  CAPTURED_EXHIBITS,
  MERKLE_ROOT_SHA256,
  computeCicadaKeyOwnershipSoundness,
} from './keyOwnershipProof';

test('Cicada1033 key-ownership soundness math bounds 5x12 ZKBoo forgery below 3e-11 with 0 leaked bytes', () => {
  const s = computeCicadaKeyOwnershipSoundness(5, 12);
  assert.equal(s.proofCount, 5);
  assert.equal(s.roundsPerProof, 12);
  assert.equal(s.totalMpcRounds, 60);
  assert.ok(s.singleProofSoundnessError < 0.008 && s.singleProofSoundnessError > 0.007);
  assert.ok(s.combinedSoundnessError < 2.8e-11 && s.combinedSoundnessError > 2.7e-11);
  assert.ok(s.combinedForgeOddsDenominator > 36_700_000_000);
  assert.equal(s.p256SecurityBits, 128);
  assert.equal(s.leakedSecretBytes, 0);
  assert.equal(s.merkleRootSha256, MERKLE_ROOT_SHA256);
});

test('all 15 exhibits in evidence/EVIDENCE_MANIFEST.json exist and match SHA-256 and BLAKE3-256 checksums', () => {
  const root = process.cwd();
  const manifestPath = path.join(root, 'evidence', 'EVIDENCE_MANIFEST.json');
  assert.ok(fs.existsSync(manifestPath), 'evidence/EVIDENCE_MANIFEST.json must exist');

  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  assert.equal(manifest.exhibits.length, 15);
  assert.equal(manifest.merkleRootSha256, MERKLE_ROOT_SHA256);

  for (const item of manifest.exhibits) {
    const absPath = path.join(root, item.path);
    assert.ok(fs.existsSync(absPath), `Missing exhibit file: ${item.path}`);
    const buf = fs.readFileSync(absPath);
    const u8 = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    assert.equal(buf.length, item.byteLength, `Byte length mismatch for ${item.path}`);
    assert.equal(sha256Hex(u8), item.sha256Hex, `SHA-256 mismatch for ${item.path}`);
    assert.equal(blake3Hex(u8), item.blake3Hex, `BLAKE3-256 mismatch for ${item.path}`);
  }
});

test('captured transcripts preserve verbatim conflict-of-interest evidence across all 3 exhibits', () => {
  const root = process.cwd();
  assert.equal(CAPTURED_EXHIBITS.length, 3);

  const filippoTxt = fs.readFileSync(
    path.join(root, 'evidence/captures/filippo-seeds-bounty.txt'),
    'utf8'
  );
  const saweisTxt = fs.readFileSync(
    path.join(root, 'evidence/captures/saweis-nist-curve-seed-origins.txt'),
    'utf8'
  );
  const anthropicTxt = fs.readFileSync(
    path.join(root, 'evidence/captures/anthropic-ecdsa-curve-origins.txt'),
    'utf8'
  );

  // Conflict of interest: Amir Omidi & Steve Weis appear on both Filippo's bounty and Anthropic's claim
  assert.ok(filippoTxt.includes('Amir Omidi'), 'Filippo capture must preserve Amir Omidi donor credit');
  assert.ok(filippoTxt.includes('Steve Weis'), 'Filippo capture must preserve Steve Weis credit');
  assert.ok(saweisTxt.includes('Update 2026: They are timestamps!'), 'saweis.net capture must preserve 2026 edit');
  assert.ok(anthropicTxt.includes('Amir Omidi') && anthropicTxt.includes('Steve Weis'), 'Anthropic capture must preserve both team credits');
  assert.ok(anthropicTxt.includes('candidate 876'), 'Anthropic capture must preserve skipped P-256 candidate 876 admission');
});

test('GitHub Pages deployment artifacts and deduplicated ZIP package are intact and verified', () => {
  const root = process.cwd();
  assert.ok(
    fs.existsSync(path.join(root, '.github/workflows/deploy-pages.yml')),
    'GitHub Actions Pages workflow must exist'
  );
  assert.equal(
    fs.existsSync(path.join(root, 'public')),
    false,
    'Duplicate public/ mirror directory should not exist (Vite serves canonical root assets)'
  );
  assert.equal(
    fs.existsSync(path.join(root, 'docs')),
    false,
    'Duplicate docs/ build mirror directory should not exist (GitHub Actions deploys dist/)'
  );
  assert.ok(fs.existsSync(path.join(root, 'dist/index.html')), 'Built dist/index.html must exist');
  assert.ok(fs.existsSync(path.join(root, 'dist/.nojekyll')), 'dist/.nojekyll must exist');

  const meta = JSON.parse(fs.readFileSync(path.join(root, 'PACKAGE_META.json'), 'utf8'));
  const zipPath = path.join(root, meta.filename);
  const distZipPath = path.join(root, 'dist', meta.filename);

  for (const p of [zipPath, distZipPath]) {
    assert.ok(fs.existsSync(p), `Missing package zip at ${p}`);
  }

  const buf = fs.readFileSync(zipPath);
  // Standard ZIP local file header magic bytes: PK\x03\x04
  assert.equal(buf[0], 0x50);
  assert.equal(buf[1], 0x4b);
  assert.equal(buf[2], 0x03);
  assert.equal(buf[3], 0x04);

  const u8 = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  assert.equal(sha256Hex(u8), meta.sha256Hex);
  assert.equal(blake3Hex(u8), meta.blake3Hex);
  assert.ok(meta.fileCount >= 40 && meta.fileCount <= 120, 'Deduplicated ZIP archive should contain canonical files only');

  // Verify standalone PROOF-OF-NOTHING.html includes direct download link to the complete package
  const offlineHtml = fs.readFileSync(path.join(root, 'PROOF-OF-NOTHING.html'), 'utf8');
  assert.ok(
    offlineHtml.includes('href="./PROOF-OF-NOTHING-complete-package.zip"'),
    'PROOF-OF-NOTHING.html must include direct download link for complete package ZIP'
  );
});
