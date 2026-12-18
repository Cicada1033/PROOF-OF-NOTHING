import { blake3Hex, sha256Hex, sha256HexText } from './primitives';
import {
  P256_G,
  P256_H,
  P256_N,
  ecAdd,
  ecMul,
  isOnP256,
  type EcPoint,
} from './zkpVerifier';
import { canonicalStringify } from './receipts';

export interface VerifiedNizkpPackage {
  schema: 'proof-of-nothing-p256-nizkp/v1';
  packageId: string;
  curve: 'NIST-P256';
  protocol: 'Pedersen-Okamoto-Schnorr-FiatShamir-SHA256';
  secretWitnessRedacted: true;
  statement: {
    domain: string;
    statementLabel: string;
    publicClaimSha256: string;
    merkleAnchorSha256: string;
  };
  proof: {
    commitmentC: { x: string; y: string };
    nonceCommitmentR: { x: string; y: string };
    challengeEHex: string;
    responseSwHex: string;
    responseSrHex: string;
  };
  packageIntegritySha256: string;
  packageIntegrityBlake3: string;
}

export interface NizkpVerificationResult {
  valid: boolean;
  sealValid: boolean;
  zeroLeakageValid: boolean;
  pointsOnCurve: boolean;
  challengeValid: boolean;
  groupEquationHolds: boolean;
  lhsXHex: string;
  rhsXHex: string;
  durationMs: number;
  error?: string;
}

const DOMAIN_TAG = 'PROOF-OF-NOTHING-P256-NIZKP-v1';

const modN = (a: bigint): bigint => {
  const r = a % P256_N;
  return r >= 0n ? r : r + P256_N;
};

const scalarHex = (s: bigint): string => modN(s).toString(16).padStart(64, '0');
const coordHex = (c: bigint): string => c.toString(16).padStart(64, '0');

function deriveDeterministicScalar(domain: string, material: string): bigint {
  let ctr = 0;
  while (ctr < 64) {
    const h = BigInt('0x' + sha256HexText(`${domain}|${ctr}|${material}`));
    const s = modN(h);
    if (s > 1n) return s;
    ctr++;
  }
  throw new Error('Failed to derive non-zero P-256 scalar');
}

/**
 * Generates a real, non-interactive zero-knowledge proof (Pedersen commitment
 * + Okamoto-Schnorr Fiat-Shamir Sigma protocol on NIST P-256) proving possession
 * of a private witness phrase bound to a public claim and Merkle anchor, with
 * zero secret bytes written into the resulting package.
 */
export function generateP256NizkpPackage(input: {
  statementLabel: string;
  publicClaimText: string;
  merkleAnchorSha256: string;
  privateWitnessSecret: string;
}): VerifiedNizkpPackage {
  const cleanLabel = input.statementLabel.trim();
  const cleanClaim = input.publicClaimText.trim();
  const cleanAnchor = input.merkleAnchorSha256.trim().toLowerCase();
  const secret = input.privateWitnessSecret;

  if (!cleanLabel) throw new Error('Statement label is required');
  if (!cleanClaim) throw new Error('Public claim text is required');
  if (!/^[0-9a-f]{64}$/.test(cleanAnchor)) {
    throw new Error('Merkle anchor must be a valid 64-character hex SHA-256 digest');
  }
  if (!secret || secret.length < 4) {
    throw new Error('Private witness secret must be at least 4 characters');
  }

  const publicClaimSha256 = sha256HexText(cleanClaim);

  // Derive witness scalar w and blinding scalar r strictly in memory; never serialize either
  const w = deriveDeterministicScalar('NIZKP-WITNESS-W', `${secret}|${publicClaimSha256}`);
  const r = deriveDeterministicScalar('NIZKP-BLIND-R', `${secret}|${cleanAnchor}`);

  // Pedersen commitment C = w*G + r*H
  const C = ecAdd(ecMul(w, P256_G), ecMul(r, P256_H));

  // Deterministic RFC-6979-style ephemeral nonces (k_w, k_r)
  const kw = deriveDeterministicScalar('NIZKP-NONCE-KW', `${w.toString(16)}|${cleanLabel}|${publicClaimSha256}`);
  const kr = deriveDeterministicScalar('NIZKP-NONCE-KR', `${r.toString(16)}|${cleanLabel}|${cleanAnchor}`);
  const R = ecAdd(ecMul(kw, P256_G), ecMul(kr, P256_H));

  const cHex = { x: coordHex(C.x), y: coordHex(C.y) };
  const rHex = { x: coordHex(R.x), y: coordHex(R.y) };

  // Fiat-Shamir challenge e = SHA256(domain || statement || C || R) mod n
  const transcript = [
    DOMAIN_TAG,
    cleanLabel,
    publicClaimSha256,
    cleanAnchor,
    cHex.x,
    cHex.y,
    rHex.x,
    rHex.y,
  ].join('|');
  const e = modN(BigInt('0x' + sha256HexText(transcript)));

  // Okamoto-Schnorr responses: s_w = k_w + e*w (mod n), s_r = k_r + e*r (mod n)
  const sw = modN(kw + e * w);
  const sr = modN(kr + e * r);

  const core = {
    schema: 'proof-of-nothing-p256-nizkp/v1' as const,
    curve: 'NIST-P256' as const,
    protocol: 'Pedersen-Okamoto-Schnorr-FiatShamir-SHA256' as const,
    secretWitnessRedacted: true as const,
    statement: {
      domain: DOMAIN_TAG,
      statementLabel: cleanLabel,
      publicClaimSha256,
      merkleAnchorSha256: cleanAnchor,
    },
    proof: {
      commitmentC: cHex,
      nonceCommitmentR: rHex,
      challengeEHex: scalarHex(e),
      responseSwHex: scalarHex(sw),
      responseSrHex: scalarHex(sr),
    },
  };

  const canonicalCoreBytes = new TextEncoder().encode(canonicalStringify(core));
  const packageIntegritySha256 = sha256Hex(canonicalCoreBytes);
  const packageIntegrityBlake3 = blake3Hex(canonicalCoreBytes);

  return {
    ...core,
    packageId: `nizkp-${packageIntegritySha256.slice(0, 16)}`,
    packageIntegritySha256,
    packageIntegrityBlake3,
  };
}

/**
 * Verifies a P-256 NIZKP package:
 *  1. Zero-leakage forbidden-key check
 *  2. Outer canonical SHA-256 & BLAKE3-256 seal verification
 *  3. NIST P-256 on-curve validation for C and R
 *  4. Fiat-Shamir SHA-256 challenge recomputation
 *  5. Elliptic-curve group equation: s_w * G + s_r * H == R + e * C
 */
export function verifyP256NizkpPackage(pkg: VerifiedNizkpPackage): NizkpVerificationResult {
  const t0 = performance.now();
  try {
    if (!pkg || pkg.schema !== 'proof-of-nothing-p256-nizkp/v1') {
      throw new Error('Invalid NIZKP package schema');
    }
    if (pkg.secretWitnessRedacted !== true) {
      throw new Error('Zero-leakage flag missing');
    }
    const forbidden = ['privateWitnessSecret', 'witness', 'secret', 'blindingFactor'];
    for (const key of forbidden) {
      if (key in (pkg as unknown as Record<string, unknown>)) {
        throw new Error(`Forbidden secret field "${key}" leaked in package`);
      }
    }

    const core = {
      schema: pkg.schema,
      curve: pkg.curve,
      protocol: pkg.protocol,
      secretWitnessRedacted: pkg.secretWitnessRedacted,
      statement: pkg.statement,
      proof: pkg.proof,
    };
    const coreBytes = new TextEncoder().encode(canonicalStringify(core));
    const expectedSha = sha256Hex(coreBytes);
    const expectedB3 = blake3Hex(coreBytes);
    const sealValid =
      expectedSha === pkg.packageIntegritySha256 && expectedB3 === pkg.packageIntegrityBlake3;
    if (!sealValid) {
      throw new Error('Package canonical SHA-256 / BLAKE3-256 integrity seal mismatch');
    }

    const C: EcPoint = {
      x: BigInt('0x' + pkg.proof.commitmentC.x),
      y: BigInt('0x' + pkg.proof.commitmentC.y),
    };
    const R: EcPoint = {
      x: BigInt('0x' + pkg.proof.nonceCommitmentR.x),
      y: BigInt('0x' + pkg.proof.nonceCommitmentR.y),
    };
    const pointsOnCurve = isOnP256(C) && isOnP256(R);
    if (!pointsOnCurve) {
      throw new Error('Commitment C or nonce R is not on NIST P-256');
    }

    const transcript = [
      pkg.statement.domain,
      pkg.statement.statementLabel,
      pkg.statement.publicClaimSha256,
      pkg.statement.merkleAnchorSha256,
      pkg.proof.commitmentC.x,
      pkg.proof.commitmentC.y,
      pkg.proof.nonceCommitmentR.x,
      pkg.proof.nonceCommitmentR.y,
    ].join('|');
    const expectedE = modN(BigInt('0x' + sha256HexText(transcript)));
    const challengeValid = expectedE === BigInt('0x' + pkg.proof.challengeEHex);
    if (!challengeValid) {
      throw new Error('Fiat-Shamir challenge e mismatch');
    }

    const lhs = ecAdd(
      ecMul(BigInt('0x' + pkg.proof.responseSwHex), P256_G),
      ecMul(BigInt('0x' + pkg.proof.responseSrHex), P256_H)
    );
    const rhs = ecAdd(R, ecMul(expectedE, C));
    const groupEquationHolds =
      !lhs.infinity && !rhs.infinity && lhs.x === rhs.x && lhs.y === rhs.y;
    if (!groupEquationHolds) {
      throw new Error('P-256 equation s_w*G + s_r*H == R + e*C failed');
    }

    return {
      valid: true,
      sealValid: true,
      zeroLeakageValid: true,
      pointsOnCurve: true,
      challengeValid: true,
      groupEquationHolds: true,
      lhsXHex: coordHex(lhs.x),
      rhsXHex: coordHex(rhs.x),
      durationMs: Number((performance.now() - t0).toFixed(1)),
    };
  } catch (err) {
    return {
      valid: false,
      sealValid: false,
      zeroLeakageValid: true,
      pointsOnCurve: false,
      challengeValid: false,
      groupEquationHolds: false,
      lhsXHex: '',
      rhsXHex: '',
      durationMs: Number((performance.now() - t0).toFixed(1)),
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function tamperNizkpPackageScalar(pkg: VerifiedNizkpPackage): VerifiedNizkpPackage {
  const clone: VerifiedNizkpPackage = JSON.parse(JSON.stringify(pkg));
  const last = clone.proof.responseSwHex.slice(-1);
  clone.proof.responseSwHex =
    clone.proof.responseSwHex.slice(0, -1) + (last === '0' ? '1' : '0');
  const core = {
    schema: clone.schema,
    curve: clone.curve,
    protocol: clone.protocol,
    secretWitnessRedacted: clone.secretWitnessRedacted,
    statement: clone.statement,
    proof: clone.proof,
  };
  const bytes = new TextEncoder().encode(canonicalStringify(core));
  clone.packageIntegritySha256 = sha256Hex(bytes);
  clone.packageIntegrityBlake3 = blake3Hex(bytes);
  return clone;
}
