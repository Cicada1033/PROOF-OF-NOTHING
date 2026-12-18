import { blake3Hex, sha256Hex } from './primitives';
import {
  ARCHITECT_BTC_ADDRESS,
  ARCHITECT_HANDLE,
  validateBase58CheckBtcAddress,
} from './btcAddress';
import { MERKLE_ROOT_SHA256 } from './keyOwnershipProof';

export interface DeterministicReceiptPayload {
  schema: 'proof-of-nothing-deterministic-receipt/v1';
  repository: 'sha-256';
  architect: string;
  btcTipAddress: string;
  btcBase58CheckValid: boolean;
  btcChecksumHex: string;
  merkleRootSha256: string;
  minghuaCurvesAudited: number;
  minghuaCurvesFailed: number;
  zkpProofsVerified: number;
  zkpTotalMpcRounds: number;
  secretBytesLeaked: number;
  subjectLabel: string;
  artifactDigests: Array<{ name: string; sha256Hex: string }>;
}

export interface DeterministicAuditReceipt {
  payload: DeterministicReceiptPayload;
  canonicalJson: string;
  byteLength: number;
  receiptSha256: string;
  receiptBlake3: string;
  receiptId: string;
}

export interface ReceiptVerificationOutcome {
  valid: boolean;
  expectedSha256: string;
  computedSha256: string;
  expectedBlake3: string;
  computedBlake3: string;
  btcCheckValid: boolean;
  error?: string;
}

/**
 * Deterministic canonical JSON serialization with lexicographically sorted keys
 * so identical structured inputs always produce identical UTF-8 bytes and SHA-256 digests.
 */
export function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalStringify(item)).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const entries: string[] = [];
  for (const key of keys) {
    if (obj[key] === undefined) continue;
    entries.push(JSON.stringify(key) + ':' + canonicalStringify(obj[key]));
  }
  return '{' + entries.join(',') + '}';
}

export function generateDeterministicReceipt(options: {
  subjectLabel: string;
  minghuaCurvesAudited: number;
  minghuaCurvesFailed: number;
  zkpProofsVerified: number;
  zkpTotalMpcRounds: number;
  merkleRootSha256?: string;
  artifactDigests?: Array<{ name: string; sha256Hex: string }>;
}): DeterministicAuditReceipt {
  const btcCheck = validateBase58CheckBtcAddress(ARCHITECT_BTC_ADDRESS);
  if (!btcCheck.valid) {
    throw new Error('Architect BTC address failed Base58Check validation');
  }

  const sortedArtifacts = [...(options.artifactDigests ?? [])]
    .map((a) => ({ name: a.name.trim(), sha256Hex: a.sha256Hex.trim().toLowerCase() }))
    .sort((a, b) => a.name.localeCompare(b.name));

  const payload: DeterministicReceiptPayload = {
    schema: 'proof-of-nothing-deterministic-receipt/v1',
    repository: 'sha-256',
    architect: ARCHITECT_HANDLE,
    btcTipAddress: ARCHITECT_BTC_ADDRESS,
    btcBase58CheckValid: btcCheck.valid,
    btcChecksumHex: btcCheck.checksumHex,
    merkleRootSha256: (options.merkleRootSha256 ?? MERKLE_ROOT_SHA256).toLowerCase(),
    minghuaCurvesAudited: options.minghuaCurvesAudited,
    minghuaCurvesFailed: options.minghuaCurvesFailed,
    zkpProofsVerified: options.zkpProofsVerified,
    zkpTotalMpcRounds: options.zkpTotalMpcRounds,
    secretBytesLeaked: 0,
    subjectLabel: options.subjectLabel.trim() || 'PROOF-OF-NOTHING Forensic Audit',
    artifactDigests: sortedArtifacts,
  };

  const canonicalJson = canonicalStringify(payload);
  const bytes = new TextEncoder().encode(canonicalJson);
  const receiptSha256 = sha256Hex(bytes);
  const receiptBlake3 = blake3Hex(bytes);

  return {
    payload,
    canonicalJson,
    byteLength: bytes.length,
    receiptSha256,
    receiptBlake3,
    receiptId: `rcpt-${receiptSha256.slice(0, 16)}`,
  };
}

export function verifyDeterministicReceipt(
  receipt: DeterministicAuditReceipt
): ReceiptVerificationOutcome {
  try {
    if (
      !receipt ||
      !receipt.payload ||
      receipt.payload.schema !== 'proof-of-nothing-deterministic-receipt/v1'
    ) {
      throw new Error('Unsupported or malformed receipt schema');
    }
    const recomputedCanonical = canonicalStringify(receipt.payload);
    const bytes = new TextEncoder().encode(recomputedCanonical);
    const computedSha256 = sha256Hex(bytes);
    const computedBlake3 = blake3Hex(bytes);
    const btcCheck = validateBase58CheckBtcAddress(receipt.payload.btcTipAddress);

    const shaMatches = computedSha256 === receipt.receiptSha256;
    const b3Matches = computedBlake3 === receipt.receiptBlake3;
    const valid = shaMatches && b3Matches && btcCheck.valid;

    return {
      valid,
      expectedSha256: receipt.receiptSha256,
      computedSha256,
      expectedBlake3: receipt.receiptBlake3,
      computedBlake3,
      btcCheckValid: btcCheck.valid,
      error: !shaMatches
        ? 'Receipt SHA-256 digest mismatch'
        : !b3Matches
          ? 'Receipt BLAKE3-256 digest mismatch'
          : !btcCheck.valid
            ? 'Embedded BTC Base58Check address invalid'
            : undefined,
    };
  } catch (err) {
    return {
      valid: false,
      expectedSha256: receipt?.receiptSha256 ?? '',
      computedSha256: '',
      expectedBlake3: receipt?.receiptBlake3 ?? '',
      computedBlake3: '',
      btcCheckValid: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
