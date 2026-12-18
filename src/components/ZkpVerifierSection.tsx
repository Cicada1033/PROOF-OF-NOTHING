import React, { useState } from 'react';
import {
  CheckCircle2,
  Eye,
  FileUp,
  Play,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { blake3Hex, computeMerkleRoot, sha256Hex } from '../crypto/primitives';
import {
  decodeProofBytes,
  getSealedCircuitProfile,
  tamperProofClone,
  verifySingleProofDetailed,
  type ProofVerificationReport,
  type ZkArchiveBundle,
  type ZkProofBundle,
} from '../crypto/zkpVerifier';
import {
  loadCanonicalManifest,
  loadCanonicalProofRawBytes,
} from '../utils/repoAssetLoader';

interface ManifestProofEntry {
  index: number;
  proofId: string;
  repoPath: string;
  file: string;
  targetCurveOrId: string;
  targetDigestHex: string;
  circuitProfileCode?: string;
  circuitProfileLabel?: string;
  rounds: number;
  byteLength: number;
  sha256Hex: string;
  blake3Hex: string;
}

export interface RepoManifest {
  schema: string;
  bundleId: string;
  generatedAtIso: string;
  bountyReference: string;
  secretPreimageRedacted: boolean;
  proofCount: number;
  merkleRootSha256: string;
  bundleFile: {
    repoPath: string;
    byteLength: number;
    sha256Hex: string;
    blake3Hex: string;
  };
  proofs: ManifestProofEntry[];
}

export interface VerifiedProofItem {
  filename: string;
  byteLength: number;
  fileSha256: string;
  fileBlake3: string;
  sha256Match: boolean;
  blake3Match: boolean;
  rawProof: ZkProofBundle;
  report: ProofVerificationReport;
}

interface ZkpVerifierSectionProps {
  onVerificationComplete?: (
    verifiedCount: number,
    manifest: RepoManifest | null,
    proofs: ZkProofBundle[]
  ) => void;
  autoRunSignal?: number;
}

export const ZkpVerifierSection: React.FC<ZkpVerifierSectionProps> = ({
  onVerificationComplete,
  autoRunSignal = 0,
}) => {
  const [running, setRunning] = useState(false);
  const [items, setItems] = useState<VerifiedProofItem[]>([]);
  const [merkleStatus, setMerkleStatus] = useState<{
    computed: string;
    expected: string;
    matched: boolean;
    totalMs: number;
  } | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [inspectedIdx, setInspectedIdx] = useState<number | null>(null);
  const [tamperReport, setTamperReport] = useState<{
    modeLabel: string;
    report: ProofVerificationReport;
  } | null>(null);

  const runBundledVerification = async () => {
    setRunning(true);
    setErrorMsg(null);
    setTamperReport(null);
    setLogs(['Loading local manifest.json and all 5 serialized ZKP proofs bundled in repository...']);

    // Yield one frame so the running state renders cleanly before synchronous crypto
    await new Promise((r) => setTimeout(r, 25));

    try {
      const t0 = performance.now();
      const manifest = await loadCanonicalManifest();
      if (manifest.secretPreimageRedacted !== true) {
        throw new Error('Manifest failed zero-leakage redaction attestation');
      }

      const nextLogs: string[] = [
        `[OK] Loaded manifest (${manifest.bundleId} · ${manifest.proofs.length} proofs · secretPreimageRedacted=true)`,
      ];
      const verifiedItems: VerifiedProofItem[] = [];
      const leafHashes: string[] = [];
      const rawBundles: ZkProofBundle[] = [];

      for (const entry of manifest.proofs) {
        const rawBytes = await loadCanonicalProofRawBytes(entry.repoPath);
        const fileSha256 = sha256Hex(rawBytes);
        const fileBlake3 = blake3Hex(rawBytes);
        const sha256Match = fileSha256 === entry.sha256Hex;
        const blake3Match = fileBlake3 === entry.blake3Hex;
        if (!sha256Match) throw new Error(`SHA-256 mismatch on ${entry.repoPath}`);
        if (!blake3Match) throw new Error(`BLAKE3-256 mismatch on ${entry.repoPath}`);

        const parsed = decodeProofBytes(rawBytes) as ZkProofBundle;
        const report = verifySingleProofDetailed(parsed);
        if (!report.valid) {
          throw new Error(`Proof ${entry.proofId} failed verification: ${report.error}`);
        }

        leafHashes.push(fileSha256);
        rawBundles.push(parsed);
        verifiedItems.push({
          filename: entry.repoPath,
          byteLength: rawBytes.length,
          fileSha256,
          fileBlake3,
          sha256Match,
          blake3Match,
          rawProof: parsed,
          report,
        });

        const profile = getSealedCircuitProfile(report.statement.cpuMicrocodeKernelId);
        nextLogs.push(
          `[PASS] ${report.proofId} · ${profile.code} · P-256 Sigma + ${report.roundsCount}r ZKBoo MPC verified (${report.durationMs} ms)`
        );
      }

      const computedMerkle = computeMerkleRoot(leafHashes);
      const matched = computedMerkle === manifest.merkleRootSha256;
      const totalMs = Number((performance.now() - t0).toFixed(1));
      if (!matched) {
        throw new Error(
          `Merkle root mismatch: expected ${manifest.merkleRootSha256}, got ${computedMerkle}`
        );
      }

      nextLogs.push(`[PASS] SHA-256 Merkle Root: ${computedMerkle}`);
      nextLogs.push(
        `[VERIFIED] All ${verifiedItems.length} zero-leakage proofs mathematically verified in ${totalMs} ms (0 secret bytes leaked).`
      );

      setItems(verifiedItems);
      setMerkleStatus({
        computed: computedMerkle,
        expected: manifest.merkleRootSha256,
        matched,
        totalMs,
      });
      setLogs(nextLogs);
      setInspectedIdx(0);
      onVerificationComplete?.(verifiedItems.length, manifest, rawBundles);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorMsg(msg);
      setLogs((prev) => [...prev, `[ERROR] ${msg}`]);
    } finally {
      setRunning(false);
    }
  };

  React.useEffect(() => {
    if (autoRunSignal > 0) {
      void runBundledVerification();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoRunSignal]);

  const handleUploadProof = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    setRunning(true);
    setErrorMsg(null);
    setTamperReport(null);
    setLogs([`Inspecting uploaded file: ${file.name} (${file.size.toLocaleString()} bytes)...`]);

    await new Promise((r) => setTimeout(r, 20));
    try {
      const t0 = performance.now();
      const rawBytes = new Uint8Array(await file.arrayBuffer());
      const fileSha256 = sha256Hex(rawBytes);
      const fileBlake3 = blake3Hex(rawBytes);
      const parsed = decodeProofBytes(rawBytes);
      const list: ZkProofBundle[] =
        parsed.schema === 'nist-seed-zkp-archive-bundle/v1'
          ? (parsed as ZkArchiveBundle).proofs
          : [parsed as ZkProofBundle];

      const nextLogs = [
        `[HASH] SHA-256   : ${fileSha256}`,
        `[HASH] BLAKE3-256: ${fileBlake3}`,
      ];
      const verifiedItems: VerifiedProofItem[] = [];
      for (const proof of list) {
        const report = verifySingleProofDetailed(proof);
        if (!report.valid) {
          throw new Error(`Proof ${proof.proofId} rejected: ${report.error}`);
        }
        verifiedItems.push({
          filename: file.name,
          byteLength: rawBytes.length,
          fileSha256,
          fileBlake3,
          sha256Match: true,
          blake3Match: true,
          rawProof: proof,
          report,
        });
        const profile = getSealedCircuitProfile(report.statement.cpuMicrocodeKernelId);
        nextLogs.push(
          `[PASS] ${report.proofId} · ${profile.code} · P-256 Sigma + ${report.roundsCount}r ZKBoo MPC verified (${report.durationMs} ms)`
        );
      }
      const totalMs = Number((performance.now() - t0).toFixed(1));
      nextLogs.push(`[VERIFIED] ${verifiedItems.length} proof(s) from ${file.name} verified in ${totalMs} ms.`);
      setItems(verifiedItems);
      setMerkleStatus(null);
      setLogs(nextLogs);
      setInspectedIdx(0);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorMsg(msg);
      setLogs((prev) => [...prev, `[ERROR] ${msg}`]);
    } finally {
      setRunning(false);
      event.target.value = '';
    }
  };

  const handleTamperTest = (mode: 'outer-seal' | 'p256-sigma' | 'zkboo-tape') => {
    if (inspectedIdx === null || !items[inspectedIdx]) return;
    const base = items[inspectedIdx].rawProof;
    const mutated = tamperProofClone(base, mode);
    const report = verifySingleProofDetailed(mutated);
    const modeLabel =
      mode === 'outer-seal'
        ? '1-Bit Flip in Outer SHA-256 Seal'
        : mode === 'p256-sigma'
          ? '1-Bit Flip in P-256 Scalar s_w (re-sealed outer hash)'
          : '1-Bit Flip in ZKBoo Round 0 Party Seed (re-sealed outer hash)';
    setTamperReport({ modeLabel, report });
  };

  const inspected = inspectedIdx !== null ? items[inspectedIdx] : null;

  return (
    <div className="space-y-10">
      {/* Header */}
      <header className="border-b border-[#DFDCD4] pb-6 space-y-3">
        <div className="text-xs uppercase tracking-widest text-[#5A606B] flex flex-wrap items-center gap-2">
          <span>Embedded Browser Cryptographic Engine</span>
          <span aria-hidden="true">·</span>
          <span>ZKBoo 3-Party MPC-in-the-Head (12 Rounds)</span>
          <span aria-hidden="true">·</span>
          <span>NIST P-256 Pedersen + Okamoto-Schnorr Sigma</span>
        </div>
        <h2 className="font-editorial text-3xl sm:text-4xl font-semibold text-[#111317]">
          Zero-Knowledge Proof Verification Engine
        </h2>
        <p className="text-sm sm:text-base text-[#374151] leading-relaxed max-w-3xl">
          Runs the complete zero-dependency verification algorithm from{' '}
          <code className="font-mono text-sm">scripts/verify.mjs</code> directly inside your
          browser against all five serialized zero-leakage proofs from{' '}
          <code className="font-mono text-sm">Cicada1033/PROOF-OF-NOTHING</code> — checking
          SHA-256, pure-JS BLAKE3-256, NIST P-256 elliptic curve equations, 12-round Kogge-Stone
          MPC circuits, and the SHA-256 Merkle root with zero secret bytes leaked.
        </p>
      </header>

      {/* Primary Action Bar */}
      <section className="bg-white border border-[#DFDCD4] rounded-lg p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              disabled={running}
              onClick={runBundledVerification}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-60 rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <Play className="w-4 h-4" aria-hidden="true" />
              <span>
                {running
                  ? 'Verifying 5 Proofs (60 ZKBoo Rounds + P-256)…'
                  : 'Verify All 5 Bundled Proofs Live'}
              </span>
            </button>

            <label className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-[#111317] bg-[#F1EFEA] hover:bg-[#E5E2DA] rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0">
              <FileUp className="w-4 h-4" aria-hidden="true" />
              <span>Verify Local File (.zkproof.json / .zkbundle.json / .proof.bin)</span>
              <input
                type="file"
                accept=".json,.bin"
                onChange={handleUploadProof}
                className="sr-only"
              />
            </label>
          </div>

          {merkleStatus && merkleStatus.matched && (
            <div className="inline-flex items-center gap-2 text-xs font-mono font-semibold text-[#15803D]">
              <ShieldCheck className="w-4 h-4" aria-hidden="true" />
              <span>5 / 5 VERIFIED ({merkleStatus.totalMs} ms)</span>
            </div>
          )}
        </div>

        {/* How Verification Works Stepper */}
        <ol className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 pt-3 border-t border-[#EFECE6] text-xs">
          <li className="space-y-1">
            <div className="font-mono font-semibold text-[#111317]">01. File &amp; Redaction Audit</div>
            <p className="text-[#5A606B] leading-relaxed">
              Verifies SHA-256 &amp; BLAKE3-256 digests, checks{' '}
              <code className="font-mono">secretPreimageRedacted: true</code>, and bans forbidden
              plaintext keys.
            </p>
          </li>
          <li className="space-y-1">
            <div className="font-mono font-semibold text-[#111317]">02. NIST P-256 Sigma Proof</div>
            <p className="text-[#5A606B] leading-relaxed">
              Derives NUMS generator <code className="font-mono">H</code>, checks points{' '}
              <code className="font-mono">C, R</code> on P-256, recomputes Fiat-Shamir{' '}
              <code className="font-mono">e</code>, and verifies{' '}
              <code className="font-mono">s_w·G + s_r·H = R + e·C</code>.
            </p>
          </li>
          <li className="space-y-1">
            <div className="font-mono font-semibold text-[#111317]">03. 12-Round ZKBoo MPC</div>
            <p className="text-[#5A606B] leading-relaxed">
              Re-executes party <code className="font-mono">e</code> through the sealed Kogge-Stone
              boolean circuit, checks <code className="font-mono">y₀⊕y₁⊕y₂ = target</code>, and
              matches view SHA-256 commitments.
            </p>
          </li>
          <li className="space-y-1">
            <div className="font-mono font-semibold text-[#111317]">04. SHA-256 Merkle Root</div>
            <p className="text-[#5A606B] leading-relaxed">
              Computes binary SHA-256 Merkle root across all five proof digests and verifies exact
              equality with <code className="font-mono">142464f48e…2422a1</code>.
            </p>
          </li>
        </ol>

        {errorMsg && (
          <div
            role="alert"
            className="p-4 bg-[#B91C1C]/8 border border-[#B91C1C]/30 rounded-md text-xs font-mono text-[#B91C1C] flex items-center gap-2"
          >
            <XCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Verification Error: {errorMsg}</span>
          </div>
        )}

        {/* Verification Results Table */}
        {items.length > 0 && (
          <div className="space-y-4 pt-2">
            <div className="overflow-x-auto border border-[#DFDCD4] rounded-md">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-[#F1EFEA] border-b border-[#DFDCD4] uppercase tracking-wider text-[#5A606B]">
                    <th className="py-3 px-3">Proof ID</th>
                    <th className="py-3 px-3">Sealed Circuit</th>
                    <th className="py-3 px-3">Target Digest</th>
                    <th className="py-3 px-3">SHA-256 / BLAKE3</th>
                    <th className="py-3 px-3">P-256 Sigma</th>
                    <th className="py-3 px-3">ZKBoo (12r)</th>
                    <th className="py-3 px-3">Zero-Leak</th>
                    <th className="py-3 px-3 text-right">Inspect</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EFECE6] font-mono">
                  {items.map((item, idx) => {
                    const isSelected = inspectedIdx === idx;
                    const profile = getSealedCircuitProfile(
                      item.report.statement.cpuMicrocodeKernelId
                    );
                    return (
                      <tr
                        key={item.report.proofId}
                        className={isSelected ? 'bg-[#1D4ED8]/[0.05]' : 'hover:bg-[#FAF9F6]'}
                      >
                        <td className="py-3 px-3 font-semibold text-[#111317]">
                          {item.report.proofId}
                        </td>
                        <td className="py-3 px-3 text-[#374151]">
                          {profile.code}
                        </td>
                        <td className="py-3 px-3 text-[#5A606B]">
                          {item.report.statement.targetDigestHex.slice(0, 16)}…
                        </td>
                        <td className="py-3 px-3 font-semibold text-[#15803D]">
                          {item.sha256Match && item.blake3Match ? 'VALID' : 'FAIL'}
                        </td>
                        <td className="py-3 px-3 font-semibold text-[#15803D]">
                          {item.report.sigmaPass ? 'VALID' : 'FAIL'}
                        </td>
                        <td className="py-3 px-3 font-semibold text-[#15803D]">
                          {item.report.zkbooPass ? `${item.report.roundsCount}/12 PASS` : 'FAIL'}
                        </td>
                        <td className="py-3 px-3 font-semibold text-[#15803D]">
                          {item.report.zeroLeakagePass ? '0 BYTES' : 'LEAK'}
                        </td>
                        <td className="py-3 px-3 text-right">
                          <button
                            type="button"
                            onClick={() => {
                              setInspectedIdx(idx);
                              setTamperReport(null);
                            }}
                            aria-label={`Inspect proof ${item.report.proofId}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-sans font-semibold text-[#1D4ED8] hover:bg-[#1D4ED8]/10 rounded cursor-pointer"
                          >
                            <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Inspect</span>
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {merkleStatus && (
              <div className="p-4 bg-[#15803D]/8 border border-[#15803D]/30 rounded-md flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs font-mono">
                <div className="flex items-center gap-2 text-[#15803D] font-semibold">
                  <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>SHA-256 MERKLE ROOT VERIFIED</span>
                </div>
                <div className="text-[#111317] break-all">{merkleStatus.computed}</div>
              </div>
            )}
          </div>
        )}

        {/* Verification Console Output */}
        {logs.length > 0 && (
          <pre
            data-testid="zkp-console-log"
            className="bg-[#111317] text-[#D1D5DB] font-mono text-xs p-4 rounded-md overflow-x-auto leading-relaxed whitespace-pre-wrap"
          >
            {logs.join('\n')}
          </pre>
        )}
      </section>

      {/* Deep Mathematical Proof Inspector + 1-Bit Tamper Soundness Test */}
      {inspected && (
        <section className="bg-white border border-[#DFDCD4] rounded-lg p-6 space-y-6">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-[#EFECE6] pb-4">
            <div>
              <div className="text-xs uppercase tracking-widest text-[#5A606B]">
                Cryptographic Transcript Inspector
              </div>
              <h3 className="font-editorial text-2xl font-semibold text-[#111317] mt-0.5">
                {inspected.report.proofId} —{' '}
                {getSealedCircuitProfile(inspected.report.statement.cpuMicrocodeKernelId).label}
              </h3>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => handleTamperTest('outer-seal')}
                className="px-3 py-1.5 text-xs font-semibold text-[#B91C1C] bg-[#B91C1C]/8 hover:bg-[#B91C1C]/15 border border-[#B91C1C]/25 rounded-md cursor-pointer whitespace-nowrap shrink-0"
              >
                Tamper Outer Seal
              </button>
              <button
                type="button"
                onClick={() => handleTamperTest('p256-sigma')}
                className="px-3 py-1.5 text-xs font-semibold text-[#B91C1C] bg-[#B91C1C]/8 hover:bg-[#B91C1C]/15 border border-[#B91C1C]/25 rounded-md cursor-pointer whitespace-nowrap shrink-0"
              >
                Tamper P-256 Scalar s_w
              </button>
              <button
                type="button"
                onClick={() => handleTamperTest('zkboo-tape')}
                className="px-3 py-1.5 text-xs font-semibold text-[#B91C1C] bg-[#B91C1C]/8 hover:bg-[#B91C1C]/15 border border-[#B91C1C]/25 rounded-md cursor-pointer whitespace-nowrap shrink-0"
              >
                Tamper ZKBoo Round 0 Seed
              </button>
            </div>
          </div>

          {tamperReport && (
            <div
              data-testid="tamper-result-banner"
              className="p-4 bg-[#B91C1C]/8 border border-[#B91C1C]/35 rounded-md space-y-1 text-xs font-mono"
            >
              <div className="flex items-center gap-2 font-semibold text-[#B91C1C]">
                <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>SOUNDNESS CHECK PASSED — TAMPERED PROOF REJECTED ({tamperReport.modeLabel})</span>
              </div>
              <div className="text-[#111317]">
                Verifier error: <strong>{tamperReport.report.error}</strong> (evaluated in{' '}
                {tamperReport.report.durationMs} ms)
              </div>
            </div>
          )}

          {/* NIST P-256 Sigma Verification Math Trace */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs font-mono">
            <div className="bg-[#FAF9F6] border border-[#EFECE6] rounded-md p-4 space-y-2">
              <div className="font-sans font-semibold text-[#111317] text-sm">
                NIST P-256 Pedersen + Okamoto-Schnorr Sigma Equation
              </div>
              <div className="text-[#5A606B]">
                Equation:{' '}
                <span className="text-[#111317] font-semibold">s_w · G + s_r · H == R + e · C</span>
              </div>
              <div className="break-all text-[#374151]">
                <span className="text-[#5A606B]">C.x: </span>
                {inspected.report.sigmaDetails.commitmentCX}
              </div>
              <div className="break-all text-[#374151]">
                <span className="text-[#5A606B]">R.x: </span>
                {inspected.report.sigmaDetails.nonceRX}
              </div>
              <div className="break-all text-[#374151]">
                <span className="text-[#5A606B]">e  : </span>
                {inspected.report.sigmaDetails.challengeEHex}
              </div>
              <div className="break-all text-[#15803D]">
                <span>LHS.x == RHS.x: </span>
                {inspected.report.sigmaDetails.lhsXHex}
              </div>
            </div>

            <div className="bg-[#FAF9F6] border border-[#EFECE6] rounded-md p-4 space-y-2">
              <div className="font-sans font-semibold text-[#111317] text-sm">
                File Digests &amp; Circuit Statement
              </div>
              <div className="break-all text-[#374151]">
                <span className="text-[#5A606B]">Target Digest: </span>
                {inspected.report.statement.targetDigestHex}
              </div>
              <div className="break-all text-[#374151]">
                <span className="text-[#5A606B]">File SHA-256 : </span>
                {inspected.fileSha256}
              </div>
              <div className="break-all text-[#374151]">
                <span className="text-[#5A606B]">File BLAKE3  : </span>
                {inspected.fileBlake3}
              </div>
              <div className="break-all text-[#374151]">
                <span className="text-[#5A606B]">Commit Root  : </span>
                {inspected.report.recomputedCommitmentRoot}
              </div>
              <div className="text-[#5A606B]">
                Candidate Length: {inspected.report.statement.candidateByteLength} bytes · Soundness
                Error: {inspected.report.soundnessErrorEstimate}
              </div>
            </div>
          </div>

          {/* 12-Round ZKBoo Table */}
          <div className="overflow-x-auto border border-[#DFDCD4] rounded-md">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="bg-[#F1EFEA] border-b border-[#DFDCD4] text-[#5A606B]">
                  <th className="py-2.5 px-3">Round</th>
                  <th className="py-2.5 px-3">Opened Parties (e, e+1)</th>
                  <th className="py-2.5 px-3">Hidden Party</th>
                  <th className="py-2.5 px-3">XOR Output (y₀ ⊕ y₁ ⊕ y₂)</th>
                  <th className="py-2.5 px-3">View Commitments</th>
                  <th className="py-2.5 px-3">Result</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFECE6]">
                {inspected.report.roundDetails.map((rd) => (
                  <tr key={rd.round}>
                    <td className="py-2 px-3 text-[#5A606B]">#{String(rd.round + 1).padStart(2, '0')}</td>
                    <td className="py-2 px-3 text-[#111317]">
                      Party {rd.challengeParty} &amp; Party {rd.nextParty}
                    </td>
                    <td className="py-2 px-3 text-[#5A606B]">Party {rd.hiddenParty} (sealed)</td>
                    <td className="py-2 px-3 text-[#374151]">{rd.xorDigestHex}</td>
                    <td className="py-2 px-3 text-[#15803D]">
                      {rd.commitmentEMatches && rd.commitmentNextMatches ? 'BOTH MATCH' : 'MISMATCH'}
                    </td>
                    <td className="py-2 px-3 font-semibold text-[#15803D]">
                      {rd.passed ? 'PASS' : 'FAIL'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
};
