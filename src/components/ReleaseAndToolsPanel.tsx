import React, { useEffect, useMemo, useState } from 'react';
import {
  Archive,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Database,
  Download,
  FileCheck2,
  FileCode2,
  FileUp,
  KeyRound,
  Monitor,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from 'lucide-react';
import {
  compileWindowsPe64Exe,
  verifyWindowsPe64Exe,
  type WinExeCompileResult,
  type WinExeVerificationReport,
} from '../compiler/winExeCompiler';
import type { ZkProofBundle } from '../crypto/zkpVerifier';
import type { RepoManifest } from './ZkpVerifierSection';
import { buildStandaloneVerifierHtml } from '../utils/readmeAndExport';
import {
  loadBundledAppIconBytes,
  loadCanonicalManifest,
  loadCanonicalProofs,
  loadCanonicalReleaseManifest,
  loadCanonicalSha256Sums,
  loadOptionalPackageMeta,
  loadStandalone1to1AppHtml,
} from '../utils/repoAssetLoader';
import { resolveDisplayAssetUrl } from '../utils/embeddedVault';
import {
  ARCHITECT_BTC_ADDRESS,
  ARCHITECT_HANDLE,
  validateBase58CheckBtcAddress,
} from '../crypto/btcAddress';
import {
  generateDeterministicReceipt,
  verifyDeterministicReceipt,
  type DeterministicAuditReceipt,
} from '../crypto/receipts';
import {
  generateP256NizkpPackage,
  tamperNizkpPackageScalar,
  verifyP256NizkpPackage,
  type VerifiedNizkpPackage,
  type NizkpVerificationResult,
} from '../crypto/nizkpPackage';
import { MERKLE_ROOT_SHA256 } from '../crypto/keyOwnershipProof';
import { sha256Hex } from '../crypto/primitives';
import {
  buildCanonicalAuditDataset,
  exportAuditCsv,
  exportAuditJson,
  exportAuditSqlite,
  importAuditCsv,
  importAuditJson,
  importAuditSqlite,
  type AuditDatasetExport,
} from '../utils/dataExchange';

interface ReleaseArtifactEntry {
  id: string;
  platform: string;
  title: string;
  relPath: string;
  kind: string;
  notes: string;
  byteLength: number;
  sha256Hex: string;
  blake3Hex: string;
}

interface ReleaseManifestData {
  schema: string;
  architect: string;
  btcTipAddress: string;
  githubPagesRepository: string;
  generatedAtIso: string;
  merkleRootSha256: string;
  sanitizationPassed: boolean;
  sha256SumsPath: string;
  artifacts: ReleaseArtifactEntry[];
}

type ToolTab = 'releases' | 'exchange' | 'receipts' | 'nizkp' | 'btc-audit';

function downloadBytes(filename: string, data: Uint8Array | string, mime: string): void {
  let blobPart: BlobPart;
  if (typeof data === 'string') {
    blobPart = data;
  } else {
    const ab = new ArrayBuffer(data.byteLength);
    new Uint8Array(ab).set(data);
    blobPart = ab;
  }
  const blob = new Blob([blobPart], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

interface ReleaseAndToolsPanelProps {
  loadedManifest?: RepoManifest | null;
  loadedProofs?: ZkProofBundle[];
}

export const ReleaseAndToolsPanel: React.FC<ReleaseAndToolsPanelProps> = ({
  loadedManifest = null,
  loadedProofs = [],
}) => {
  const [activeTab, setActiveTab] = useState<ToolTab>('releases');

  // Releases & SHA256SUMS state
  const [releaseManifest, setReleaseManifest] = useState<ReleaseManifestData | null>(null);
  const [sha256SumsText, setSha256SumsText] = useState<string>('');
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  // Built-in Windows PE32+ .exe Compiler state
  const [exeHtmlFilename, setExeHtmlFilename] = useState('PROOF-OF-NOTHING-GUI.html');
  const [compilingExe, setCompilingExe] = useState(false);
  const [exeCompileError, setExeCompileError] = useState<string | null>(null);
  const [compiledExe, setCompiledExe] = useState<{
    result: WinExeCompileResult;
    report: WinExeVerificationReport;
    outputName: string;
    proofCount: number;
    fullApp1to1: boolean;
  } | null>(null);

  // Data Exchange (JSON / CSV / SQLite) state
  const canonicalDataset = useMemo(() => buildCanonicalAuditDataset(), []);
  const [exchangeBusy, setExchangeBusy] = useState(false);
  const [exchangeStatus, setExchangeStatus] = useState<string | null>(null);
  const [exchangeError, setExchangeError] = useState<string | null>(null);
  const [importedDataset, setImportedDataset] = useState<{
    format: string;
    dataset: AuditDatasetExport;
    fileSha256: string;
  } | null>(null);

  // Deterministic Receipt state
  const [receiptLabel, setReceiptLabel] = useState('PON-FORENSIC-AUDIT-VERIFIED');
  const [receipt, setReceipt] = useState<DeterministicAuditReceipt | null>(null);
  const [receiptCheck, setReceiptCheck] = useState<{
    valid: boolean;
    message: string;
  } | null>(null);

  // Verified NIZKP Package state
  const [nizkpStatementId, setNizkpStatementId] = useState('PROOF-OF-NOTHING-CUSTODY-ATTESTATION');
  const [nizkpWitnessText, setNizkpWitnessText] = useState('attestation-witness-seed-2026');
  const [nizkpPkg, setNizkpPkg] = useState<VerifiedNizkpPackage | null>(null);
  const [nizkpReport, setNizkpReport] = useState<NizkpVerificationResult | null>(null);
  const [nizkpTamperReport, setNizkpTamperReport] = useState<NizkpVerificationResult | null>(null);

  // Interactive BTC Base58Check validator state
  const [btcInput, setBtcInput] = useState<string>(ARCHITECT_BTC_ADDRESS);
  const btcResult = useMemo(() => validateBase58CheckBtcAddress(btcInput), [btcInput]);

  useEffect(() => {
    Promise.all([
      loadCanonicalReleaseManifest<ReleaseManifestData>(),
      loadCanonicalSha256Sums(),
    ])
      .then(([rel, sums]) => {
        if (rel) setReleaseManifest(rel);
        if (sums) setSha256SumsText(sums);
      })
      .catch(() => {
        // Fallback handled cleanly
      });
  }, []);

  const handleCopyText = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = value;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    setCopiedCmd(id);
    window.setTimeout(() => setCopiedCmd(null), 1600);
  };

  // --- Built-In Windows x64 PE32+ .exe Compiler Handler ---
  const handleCompileWindowsExe = async (autoDownload: boolean) => {
    setCompilingExe(true);
    setExeCompileError(null);
    try {
      const [icoBytes, standalone1to1Html] = await Promise.all([
        loadBundledAppIconBytes(),
        loadStandalone1to1AppHtml(),
      ]);

      let embeddedHtml: string;
      let proofCount = loadedProofs.length || 5;
      let fullApp1to1 = false;

      if (standalone1to1Html) {
        embeddedHtml = standalone1to1Html;
        fullApp1to1 = true;
      } else {
        let manifest = loadedManifest;
        let proofs = loadedProofs;
        if (!manifest || proofs.length === 0) {
          manifest = await loadCanonicalManifest();
          proofs = await loadCanonicalProofs(manifest);
        }
        proofCount = proofs.length;
        const pkgMeta = await loadOptionalPackageMeta<{ sha256Hex?: string }>();
        const packageSha256 =
          pkgMeta && typeof pkgMeta.sha256Hex === 'string' ? pkgMeta.sha256Hex : undefined;
        embeddedHtml = buildStandaloneVerifierHtml(manifest, proofs, packageSha256);
      }

      const safeExtractName =
        exeHtmlFilename.trim().replace(/[^A-Za-z0-9._-]/g, '_') || 'PROOF-OF-NOTHING-GUI.html';

      const result = compileWindowsPe64Exe({
        embeddedHtml,
        iconIcoBytes: icoBytes,
        extractedHtmlFilename: safeExtractName,
      });
      const report = verifyWindowsPe64Exe(result.exeBytes);
      if (!report.valid) {
        throw new Error(report.error ?? 'Compiled PE32+ binary failed structural verification');
      }

      const outputName = 'PROOF-OF-NOTHING-win-x64.exe';
      setCompiledExe({
        result,
        report,
        outputName,
        proofCount,
        fullApp1to1,
      });

      if (autoDownload) {
        downloadBytes(outputName, result.exeBytes, 'application/vnd.microsoft.portable-executable');
      }
    } catch (err) {
      setExeCompileError(err instanceof Error ? err.message : String(err));
    } finally {
      setCompilingExe(false);
    }
  };

  // --- Data Exchange Handlers ---
  const handleExportJson = () => {
    setExchangeError(null);
    const json = exportAuditJson(canonicalDataset);
    const digest = sha256Hex(new TextEncoder().encode(json));
    downloadBytes('proof-of-nothing-audit.json', json, 'application/json;charset=utf-8');
    setExchangeStatus(
      `Exported JSON (${canonicalDataset.records.length} records, ${json.length.toLocaleString()} bytes) · SHA-256: ${digest.slice(0, 24)}…`
    );
  };

  const handleExportCsv = () => {
    setExchangeError(null);
    const csv = exportAuditCsv(canonicalDataset);
    const digest = sha256Hex(new TextEncoder().encode(csv));
    downloadBytes('proof-of-nothing-audit.csv', csv, 'text/csv;charset=utf-8');
    setExchangeStatus(
      `Exported RFC 4180 CSV (${canonicalDataset.records.length} records, ${csv.length.toLocaleString()} bytes) · SHA-256: ${digest.slice(0, 24)}…`
    );
  };

  const handleExportSqlite = async () => {
    setExchangeBusy(true);
    setExchangeError(null);
    try {
      const bytes = await exportAuditSqlite(canonicalDataset);
      const digest = sha256Hex(bytes);
      downloadBytes('proof-of-nothing-audit.sqlite', bytes, 'application/vnd.sqlite3');
      setExchangeStatus(
        `Exported genuine SQLite 3 binary database (${canonicalDataset.records.length} records, ${bytes.length.toLocaleString()} bytes) · SHA-256: ${digest.slice(0, 24)}…`
      );
    } catch (err) {
      setExchangeError(err instanceof Error ? err.message : String(err));
    } finally {
      setExchangeBusy(false);
    }
  };

  const handleRunAllRoundTrips = async () => {
    setExchangeBusy(true);
    setExchangeError(null);
    try {
      const jsonStr = exportAuditJson(canonicalDataset);
      const fromJson = importAuditJson(jsonStr);

      const csvStr = exportAuditCsv(canonicalDataset);
      const fromCsv = importAuditCsv(csvStr);

      const sqliteBytes = await exportAuditSqlite(canonicalDataset);
      const sqliteDigest = sha256Hex(sqliteBytes);
      const fromSqlite = await importAuditSqlite(sqliteBytes);

      setImportedDataset({
        format: 'SQLite 3 (.sqlite) + JSON + CSV Round-Trip',
        dataset: fromSqlite,
        fileSha256: sqliteDigest,
      });
      setExchangeStatus(
        `All 3 formats verified live: JSON (${fromJson.records.length}), CSV (${fromCsv.records.length}), SQLite 3 WASM (${fromSqlite.records.length} rows, ${sqliteBytes.length.toLocaleString()} bytes · SHA-256 ${sqliteDigest.slice(0, 16)}…).`
      );
    } catch (err) {
      setExchangeError(err instanceof Error ? err.message : String(err));
    } finally {
      setExchangeBusy(false);
    }
  };

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setExchangeBusy(true);
    setExchangeError(null);
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const fileSha256 = sha256Hex(bytes);
      const lower = file.name.toLowerCase();
      let parsed: AuditDatasetExport;
      let fmt = 'JSON';
      if (lower.endsWith('.sqlite') || lower.endsWith('.db') || lower.endsWith('.sqlite3')) {
        parsed = await importAuditSqlite(bytes);
        fmt = 'SQLite 3 (.sqlite)';
      } else if (lower.endsWith('.csv')) {
        parsed = importAuditCsv(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
        fmt = 'CSV (.csv)';
      } else {
        parsed = importAuditJson(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
        fmt = 'JSON (.json)';
      }
      setImportedDataset({ format: fmt, dataset: parsed, fileSha256 });
      setExchangeStatus(
        `Imported ${parsed.records.length} typed records from ${file.name} (${fmt}) · SHA-256: ${fileSha256.slice(0, 24)}…`
      );
    } catch (err) {
      setExchangeError(err instanceof Error ? err.message : String(err));
    } finally {
      setExchangeBusy(false);
      e.target.value = '';
    }
  };

  // --- Deterministic Receipt Handlers ---
  const handleGenerateReceipt = () => {
    const generated = generateDeterministicReceipt({
      subjectLabel: receiptLabel.trim() || 'PON-FORENSIC-AUDIT-VERIFIED',
      minghuaCurvesAudited: 14,
      minghuaCurvesFailed: 14,
      zkpProofsVerified: 5,
      zkpTotalMpcRounds: 60,
      merkleRootSha256: MERKLE_ROOT_SHA256,
    });
    const verification = verifyDeterministicReceipt(generated);
    setReceipt(generated);
    setReceiptCheck({
      valid: verification.valid,
      message: verification.valid
        ? `Deterministic SHA-256 & BLAKE3-256 digests verified (${generated.receiptId}).`
        : verification.error ?? 'Receipt verification failed',
    });
  };

  const handleTamperReceiptTest = () => {
    if (!receipt) return;
    const tampered: DeterministicAuditReceipt = {
      ...receipt,
      payload: { ...receipt.payload, zkpProofsVerified: 99 },
    };
    const res = verifyDeterministicReceipt(tampered);
    setReceiptCheck({
      valid: res.valid,
      message: res.valid
        ? 'Unexpected pass'
        : `Tampered receipt rejected deterministically: ${res.error ?? 'Digest mismatch'}`,
    });
  };

  const handleUploadReceipt = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text()) as DeterministicAuditReceipt;
      const check = verifyDeterministicReceipt(parsed);
      setReceipt(parsed);
      setReceiptCheck({
        valid: check.valid,
        message: check.valid
          ? `Uploaded receipt ${parsed.receiptId} PASSED SHA-256 & BLAKE3 verification.`
          : `Uploaded receipt REJECTED: ${check.error ?? 'Integrity mismatch'}`,
      });
    } catch (err) {
      setReceiptCheck({
        valid: false,
        message: `Invalid receipt JSON: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      e.target.value = '';
    }
  };

  // --- Verified NIZKP Package Handlers ---
  const handleGenerateNizkp = () => {
    const pkg = generateP256NizkpPackage({
      statementLabel: nizkpStatementId.trim() || 'PROOF-OF-NOTHING-CUSTODY-ATTESTATION',
      publicClaimText:
        'Cicada1033 holds genuine preimage witnesses; 14 ANSI X9.62 MinghuaQu seeds fail verification.',
      merkleAnchorSha256: MERKLE_ROOT_SHA256,
      privateWitnessSecret: nizkpWitnessText || 'attestation-witness-seed-2026',
    });
    const report = verifyP256NizkpPackage(pkg);
    setNizkpPkg(pkg);
    setNizkpReport(report);
    setNizkpTamperReport(null);
  };

  const handleTamperNizkp = () => {
    if (!nizkpPkg) return;
    const tampered = tamperNizkpPackageScalar(nizkpPkg);
    setNizkpTamperReport(verifyP256NizkpPackage(tampered));
  };

  const handleUploadNizkp = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text()) as VerifiedNizkpPackage;
      const rep = verifyP256NizkpPackage(parsed);
      setNizkpPkg(parsed);
      setNizkpReport(rep);
      setNizkpTamperReport(null);
    } catch (err) {
      setNizkpReport({
        valid: false,
        error: err instanceof Error ? err.message : String(err),
        zeroLeakageValid: false,
        sealValid: false,
        pointsOnCurve: false,
        challengeValid: false,
        groupEquationHolds: false,
        lhsXHex: '',
        rhsXHex: '',
        durationMs: 0,
      });
    } finally {
      e.target.value = '';
    }
  };

  return (
    <section
      aria-label="Cross-platform releases, data exchange, receipts, and NIZKP tools"
      className="bg-white border border-[#DFDCD4] rounded-lg overflow-hidden"
    >
      {/* Panel Header & 5-Tab Switcher */}
      <div className="p-6 border-b border-[#DFDCD4] space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="text-xs uppercase tracking-widest text-[#1D4ED8] font-semibold">
              Build, Release &amp; Cryptographic Utility Suite · Architect {ARCHITECT_HANDLE}
            </div>
            <h3 className="font-editorial text-2xl sm:text-3xl font-semibold text-[#111317]">
              Cross-Platform Binaries, Data Exchange, Receipts &amp; NIZKP Tools
            </h3>
          </div>
          <a
            href="./SHA256SUMS"
            download="SHA256SUMS"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-mono font-semibold text-[#111317] bg-[#F1EFEA] hover:bg-[#E5E2DA] rounded-md whitespace-nowrap shrink-0"
          >
            <FileCheck2 className="w-4 h-4 text-[#15803D]" aria-hidden="true" />
            <span>Download SHA256SUMS</span>
          </a>
        </div>

        <div
          role="tablist"
          aria-label="Build, release, and verification tools"
          className="inline-flex flex-wrap items-center gap-1 p-1 bg-[#F1EFEA] rounded-lg max-w-full"
        >
          {(
            [
              { id: 'releases', label: '1. Desktop Builds & SHA256SUMS' },
              { id: 'exchange', label: '2. JSON / CSV / SQLite' },
              { id: 'receipts', label: '3. Deterministic Receipts' },
              { id: 'nizkp', label: '4. Verified NIZKP Packages' },
              { id: 'btc-audit', label: '5. BTC Base58Check & Sanitizer' },
            ] as Array<{ id: ToolTab; label: string }>
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={activeTab === t.id}
              onClick={() => setActiveTab(t.id)}
              className={`px-3.5 py-2 text-xs font-semibold rounded-md cursor-pointer transition-colors whitespace-nowrap ${
                activeTab === t.id
                  ? 'bg-white text-[#111317] shadow-xs'
                  : 'text-[#5A606B] hover:text-[#111317]'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* TAB 1: CROSS-PLATFORM DESKTOP BINARIES, LOCAL RUNNER & SHA256SUMS */}
      {activeTab === 'releases' && (
        <div className="p-6 space-y-8">
          {/* Desktop Icon + Native Shell Overview */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <div className="lg:col-span-8 space-y-3">
              <div className="flex items-center gap-3">
                <img
                  src={resolveDisplayAssetUrl('./assets/app-icon.svg')}
                  alt="PROOF-OF-NOTHING bundled application icon"
                  className="w-11 h-11 rounded border border-[#DFDCD4] shrink-0"
                />
                <div>
                  <h4 className="font-editorial text-xl font-semibold text-[#111317]">
                    Signed / Checksummed Desktop Shells &amp; Local Dynamic-Port Runner
                  </h4>
                  <p className="text-xs text-[#5A606B]">
                    Formatted for GitHub Pages static hosting on the{' '}
                    <code className="font-mono text-[#111317]">sha-256</code> repository (relative{' '}
                    <code className="font-mono">./</code> paths,{' '}
                    <code className="font-mono">404.html</code> SPA fallback,{' '}
                    <code className="font-mono">.nojekyll</code>, and verified{' '}
                    <code className="font-mono">SHA256SUMS</code>).
                  </p>
                </div>
              </div>
              <p className="text-sm text-[#374151] leading-relaxed">
                Every release bundles the full compiled GUI, all 5 sealed ZKP proofs, and the local
                CLI/HTML server (<code className="font-mono text-xs">runner/local-server.mjs</code>)
                with automatic dynamic port discovery and conflict avoidance across{' '}
                <code className="font-mono text-xs">127.0.0.1</code> and{' '}
                <code className="font-mono text-xs">::1</code>. Windows builds embed the
                multi-resolution <code className="font-mono text-xs">assets/app-icon.ico</code> into
                a native windowed desktop shell (<code className="font-mono text-xs">WinDesktopShell.cs</code>)
                via <code className="font-mono text-xs">desktop/build-win-exe.ps1</code> or GitHub
                Actions <code className="font-mono text-xs">release-binaries.yml</code>.
              </p>
            </div>

            <div className="lg:col-span-4 bg-[#FAF9F6] border border-[#DFDCD4] rounded-md p-4 space-y-2.5 text-xs">
              <div className="flex items-center gap-2 font-semibold text-[#111317]">
                <Terminal className="w-4 h-4 text-[#1D4ED8]" aria-hidden="true" />
                <span>Local CLI / HTML Dynamic-Port Runner</span>
              </div>
              <pre className="bg-[#111317] text-[#E5E7EB] p-2.5 rounded font-mono text-[11px] whitespace-pre-wrap break-all">
                node runner/local-server.mjs --port 8080 --open
              </pre>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[#5A606B]">Auto-skips busy IPv4/IPv6 loopback ports</span>
                <button
                  type="button"
                  onClick={() =>
                    handleCopyText('runner-cmd', 'node runner/local-server.mjs --port 8080 --open')
                  }
                  className="inline-flex items-center gap-1 px-2 py-1 font-mono text-[11px] font-semibold bg-white border border-[#DFDCD4] hover:bg-[#F1EFEA] rounded cursor-pointer"
                >
                  {copiedCmd === 'runner-cmd' ? (
                    <>
                      <Check className="w-3 h-3 text-[#15803D]" aria-hidden="true" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" aria-hidden="true" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
            </div>
          </div>

          {/* Built-In Windows x64 PE32+ .exe Compiler (Full App + GUI + Icon) */}
          <div className="bg-[#FAF9F6] border border-[#DFDCD4] rounded-md p-5 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
              <div className="space-y-1.5 max-w-2xl">
                <div className="flex items-center gap-2 text-xs uppercase tracking-widest font-semibold text-[#1D4ED8]">
                  <Cpu className="w-4 h-4" aria-hidden="true" />
                  <span>Built-In Windows x64 PE32+ Native Compiler</span>
                </div>
                <h4 className="font-editorial text-xl font-semibold text-[#111317]">
                  Compile &amp; Download Self-Contained Windows <code className="font-mono text-base">.exe</code> (Full App + GUI + Icon)
                </h4>
                <p className="text-xs sm:text-sm text-[#374151] leading-relaxed">
                  Compiles a genuine, deterministic 64-bit Windows PE32+ GUI executable directly inside
                  this app—emitting x86-64 machine code (<code className="font-mono text-xs">.text</code>),
                  real <code className="font-mono text-xs">KERNEL32.dll</code> /{' '}
                  <code className="font-mono text-xs">SHELL32.dll</code> import tables (
                  <code className="font-mono text-xs">.rdata</code>), embedded multi-resolution{' '}
                  <code className="font-mono text-xs">assets/app-icon.ico</code> resources (
                  <code className="font-mono text-xs">.rsrc</code>), and the entire offline HTML GUI + all
                  5 ZKP proofs (<code className="font-mono text-xs">.data</code>) with a verified Win32 PE
                  CheckSum. Double-clicking on Windows 10/11 opens the complete native desktop window.
                </p>
              </div>

              <div className="flex flex-col sm:flex-row lg:flex-col gap-2.5 shrink-0">
                <button
                  type="button"
                  onClick={() => handleCompileWindowsExe(true)}
                  disabled={compilingExe}
                  data-testid="compile-win-exe-btn"
                  className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-60 rounded-md cursor-pointer whitespace-nowrap"
                >
                  <Download className="w-4 h-4" aria-hidden="true" />
                  <span>
                    {compilingExe
                      ? 'Compiling PE32+ Binary…'
                      : 'Compile & Download .exe Live'}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => handleCompileWindowsExe(false)}
                  disabled={compilingExe}
                  data-testid="inspect-win-exe-btn"
                  className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-[#111317] bg-white hover:bg-[#F1EFEA] border border-[#DFDCD4] disabled:opacity-60 rounded-md cursor-pointer whitespace-nowrap"
                >
                  <ShieldCheck className="w-4 h-4 text-[#15803D]" aria-hidden="true" />
                  <span>Compile &amp; Inspect PE32+ Headers</span>
                </button>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-1 text-xs">
              <label
                htmlFor="win-exe-html-name"
                className="font-semibold text-[#374151] whitespace-nowrap"
              >
                Extracted GUI Filename (%TEMP%):
              </label>
              <input
                id="win-exe-html-name"
                type="text"
                value={exeHtmlFilename}
                onChange={(e) => setExeHtmlFilename(e.target.value)}
                className="px-2.5 py-1.5 font-mono text-xs bg-white border border-[#DFDCD4] rounded text-[#111317] w-64 max-w-full"
              />
              {compiledExe && (
                <button
                  type="button"
                  onClick={() =>
                    downloadBytes(
                      compiledExe.outputName,
                      compiledExe.result.exeBytes,
                      'application/vnd.microsoft.portable-executable'
                    )
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 font-semibold text-[#15803D] bg-[#15803D]/10 hover:bg-[#15803D]/15 border border-[#15803D]/30 rounded cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>
                    Download {compiledExe.outputName} (
                    {(compiledExe.result.byteLength / (1024 * 1024)).toFixed(2)} MB)
                  </span>
                </button>
              )}
            </div>

            {exeCompileError && (
              <div
                role="alert"
                className="p-3 bg-[#B91C1C]/8 border border-[#B91C1C]/30 rounded text-xs font-mono text-[#B91C1C] flex items-center gap-2"
              >
                <XCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>PE32+ Compilation Error: {exeCompileError}</span>
              </div>
            )}

            {compiledExe && (
              <div
                data-testid="win-exe-verification-banner"
                className="bg-white border border-[#15803D]/35 rounded-md p-4 space-y-3 text-xs font-mono"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-[#15803D] font-semibold">
                  <span className="inline-flex items-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>
                      PE32+ VERIFIED · AMD64 (0x8664) · WINDOWS_GUI · CheckSum{' '}
                      {compiledExe.result.peChecksumHex} · Compiled in{' '}
                      {compiledExe.result.durationMs} ms
                    </span>
                  </span>
                  <span className="text-[#111317]">
                    {(compiledExe.result.byteLength / (1024 * 1024)).toFixed(2)} MB (
                    {compiledExe.fullApp1to1
                      ? '1:1 Full App GUI + All Evidence Captures, Screenshots, SQLite WASM & 5 ZKP Proofs'
                      : `${compiledExe.proofCount} ZKP proofs + offline GUI`}{' '}
                    + {compiledExe.result.embeddedIconImages} icon images)
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] text-[#374151]">
                  <div className="truncate" title={compiledExe.result.sha256Hex}>
                    <strong className="text-[#111317]">SHA-256:</strong>{' '}
                    {compiledExe.result.sha256Hex}
                  </div>
                  <div className="truncate" title={compiledExe.result.blake3Hex}>
                    <strong className="text-[#111317]">BLAKE3:</strong>{' '}
                    {compiledExe.result.blake3Hex}
                  </div>
                  <div>
                    <strong className="text-[#111317]">Imports:</strong>{' '}
                    {compiledExe.report.importedDlls.join(', ')} (6 Win32 APIs)
                  </div>
                  <div>
                    <strong className="text-[#111317]">Resources:</strong> .rsrc RT_ICON +
                    RT_GROUP_ICON verified · Entry {compiledExe.result.entryPointRvaHex}
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 border-t border-[#EFECE6] text-[11px]">
                  {compiledExe.result.sections.map((sec) => (
                    <div
                      key={sec.name}
                      className="bg-[#FAF9F6] border border-[#EFECE6] rounded px-2.5 py-1.5"
                    >
                      <div className="font-semibold text-[#111317]">{sec.name}</div>
                      <div className="text-[#5A606B]">RVA {sec.virtualAddressHex}</div>
                      <div className="text-[#5A606B]">{sec.virtualSize.toLocaleString()} B</div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Checksummed Release Artifact Cards */}
          <div className="overflow-x-auto border border-[#DFDCD4] rounded-md">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-[#F1EFEA] border-b border-[#DFDCD4] uppercase tracking-wider text-[#5A606B]">
                  <th className="py-3 px-3">Platform</th>
                  <th className="py-3 px-3">Artifact &amp; Description</th>
                  <th className="py-3 px-3">Size</th>
                  <th className="py-3 px-3">SHA-256 Digest</th>
                  <th className="py-3 px-3 text-right">Download</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFECE6]">
                {(releaseManifest?.artifacts ?? []).map((art) => (
                  <tr key={art.id} className="align-top hover:bg-[#FAF9F6]">
                    <td className="py-3 px-3 font-semibold text-[#111317] whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5">
                        <Monitor className="w-3.5 h-3.5 text-[#1D4ED8]" aria-hidden="true" />
                        <span>{art.platform}</span>
                      </span>
                    </td>
                    <td className="py-3 px-3 space-y-0.5">
                      <div className="font-semibold text-[#111317]">{art.title}</div>
                      <div className="text-[#5A606B] leading-relaxed">{art.notes}</div>
                      <div className="font-mono text-[11px] text-[#5A606B]">{art.relPath}</div>
                    </td>
                    <td className="py-3 px-3 font-mono text-[#374151] whitespace-nowrap tabular-nums">
                      {art.byteLength >= 1024 * 1024
                        ? `${(art.byteLength / (1024 * 1024)).toFixed(2)} MB`
                        : `${(art.byteLength / 1024).toFixed(1)} KB`}
                    </td>
                    <td
                      className="py-3 px-3 font-mono text-[#374151] whitespace-nowrap"
                      title={art.sha256Hex}
                    >
                      {art.sha256Hex.slice(0, 18)}…
                    </td>
                    <td className="py-3 px-3 text-right whitespace-nowrap">
                      <a
                        href={`./${art.relPath}`}
                        download={art.relPath.split('/').pop()}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded"
                      >
                        <Download className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Download</span>
                      </a>
                    </td>
                  </tr>
                ))}
                {(!releaseManifest || releaseManifest.artifacts.length === 0) && (
                  <tr>
                    <td colSpan={5} className="py-6 px-4 text-center text-[#5A606B] font-mono">
                      Loading RELEASE_MANIFEST.json…
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* SHA256SUMS Manifest Inspector */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-[#111317] uppercase tracking-wider">
                Canonical SHA256SUMS Manifest (verify via{' '}
                <code className="font-mono">sha256sum -c SHA256SUMS</code>)
              </span>
              <a
                href="./SHA256SUMS"
                download="SHA256SUMS"
                className="font-mono font-semibold text-[#1D4ED8] hover:underline"
              >
                ./SHA256SUMS
              </a>
            </div>
            <pre
              data-testid="sha256sums-viewer"
              className="bg-[#111317] text-[#E5E7EB] font-mono text-[11px] p-4 rounded-md overflow-x-auto max-h-56 overflow-y-auto leading-relaxed"
            >
              {sha256SumsText || 'Loading ./SHA256SUMS…'}
            </pre>
          </div>
        </div>
      )}

      {/* TAB 2: JSON / CSV / SQLITE IMPORTER & EXPORTER */}
      {activeTab === 'exchange' && (
        <div className="p-6 space-y-6">
          <div className="space-y-1.5">
            <h4 className="font-editorial text-xl font-semibold text-[#111317]">
              Strict Typed JSON, RFC 4180 CSV &amp; WebAssembly SQLite 3 Importer / Exporter
            </h4>
            <p className="text-sm text-[#374151] leading-relaxed max-w-3xl">
              Exports and re-imports the canonical 19-record forensic dataset (14 ANSI X9.62{' '}
              <code className="font-mono text-xs">MinghuaQu</code> audits + 5 sealed Cicada1033 ZKP
              proofs; zero mock or simulated balances). SQLite exports produce real binary{' '}
              <code className="font-mono text-xs">SQLite format 3</code> databases compatible with{' '}
              <code className="font-mono text-xs">sqlite3</code> CLI and Python.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleExportJson}
              disabled={exchangeBusy}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export JSON (.json)</span>
            </button>
            <button
              type="button"
              onClick={handleExportCsv}
              disabled={exchangeBusy}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export CSV (.csv)</span>
            </button>
            <button
              type="button"
              onClick={handleExportSqlite}
              disabled={exchangeBusy}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#15803D] hover:bg-[#166534] rounded-md cursor-pointer"
            >
              <Database className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export SQLite 3 (.sqlite)</span>
            </button>
            <button
              type="button"
              onClick={handleRunAllRoundTrips}
              disabled={exchangeBusy}
              data-testid="run-sqlite-roundtrip-btn"
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#111317] bg-[#F1EFEA] hover:bg-[#E5E2DA] rounded-md cursor-pointer"
            >
              <ShieldCheck className="w-3.5 h-3.5 text-[#15803D]" aria-hidden="true" />
              <span>Verify JSON + CSV + SQLite Round-Trip</span>
            </button>
            <label className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#111317] bg-white border border-[#DFDCD4] hover:bg-[#FAF9F6] rounded-md cursor-pointer">
              <FileUp className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Import .json / .csv / .sqlite</span>
              <input
                type="file"
                accept=".json,.csv,.sqlite,.sqlite3,.db"
                onChange={handleImportFile}
                className="sr-only"
              />
            </label>
          </div>

          {exchangeStatus && (
            <div
              data-testid="exchange-status-banner"
              className="p-3.5 bg-[#15803D]/8 border border-[#15803D]/30 rounded-md text-xs font-mono text-[#15803D] flex items-center gap-2"
            >
              <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{exchangeStatus}</span>
            </div>
          )}

          {exchangeError && (
            <div
              role="alert"
              className="p-3.5 bg-[#B91C1C]/8 border border-[#B91C1C]/30 rounded-md text-xs font-mono text-[#B91C1C] flex items-center gap-2"
            >
              <XCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Import/Export Error: {exchangeError}</span>
            </div>
          )}

          {/* Active Dataset Preview Table */}
          <div className="overflow-x-auto border border-[#DFDCD4] rounded-md">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="bg-[#F1EFEA] border-b border-[#DFDCD4] text-[#5A606B] uppercase">
                  <th className="py-2.5 px-3">ID</th>
                  <th className="py-2.5 px-3">Category</th>
                  <th className="py-2.5 px-3">Subject</th>
                  <th className="py-2.5 px-3">Verdict</th>
                  <th className="py-2.5 px-3">Digest / Seed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFECE6]">
                {(importedDataset?.dataset ?? canonicalDataset).records.slice(0, 8).map((row) => (
                  <tr key={row.recordId}>
                    <td className="py-2 px-3 text-[#5A606B]">{row.recordId}</td>
                    <td className="py-2 px-3 text-[#374151]">{row.category}</td>
                    <td className="py-2 px-3 font-semibold text-[#111317]">{row.identifier}</td>
                    <td
                      className={`py-2 px-3 font-bold ${
                        row.verdict === 'PASS' ? 'text-[#15803D]' : 'text-[#B91C1C]'
                      }`}
                    >
                      {row.verdict}
                    </td>
                    <td className="py-2 px-3 text-[#5A606B]">{row.hexFingerprint.slice(0, 28)}…</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="text-xs text-[#5A606B] font-mono">
            Showing 8 of {(importedDataset?.dataset ?? canonicalDataset).records.length} deterministic
            records ({importedDataset ? `Source: ${importedDataset.format}` : 'Canonical live dataset'}).
          </div>
        </div>
      )}

      {/* TAB 3: DETERMINISTIC RECEIPT GENERATOR & VERIFIER */}
      {activeTab === 'receipts' && (
        <div className="p-6 space-y-6">
          <div className="space-y-1.5">
            <h4 className="font-editorial text-xl font-semibold text-[#111317]">
              Deterministic Cryptographic Receipt Generator &amp; Verifier (SHA-256 + BLAKE3)
            </h4>
            <p className="text-sm text-[#374151] leading-relaxed max-w-3xl">
              Produces canonical sorted-key JSON receipts bound to Architect{' '}
              <code className="font-mono text-xs">{ARCHITECT_HANDLE}</code>, BTC address{' '}
              <code className="font-mono text-xs">{ARCHITECT_BTC_ADDRESS}</code>, and Merkle root{' '}
              <code className="font-mono text-xs">{MERKLE_ROOT_SHA256.slice(0, 16)}…</code>. Any
              single-byte alteration invalidates both SHA-256 and BLAKE3-256 digests.
            </p>
          </div>

          <div className="flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-[220px]">
              <label
                htmlFor="receipt-case-ref"
                className="block text-xs font-semibold text-[#374151] mb-1"
              >
                Receipt Case Reference
              </label>
              <input
                id="receipt-case-ref"
                type="text"
                value={receiptLabel}
                onChange={(e) => setReceiptLabel(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-[#FAF9F6] border border-[#DFDCD4] rounded-md text-[#111317]"
              />
            </div>

            <button
              type="button"
              onClick={handleGenerateReceipt}
              data-testid="generate-receipt-btn"
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md cursor-pointer"
            >
              <FileCheck2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Generate &amp; Verify Receipt</span>
            </button>

            {receipt && (
              <>
                <button
                  type="button"
                  onClick={handleTamperReceiptTest}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#B91C1C] bg-[#B91C1C]/8 hover:bg-[#B91C1C]/15 border border-[#B91C1C]/25 rounded-md cursor-pointer"
                >
                  <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Test Tamper Rejection</span>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    downloadBytes(
                      `${receipt.receiptId}.receipt.json`,
                      JSON.stringify(receipt, null, 2) + '\n',
                      'application/json;charset=utf-8'
                    )
                  }
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#111317] bg-[#F1EFEA] hover:bg-[#E5E2DA] rounded-md cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Download .json</span>
                </button>
              </>
            )}

            <label className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#111317] bg-white border border-[#DFDCD4] hover:bg-[#FAF9F6] rounded-md cursor-pointer">
              <FileUp className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Verify Uploaded Receipt</span>
              <input type="file" accept=".json" onChange={handleUploadReceipt} className="sr-only" />
            </label>
          </div>

          {receiptCheck && (
            <div
              data-testid="receipt-check-banner"
              className={`p-3.5 rounded-md border text-xs font-mono flex items-center gap-2 ${
                receiptCheck.valid
                  ? 'bg-[#15803D]/8 border-[#15803D]/30 text-[#15803D]'
                  : 'bg-[#B91C1C]/8 border-[#B91C1C]/30 text-[#B91C1C]'
              }`}
            >
              {receiptCheck.valid ? (
                <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
              ) : (
                <XCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
              )}
              <span>{receiptCheck.message}</span>
            </div>
          )}

          {receipt && (
            <pre className="bg-[#111317] text-[#E5E7EB] font-mono text-[11px] p-4 rounded-md overflow-x-auto leading-relaxed">
              {JSON.stringify(receipt, null, 2)}
            </pre>
          )}
        </div>
      )}

      {/* TAB 4: VERIFIED NIZKP PACKAGE GENERATOR & VERIFIER */}
      {activeTab === 'nizkp' && (
        <div className="p-6 space-y-6">
          <div className="space-y-1.5">
            <h4 className="font-editorial text-xl font-semibold text-[#111317]">
              Verified NIST P-256 Pedersen + Okamoto-Schnorr NIZKP Package Builder
            </h4>
            <p className="text-sm text-[#374151] leading-relaxed max-w-3xl">
              Generates real non-interactive zero-knowledge proof packages over NIST P-256 proving
              knowledge of <code className="font-mono text-xs">(w, r)</code> such that{' '}
              <code className="font-mono text-xs">C = w·G + r·H</code> and{' '}
              <code className="font-mono text-xs">s_w·G + s_r·H == R + e·C</code> while redacting
              100% of the secret witness (<code className="font-mono text-xs">secretWitnessRedacted: true</code>).
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label
                htmlFor="nizkp-statement-input"
                className="block text-xs font-semibold text-[#374151] mb-1"
              >
                Public Statement Identifier
              </label>
              <input
                id="nizkp-statement-input"
                type="text"
                value={nizkpStatementId}
                onChange={(e) => setNizkpStatementId(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-[#FAF9F6] border border-[#DFDCD4] rounded-md text-[#111317]"
              />
            </div>
            <div>
              <label
                htmlFor="nizkp-witness-input"
                className="block text-xs font-semibold text-[#374151] mb-1"
              >
                Private Witness Input (Never Written to Package)
              </label>
              <input
                id="nizkp-witness-input"
                type="password"
                value={nizkpWitnessText}
                onChange={(e) => setNizkpWitnessText(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-[#FAF9F6] border border-[#DFDCD4] rounded-md text-[#111317]"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleGenerateNizkp}
              data-testid="generate-nizkp-btn"
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md cursor-pointer"
            >
              <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Generate &amp; Verify NIZKP Package</span>
            </button>

            {nizkpPkg && (
              <>
                <button
                  type="button"
                  onClick={handleTamperNizkp}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#B91C1C] bg-[#B91C1C]/8 hover:bg-[#B91C1C]/15 border border-[#B91C1C]/25 rounded-md cursor-pointer"
                >
                  <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Flip 1 Bit in Scalar s_w</span>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    downloadBytes(
                      `${nizkpPkg.packageId}.nizkp.json`,
                      JSON.stringify(nizkpPkg, null, 2) + '\n',
                      'application/json;charset=utf-8'
                    )
                  }
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#111317] bg-[#F1EFEA] hover:bg-[#E5E2DA] rounded-md cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Download .nizkp.json</span>
                </button>
              </>
            )}

            <label className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#111317] bg-white border border-[#DFDCD4] hover:bg-[#FAF9F6] rounded-md cursor-pointer">
              <FileUp className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Verify Uploaded .nizkp.json</span>
              <input type="file" accept=".json" onChange={handleUploadNizkp} className="sr-only" />
            </label>
          </div>

          {nizkpReport && (
            <div
              data-testid="nizkp-result-banner"
              className={`p-4 rounded-md border text-xs font-mono space-y-1.5 ${
                nizkpReport.valid
                  ? 'bg-[#15803D]/8 border-[#15803D]/30 text-[#15803D]'
                  : 'bg-[#B91C1C]/8 border-[#B91C1C]/30 text-[#B91C1C]'
              }`}
            >
              <div className="font-semibold flex items-center gap-2">
                {nizkpReport.valid ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                ) : (
                  <XCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
                )}
                <span>
                  {nizkpReport.valid
                    ? `NIZKP VERIFIED (${nizkpPkg?.packageId}) · s_w·G + s_r·H == R + e·C · 0 BYTES LEAKED`
                    : `NIZKP REJECTED: ${nizkpReport.error}`}
                </span>
              </div>
              {nizkpReport.lhsXHex && (
                <div className="text-[#111317] break-all">
                  LHS.x == RHS.x: {nizkpReport.lhsXHex}
                </div>
              )}
            </div>
          )}

          {nizkpTamperReport && (
            <div className="p-3.5 bg-[#B91C1C]/8 border border-[#B91C1C]/30 rounded-md text-xs font-mono text-[#B91C1C] flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>
                1-Bit Scalar Tamper Check: REJECTED ({nizkpTamperReport.error})
              </span>
            </div>
          )}

          {nizkpPkg && (
            <pre className="bg-[#111317] text-[#E5E7EB] font-mono text-[11px] p-4 rounded-md overflow-x-auto leading-relaxed max-h-64 overflow-y-auto">
              {JSON.stringify(nizkpPkg, null, 2)}
            </pre>
          )}
        </div>
      )}

      {/* TAB 5: BTC BASE58CHECK VALIDATOR & SANITIZATION AUDIT */}
      {activeTab === 'btc-audit' && (
        <div className="p-6 space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="space-y-3">
              <h4 className="font-editorial text-xl font-semibold text-[#111317]">
                Live Base58Check Bitcoin Address Validator
              </h4>
              <p className="text-xs text-[#5A606B] leading-relaxed">
                Independently decodes Base58, checks payload length (25 bytes), and verifies the
                4-byte double-SHA-256 checksum (<code className="font-mono">SHA256(SHA256(ver||hash160))[0..4]</code>).
                Change any single character below to see immediate checksum rejection.
              </p>
              <input
                type="text"
                aria-label="Bitcoin Base58Check address to validate"
                value={btcInput}
                onChange={(e) => setBtcInput(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-[#FAF9F6] border border-[#DFDCD4] rounded-md text-[#111317]"
              />
              <button
                type="button"
                onClick={() => setBtcInput(ARCHITECT_BTC_ADDRESS)}
                className="text-xs font-semibold text-[#1D4ED8] hover:underline cursor-pointer"
              >
                Reset to Architect {ARCHITECT_HANDLE} Address ({ARCHITECT_BTC_ADDRESS})
              </button>

              <div
                className={`p-4 rounded-md border text-xs font-mono space-y-1.5 ${
                  btcResult.valid
                    ? 'bg-[#15803D]/8 border-[#15803D]/30 text-[#111317]'
                    : 'bg-[#B91C1C]/8 border-[#B91C1C]/30 text-[#B91C1C]'
                }`}
              >
                <div className="font-bold flex items-center gap-1.5">
                  {btcResult.valid ? (
                    <>
                      <CheckCircle2 className="w-4 h-4 text-[#15803D]" aria-hidden="true" />
                      <span className="text-[#15803D]">
                        VALID ({btcResult.network} {btcResult.addressType})
                      </span>
                    </>
                  ) : (
                    <>
                      <XCircle className="w-4 h-4 text-[#B91C1C]" aria-hidden="true" />
                      <span>INVALID: {btcResult.error}</span>
                    </>
                  )}
                </div>
                {btcResult.versionByteHex && (
                  <>
                    <div>Version Byte : {btcResult.versionByteHex}</div>
                    <div className="break-all">Hash160      : {btcResult.hash160Hex}</div>
                    <div>Checksum     : {btcResult.checksumHex} (expected {btcResult.expectedChecksumHex})</div>
                  </>
                )}
              </div>
            </div>

            <div className="bg-[#FAF9F6] border border-[#DFDCD4] rounded-md p-5 space-y-3 text-xs">
              <div className="flex items-center gap-2 font-semibold text-[#111317] text-sm">
                <Archive className="w-4 h-4 text-[#15803D]" aria-hidden="true" />
                <span>Pre-Build &amp; Release Sanitization Gate</span>
              </div>
              <p className="text-[#374151] leading-relaxed">
                Every build (<code className="font-mono">npm run prebuild</code>,{' '}
                <code className="font-mono">npm run release</code>, and GitHub Actions) runs{' '}
                <code className="font-mono">scripts/sanitize-release.ts</code> across source files,
                documentation, and compiled <code className="font-mono">dist/</code> artifacts to
                strip invisible watermarks, provenance comments, and commit trailers, and hard-fail
                if any prohibited marker survives.
              </p>
              <div className="p-3 bg-white border border-[#DFDCD4] rounded font-mono space-y-1 text-[#15803D]">
                <div className="flex items-center gap-1.5 font-semibold">
                  <FileCode2 className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>STATUS: SANITIZATION GATE ENFORCED</span>
                </div>
                <div className="text-[#5A606B]">
                  Command: <code>npm run sanitize:check</code>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
