import React, { useEffect, useState } from 'react';
import { Archive, Check, Copy, Download, FileCode2, Globe } from 'lucide-react';
import {
  UPDATED_README_MD,
  buildStandaloneVerifierHtml,
} from '../utils/readmeAndExport';
import type { ZkProofBundle } from '../crypto/zkpVerifier';
import type { RepoManifest } from './ZkpVerifierSection';
import { ReleaseAndToolsPanel } from './ReleaseAndToolsPanel';
import {
  loadCanonicalArchivalRecord,
  loadCanonicalEvidenceManifestText,
  loadCanonicalManifest,
  loadCanonicalProofs,
  loadOptionalPackageMeta,
} from '../utils/repoAssetLoader';

interface PackageMeta {
  filename: string;
  generatedAtIso: string;
  byteLength: number;
  sha256Hex: string;
  blake3Hex: string;
  fileCount: number;
  githubPagesPaths: string[];
}

type DocTab = 'archival' | 'readme' | 'manifest';

interface ReadmeExportSectionProps {
  loadedManifest: RepoManifest | null;
  loadedProofs: ZkProofBundle[];
}

export const ReadmeExportSection: React.FC<ReadmeExportSectionProps> = ({
  loadedManifest,
  loadedProofs,
}) => {
  const [activeDoc, setActiveDoc] = useState<DocTab>('archival');
  const [archivalMd, setArchivalMd] = useState<string>('');
  const [evidenceManifestJson, setEvidenceManifestJson] = useState<string>('');
  const [packageMeta, setPackageMeta] = useState<PackageMeta | null>(null);
  const [copied, setCopied] = useState(false);
  const [exportingHtml, setExportingHtml] = useState(false);
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([
      loadCanonicalArchivalRecord(),
      loadCanonicalEvidenceManifestText(),
      loadOptionalPackageMeta<PackageMeta>(),
    ])
      .then(([arch, evMan, pkg]) => {
        if (arch) setArchivalMd(arch);
        if (evMan) setEvidenceManifestJson(evMan);
        if (pkg) setPackageMeta(pkg);
      })
      .catch(() => {
        // Fallback handled cleanly
      });
  }, []);

  const currentDocContent =
    activeDoc === 'archival'
      ? archivalMd || 'Loading evidence/ARCHIVAL_RECORD.md…'
      : activeDoc === 'readme'
        ? UPDATED_README_MD
        : evidenceManifestJson || 'Loading evidence/EVIDENCE_MANIFEST.json…';

  const currentDocMeta =
    activeDoc === 'archival'
      ? { filename: 'ARCHIVAL_RECORD.md', label: 'evidence/ARCHIVAL_RECORD.md (Comprehensive Archival Record)', mime: 'text/markdown;charset=utf-8' }
      : activeDoc === 'readme'
        ? { filename: 'README.md', label: 'README.md (Repository Forensic Dossier & Verification Guide)', mime: 'text/markdown;charset=utf-8' }
        : { filename: 'EVIDENCE_MANIFEST.json', label: 'evidence/EVIDENCE_MANIFEST.json (SHA-256 & BLAKE3 Exhibit Index)', mime: 'application/json;charset=utf-8' };

  const handleCopyCurrent = async () => {
    try {
      await navigator.clipboard.writeText(currentDocContent);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setExportStatus('Clipboard access blocked in browser; use the Download button instead.');
    }
  };

  const triggerDownload = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleDownloadCurrent = () => {
    triggerDownload(currentDocMeta.filename, currentDocContent, currentDocMeta.mime);
    setExportStatus(`Downloaded ${currentDocMeta.filename}.`);
  };

  const handleDownloadStandaloneHtml = async () => {
    setExportingHtml(true);
    setExportStatus(null);
    try {
      let manifest = loadedManifest;
      let proofs = loadedProofs;
      if (!manifest || proofs.length === 0) {
        manifest = await loadCanonicalManifest();
        proofs = await loadCanonicalProofs(manifest);
      }
      const html = buildStandaloneVerifierHtml(manifest, proofs, packageMeta?.sha256Hex);
      triggerDownload('PROOF-OF-NOTHING.html', html, 'text/html;charset=utf-8');
      setExportStatus(
        `Exported self-contained PROOF-OF-NOTHING.html (${(html.length / 1024).toFixed(0)} KB) with all ${proofs.length} ZKP proofs embedded inline and complete package download links.`
      );
    } catch (err) {
      setExportStatus(
        `Export failed: ${err instanceof Error ? err.message : String(err)}`
      );
    } finally {
      setExportingHtml(false);
    }
  };

  return (
    <div className="space-y-10">
      {/* Primary Complete Package Download Banner */}
      <section className="bg-white border border-[#DFDCD4] rounded-lg p-6 sm:p-8 space-y-6">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-6">
          <div className="space-y-2.5 max-w-2xl">
            <div className="text-xs uppercase tracking-widest text-[#1D4ED8] font-semibold">
              Complete Evidence &amp; Verification Package · GitHub Pages Ready
            </div>
            <h2 className="font-editorial text-3xl sm:text-4xl font-semibold text-[#111317]">
              Download the Full Archival Package &amp; Host on GitHub Pages
            </h2>
            <p className="text-sm sm:text-base text-[#374151] leading-relaxed">
              Download the entire self-contained repository archive — including all{' '}
              <strong>5 ZKBoo + NIST P-256 zero-knowledge proofs</strong>, full-page visual &amp;
              raw HTML captures of{' '}
              <code className="font-mono text-xs">words.filippo.io/seeds-bounty/</code>,{' '}
              <code className="font-mono text-xs">saweis.net</code>, and{' '}
              <code className="font-mono text-xs">anthropic.com/research/ecdsa-curve-origins</code>,
              the comprehensive <code className="font-mono text-xs">ARCHIVAL_RECORD.md</code>,
              offline <code className="font-mono text-xs">PROOF-OF-NOTHING.html</code>, CLI verifier,
              and ready-to-deploy GitHub Pages files.
            </p>
          </div>

          <div className="flex flex-col sm:flex-row lg:flex-col gap-3 shrink-0">
            <a
              href="./PROOF-OF-NOTHING-complete-package.zip"
              download="PROOF-OF-NOTHING-complete-package.zip"
              className="inline-flex items-center justify-center gap-2 px-5 py-3 text-sm font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors whitespace-nowrap"
            >
              <Archive className="w-4 h-4" aria-hidden="true" />
              <span>
                Download Complete Package (.zip
                {packageMeta ? ` · ${(packageMeta.byteLength / (1024 * 1024)).toFixed(1)} MB` : ''})
              </span>
            </a>
            <button
              type="button"
              onClick={handleDownloadStandaloneHtml}
              disabled={exportingHtml}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-semibold text-[#111317] bg-[#F1EFEA] hover:bg-[#E5E2DA] disabled:opacity-60 rounded-md cursor-pointer whitespace-nowrap"
            >
              <FileCode2 className="w-4 h-4" aria-hidden="true" />
              <span>
                {exportingHtml ? 'Packaging 5 Proofs…' : 'Download Offline Verifier HTML'}
              </span>
            </button>
          </div>
        </div>

        {/* Cryptographic Package Metadata Strip */}
        {packageMeta && (
          <div className="pt-5 border-t border-[#EFECE6] grid grid-cols-1 md:grid-cols-3 gap-4 text-xs font-mono">
            <div className="space-y-1">
              <div className="text-[#5A606B] uppercase tracking-wider font-sans">
                Archive Contents
              </div>
              <div className="text-[#111317] font-semibold">
                {packageMeta.fileCount} files · {(packageMeta.byteLength / (1024 * 1024)).toFixed(2)} MB
              </div>
            </div>
            <div className="space-y-1">
              <div className="text-[#5A606B] uppercase tracking-wider font-sans">
                Package SHA-256
              </div>
              <div className="text-[#111317] truncate" title={packageMeta.sha256Hex}>
                {packageMeta.sha256Hex}
              </div>
            </div>
            <div className="space-y-1">
              <div className="text-[#5A606B] uppercase tracking-wider font-sans">
                Package BLAKE3-256
              </div>
              <div className="text-[#111317] truncate" title={packageMeta.blake3Hex}>
                {packageMeta.blake3Hex}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Cross-Platform Builds, Built-in Windows .exe Compiler, SHA256SUMS, Data Exchange & NIZKP Tools */}
      <ReleaseAndToolsPanel
        loadedManifest={loadedManifest}
        loadedProofs={loadedProofs}
      />

      {/* GitHub Pages Self-Hosting Guide (3 Verified Deployment Paths) */}
      <section className="space-y-4">
        <div className="flex items-center gap-2">
          <Globe className="w-4 h-4 text-[#1D4ED8]" aria-hidden="true" />
          <h3 className="font-editorial text-2xl font-semibold text-[#111317]">
            Host Directly on GitHub &amp; GitHub Pages (Zero Configuration)
          </h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <article className="bg-white border border-[#DFDCD4] rounded-lg p-5 space-y-2.5">
            <div className="text-xs font-mono font-semibold text-[#1D4ED8]">PATH A · RECOMMENDED</div>
            <h4 className="font-editorial text-lg font-semibold text-[#111317]">
              Automatic GitHub Actions
            </h4>
            <p className="text-sm text-[#374151] leading-relaxed">
              Unzip into a GitHub repository and push to <code className="font-mono text-xs">main</code>.
              Enable <strong>Settings → Pages → Source: GitHub Actions</strong>. The bundled{' '}
              <code className="font-mono text-xs">.github/workflows/deploy-pages.yml</code> builds
              and publishes the full site automatically with relative <code className="font-mono text-xs">./</code> paths.
            </p>
          </article>

          <article className="bg-white border border-[#DFDCD4] rounded-lg p-5 space-y-2.5">
            <div className="text-xs font-mono font-semibold text-[#15803D]">PATH B · STATIC HOST</div>
            <h4 className="font-editorial text-lg font-semibold text-[#111317]">
              Self-Contained <code className="font-mono text-base">dist/</code> Build
            </h4>
            <p className="text-sm text-[#374151] leading-relaxed">
              Run <code className="font-mono text-xs">npm install &amp;&amp; npm run build</code> to
              compile a single clean static site in <code className="font-mono text-xs">dist/</code>{' '}
              (with <code className="font-mono text-xs">.nojekyll</code>, all 5 proofs, all captured
              exhibits, and the download ZIP) ready for any static server.
            </p>
          </article>

          <article className="bg-white border border-[#DFDCD4] rounded-lg p-5 space-y-2.5">
            <div className="text-xs font-mono font-semibold text-[#5A606B]">PATH C · AIR-GAPPED</div>
            <h4 className="font-editorial text-lg font-semibold text-[#111317]">
              Offline HTML + Node CLI
            </h4>
            <p className="text-sm text-[#374151] leading-relaxed">
              Open <code className="font-mono text-xs">PROOF-OF-NOTHING.html</code> directly in any
              browser with no server, or run{' '}
              <code className="font-mono text-xs">sha256sum -c CHECKSUMS.sha256 &amp;&amp; node scripts/verify.mjs</code>{' '}
              for deterministic terminal verification.
            </p>
          </article>
        </div>
      </section>

      {exportStatus && (
        <div className="p-3.5 bg-[#15803D]/8 border border-[#15803D]/30 rounded-md text-xs font-mono text-[#15803D]">
          {exportStatus}
        </div>
      )}

      {/* Repository Archival Documents Inspector */}
      <section className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div
            role="tablist"
            aria-label="Archival repository documents"
            className="inline-flex flex-wrap items-center gap-1 p-1 bg-[#F1EFEA] rounded-lg"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeDoc === 'archival'}
              onClick={() => setActiveDoc('archival')}
              className={`px-3.5 py-2 text-xs font-semibold rounded-md cursor-pointer transition-colors whitespace-nowrap ${
                activeDoc === 'archival'
                  ? 'bg-white text-[#111317] shadow-xs'
                  : 'text-[#5A606B] hover:text-[#111317]'
              }`}
            >
              evidence/ARCHIVAL_RECORD.md
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeDoc === 'readme'}
              onClick={() => setActiveDoc('readme')}
              className={`px-3.5 py-2 text-xs font-semibold rounded-md cursor-pointer transition-colors whitespace-nowrap ${
                activeDoc === 'readme'
                  ? 'bg-white text-[#111317] shadow-xs'
                  : 'text-[#5A606B] hover:text-[#111317]'
              }`}
            >
              README.md
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeDoc === 'manifest'}
              onClick={() => setActiveDoc('manifest')}
              className={`px-3.5 py-2 text-xs font-semibold rounded-md cursor-pointer transition-colors whitespace-nowrap ${
                activeDoc === 'manifest'
                  ? 'bg-white text-[#111317] shadow-xs'
                  : 'text-[#5A606B] hover:text-[#111317]'
              }`}
            >
              EVIDENCE_MANIFEST.json
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleDownloadCurrent}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#111317] bg-white hover:bg-[#F1EFEA] border border-[#DFDCD4] rounded-md cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Download {currentDocMeta.filename}</span>
            </button>
            <button
              type="button"
              onClick={handleCopyCurrent}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#111317] bg-[#F1EFEA] hover:bg-[#E5E2DA] rounded-md cursor-pointer whitespace-nowrap"
            >
              {copied ? (
                <>
                  <Check className="w-3.5 h-3.5 text-[#15803D]" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Copy Document</span>
                </>
              )}
            </button>
          </div>
        </div>

        <div className="bg-white border border-[#DFDCD4] rounded-lg overflow-hidden">
          <div className="px-5 py-3 bg-[#F1EFEA] border-b border-[#DFDCD4] flex items-center justify-between text-xs font-mono text-[#5A606B]">
            <span>{currentDocMeta.label}</span>
            <span>{currentDocContent.length.toLocaleString()} bytes</span>
          </div>
          <pre className="p-6 text-xs font-mono text-[#1F2937] overflow-x-auto leading-relaxed whitespace-pre-wrap max-h-[640px] overflow-y-auto">
            {currentDocContent}
          </pre>
        </div>
      </section>
    </div>
  );
};
