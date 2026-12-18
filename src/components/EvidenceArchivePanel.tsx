import React, { useEffect, useState } from 'react';
import {
  Download,
  ExternalLink,
  FileCode2,
  FileText,
  Image as ImageIcon,
  KeyRound,
  ShieldCheck,
} from 'lucide-react';
import {
  CAPTURED_EXHIBITS,
  KEY_POSSESSION_PILLARS,
  computeCicadaKeyOwnershipSoundness,
  type CapturedExhibitMeta,
} from '../crypto/keyOwnershipProof';
import {
  getEmbeddedAssetText,
  resolveDisplayAssetUrl,
} from '../utils/embeddedVault';

interface EvidenceManifestItem {
  path: string;
  category: string;
  exhibitCode: string;
  description: string;
  sourceUrl?: string;
  byteLength: number;
  sha256Hex: string;
  blake3Hex: string;
}

interface EvidenceManifestData {
  caseId: string;
  generatedAtIso: string;
  merkleRootSha256: string;
  totalExhibits: number;
  exhibits: EvidenceManifestItem[];
}

type CaptureViewMode = 'screenshot' | 'text' | 'html';

interface EvidenceArchivePanelProps {
  onVerifyAllClick?: () => void;
}

export const EvidenceArchivePanel: React.FC<EvidenceArchivePanelProps> = ({
  onVerifyAllClick,
}) => {
  const [selectedExhibitId, setSelectedExhibitId] = useState<string>(CAPTURED_EXHIBITS[0].id);
  const [viewMode, setViewMode] = useState<CaptureViewMode>('screenshot');
  const [manifest, setManifest] = useState<EvidenceManifestData | null>(null);
  const [loadedText, setLoadedText] = useState<string>('');
  const [loadedHtml, setLoadedHtml] = useState<string>('');
  const [loadedHeaders, setLoadedHeaders] = useState<string>('');
  const [loadingCapture, setLoadingCapture] = useState(false);
  const [captureError, setCaptureError] = useState<string | null>(null);
  const [imgFailed, setImgFailed] = useState(false);

  const soundness = computeCicadaKeyOwnershipSoundness(5, 12);
  const activeExhibit: CapturedExhibitMeta =
    CAPTURED_EXHIBITS.find((e) => e.id === selectedExhibitId) ?? CAPTURED_EXHIBITS[0];

  useEffect(() => {
    const embeddedManifest = getEmbeddedAssetText('evidence/EVIDENCE_MANIFEST.json');
    if (embeddedManifest) {
      try {
        setManifest(JSON.parse(embeddedManifest) as EvidenceManifestData);
        return;
      } catch {
        // Fall through to fetch
      }
    }
    fetch('./evidence/EVIDENCE_MANIFEST.json')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data) setManifest(data as EvidenceManifestData);
      })
      .catch(() => {
        // Manifest optional for fallback rendering
      });
  }, []);

  useEffect(() => {
    setImgFailed(false);
    setCaptureError(null);
    if (viewMode === 'screenshot') return;

    let cancelled = false;
    setLoadingCapture(true);

    const loadFiles = async () => {
      try {
        if (viewMode === 'text') {
          const embeddedText = getEmbeddedAssetText(activeExhibit.textPath);
          if (embeddedText !== null) {
            if (!cancelled) setLoadedText(embeddedText);
            return;
          }
          const res = await fetch(activeExhibit.textPath);
          if (!res.ok) throw new Error(`HTTP ${res.status} loading transcript`);
          const txt = await res.text();
          if (!cancelled) setLoadedText(txt);
        } else {
          const embeddedHtml = getEmbeddedAssetText(activeExhibit.htmlPath);
          const embeddedHeaders = getEmbeddedAssetText(activeExhibit.headersPath);
          if (embeddedHtml !== null) {
            if (!cancelled) {
              setLoadedHtml(embeddedHtml);
              setLoadedHeaders(embeddedHeaders ?? '');
            }
            return;
          }
          const [htmlRes, hdrRes] = await Promise.all([
            fetch(activeExhibit.htmlPath),
            fetch(activeExhibit.headersPath),
          ]);
          if (!htmlRes.ok) throw new Error(`HTTP ${htmlRes.status} loading raw HTML`);
          const [htmlTxt, hdrTxt] = await Promise.all([
            htmlRes.text(),
            hdrRes.ok ? hdrRes.text() : Promise.resolve(''),
          ]);
          if (!cancelled) {
            setLoadedHtml(htmlTxt);
            setLoadedHeaders(hdrTxt);
          }
        }
      } catch (err) {
        if (!cancelled) {
          setCaptureError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (!cancelled) setLoadingCapture(false);
      }
    };

    void loadFiles();
    return () => {
      cancelled = true;
    };
  }, [activeExhibit, viewMode]);

  const exhibitManifestItems =
    manifest?.exhibits.filter((item) => item.exhibitCode === activeExhibit.exhibitCode) ?? [];

  return (
    <div className="space-y-14">
      {/* Section A: Mathematical Proof That Cicada1033 Holds the Real Keys */}
      <section className="space-y-6">
        <div className="border-b border-[#DFDCD4] pb-5 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
          <div className="space-y-2 max-w-3xl">
            <div className="text-xs uppercase tracking-widest text-[#15803D] font-semibold">
              Cryptographic Proof of Key Ownership · Cicada1033 / PROOF-OF-NOTHING
            </div>
            <h3 className="font-editorial text-2xl sm:text-3xl font-semibold text-[#111317]">
              Why Cicada1033 Mathematically Holds the Real Keys — Not Anthropic/Claude
            </h3>
            <p className="text-sm sm:text-base text-[#374151] leading-relaxed">
              Anthropic’s October 16, 2026 blog post was co-authored by{' '}
              <strong>Steve Weis</strong> (author of <code className="font-mono text-xs">saweis.net</code>)
              and <strong>Amir Omidi</strong> (a listed financial contributor on Filippo’s bounty page),
              abandoned SHA-1 preimages for weak <code className="font-mono text-xs">lrand48()</code>{' '}
              timestamps, and admitted skipped viable curves (P-256 #876), unexplained B-163, and
              missing base points. By contrast, Cicada1033 proves genuine witness possession in zero
              knowledge across five sealed proofs.
            </p>
          </div>
          {onVerifyAllClick && (
            <button
              type="button"
              onClick={onVerifyAllClick}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-xs sm:text-sm font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <ShieldCheck className="w-4 h-4" aria-hidden="true" />
              <span>Verify Cicada1033’s 5 Proofs Live</span>
            </button>
          )}
        </div>

        {/* Quantitative Soundness Strip */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6 bg-white border border-[#DFDCD4] rounded-lg p-6">
          <div className="space-y-1">
            <div className="text-xs uppercase tracking-wider text-[#5A606B]">
              Combined MPC Soundness
            </div>
            <div className="font-mono text-2xl font-bold text-[#15803D] tabular-nums">
              1 in {(soundness.combinedForgeOddsDenominator / 1e9).toFixed(1)}B
            </div>
            <p className="text-xs text-[#5A606B] font-mono">
              (2/3)^60 ≈ 2.72 × 10⁻¹¹ forge cap
            </p>
          </div>

          <div className="space-y-1">
            <div className="text-xs uppercase tracking-wider text-[#5A606B]">
              P-256 Witness Binding
            </div>
            <div className="font-mono text-2xl font-bold text-[#111317] tabular-nums">
              {soundness.p256SecurityBits}-bit
            </div>
            <p className="text-xs text-[#5A606B]">
              Pedersen + Okamoto-Schnorr Sigma
            </p>
          </div>

          <div className="space-y-1">
            <div className="text-xs uppercase tracking-wider text-[#5A606B]">
              Verified ZKBoo Rounds
            </div>
            <div className="font-mono text-2xl font-bold text-[#111317] tabular-nums">
              {soundness.totalMpcRounds} rounds
            </div>
            <p className="text-xs text-[#5A606B]">
              5 sealed verification circuits × 12 rounds each
            </p>
          </div>

          <div className="space-y-1">
            <div className="text-xs uppercase tracking-wider text-[#5A606B]">
              Exclusive Key Custody
            </div>
            <div className="font-mono text-2xl font-bold text-[#15803D] tabular-nums">
              {soundness.leakedSecretBytes} bytes
            </div>
            <p className="text-xs text-[#5A606B] font-mono">
              secretPreimageRedacted: true
            </p>
          </div>
        </div>

        {/* 4 Key-Possession Proof Pillars */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {KEY_POSSESSION_PILLARS.map((pillar) => (
            <article
              key={pillar.id}
              className="bg-white border border-[#DFDCD4] rounded-lg p-6 flex flex-col justify-between space-y-4"
            >
              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2 text-xs font-mono">
                  <span className="text-[#5A606B] font-semibold">
                    PROOF PILLAR {pillar.index}
                  </span>
                  <span className="text-[#15803D] font-semibold">{pillar.metric}</span>
                </div>
                <h4 className="font-editorial text-xl font-semibold text-[#111317] flex items-start gap-2">
                  <KeyRound className="w-4 h-4 text-[#1D4ED8] mt-1 shrink-0" aria-hidden="true" />
                  <span>{pillar.title}</span>
                </h4>
                <div className="bg-[#111317] text-[#E5E7EB] font-mono text-xs px-3.5 py-2.5 rounded-md overflow-x-auto">
                  {pillar.formula}
                </div>
                <p className="text-sm text-[#374151] leading-relaxed">{pillar.explanation}</p>
              </div>
              <div className="pt-3 border-t border-[#EFECE6] text-xs text-[#5A606B] leading-relaxed">
                <strong className="text-[#B91C1C]">Contrast with Claude Claim:</strong>{' '}
                {pillar.contrastWithClaude}
              </div>
            </article>
          ))}
        </div>
      </section>

      {/* Section B: Full Archival Web Captures (Bounty Page, saweis.net False Claim, Anthropic Claim) */}
      <section className="space-y-6">
        <div className="border-b border-[#DFDCD4] pb-5 space-y-3">
          <div className="text-xs uppercase tracking-widest text-[#5A606B]">
            Preserved Primary-Source Evidence · Captured Live 2026-12-11 UTC
          </div>
          <h3 className="font-editorial text-2xl sm:text-3xl font-semibold text-[#111317]">
            Full Archival Captures: Bounty Page, False Claim Page &amp; Claude Announcement
          </h3>
          <p className="text-sm sm:text-base text-[#374151] leading-relaxed max-w-3xl">
            Every primary page referenced in this case has been archived verbatim into the
            repository’s <code className="font-mono text-xs">evidence/captures/</code> directory
            with full-page headless Chromium screenshots, raw HTML, extracted DOM transcripts, HTTP
            response headers, and dual SHA-256 / BLAKE3-256 digests so the record cannot be silently
            edited or scrubbed.
          </p>

          {/* Exhibit Switcher Tabs */}
          <div
            role="tablist"
            aria-label="Archived web capture exhibits"
            className="inline-flex flex-wrap items-center gap-1 p-1 bg-[#F1EFEA] rounded-lg max-w-full"
          >
            {CAPTURED_EXHIBITS.map((exhibit) => {
              const active = exhibit.id === activeExhibit.id;
              return (
                <button
                  key={exhibit.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setSelectedExhibitId(exhibit.id)}
                  className={`px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'bg-white text-[#111317] shadow-xs'
                      : 'text-[#5A606B] hover:text-[#111317]'
                  }`}
                >
                  {exhibit.exhibitCode}:{' '}
                  {exhibit.id === 'filippo-bounty'
                    ? 'Filippo Bounty Page'
                    : exhibit.id === 'saweis-post'
                      ? 'saweis.net False Claim'
                      : 'Anthropic Claude Claim'}
                </button>
              );
            })}
          </div>
        </div>

        {/* Active Exhibit Dossier Header + Verbatim Findings */}
        <div className="bg-white border border-[#DFDCD4] rounded-lg overflow-hidden">
          <div className="p-6 border-b border-[#DFDCD4] space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
              <div className="space-y-1.5">
                <div className="text-xs font-mono text-[#5A606B] flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-[#B91C1C]">{activeExhibit.exhibitCode}</span>
                  <span aria-hidden="true">·</span>
                  <span>Published: {activeExhibit.publishedDate}</span>
                  <span aria-hidden="true">·</span>
                  <span>Captured: {activeExhibit.capturedIso}</span>
                </div>
                <h4 className="font-editorial text-xl sm:text-2xl font-semibold text-[#111317]">
                  {activeExhibit.title}
                </h4>
                <a
                  href={activeExhibit.sourceUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-xs font-mono text-[#1D4ED8] hover:underline break-all"
                >
                  <span>{activeExhibit.sourceUrl}</span>
                  <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
                </a>
              </div>

              {/* Direct Exhibit Artifact Download Links */}
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <a
                  href={activeExhibit.screenshotPath}
                  download
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-[#111317] bg-[#F1EFEA] hover:bg-[#E5E2DA] rounded-md whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Full PNG</span>
                </a>
                <a
                  href={activeExhibit.htmlPath}
                  download
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-[#111317] bg-[#F1EFEA] hover:bg-[#E5E2DA] rounded-md whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Raw HTML</span>
                </a>
                <a
                  href={activeExhibit.textPath}
                  download
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-[#111317] bg-[#F1EFEA] hover:bg-[#E5E2DA] rounded-md whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Transcript .txt</span>
                </a>
              </div>
            </div>

            <p className="text-sm text-[#374151] leading-relaxed">{activeExhibit.roleInCase}</p>

            {/* Key Verbatim Findings List */}
            <div className="pt-3 border-t border-[#EFECE6] space-y-2">
              <div className="text-xs font-semibold uppercase tracking-wider text-[#B91C1C]">
                Key Verbatim Findings Preserved in This Capture
              </div>
              <ul className="space-y-1.5 text-sm text-[#1F2937] list-disc pl-5">
                {activeExhibit.keyVerbatimFindings.map((finding, idx) => (
                  <li key={idx} className="leading-relaxed">
                    {finding}
                  </li>
                ))}
              </ul>
            </div>

            {/* Cryptographic Checksums of Captured Files */}
            {exhibitManifestItems.length > 0 && (
              <div className="pt-3 border-t border-[#EFECE6]">
                <div className="text-xs font-semibold uppercase tracking-wider text-[#5A606B] mb-2">
                  Archived File Checksums (SHA-256)
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs font-mono">
                  {exhibitManifestItems.map((item) => (
                    <div
                      key={item.path}
                      className="flex items-center justify-between gap-2 bg-[#FAF9F6] border border-[#EFECE6] rounded px-3 py-1.5"
                    >
                      <span className="text-[#111317] truncate">{item.path.split('/').pop()}</span>
                      <span className="text-[#5A606B] shrink-0" title={item.sha256Hex}>
                        {item.sha256Hex.slice(0, 16)}… ({(item.byteLength / 1024).toFixed(1)} KB)
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Capture Mode Toolbar */}
          <div className="px-6 py-3 bg-[#F1EFEA] border-b border-[#DFDCD4] flex flex-wrap items-center justify-between gap-3">
            <div
              role="group"
              aria-label="Capture inspection format"
              className="inline-flex items-center gap-1 p-1 bg-white/80 border border-[#DFDCD4] rounded-md"
            >
              <button
                type="button"
                onClick={() => setViewMode('screenshot')}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded cursor-pointer transition-colors ${
                  viewMode === 'screenshot'
                    ? 'bg-[#111317] text-white'
                    : 'text-[#5A606B] hover:text-[#111317]'
                }`}
              >
                <ImageIcon className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Full-Page Screenshot</span>
              </button>
              <button
                type="button"
                onClick={() => setViewMode('text')}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded cursor-pointer transition-colors ${
                  viewMode === 'text'
                    ? 'bg-[#111317] text-white'
                    : 'text-[#5A606B] hover:text-[#111317]'
                }`}
              >
                <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Verbatim Transcript</span>
              </button>
              <button
                type="button"
                onClick={() => setViewMode('html')}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded cursor-pointer transition-colors ${
                  viewMode === 'html'
                    ? 'bg-[#111317] text-white'
                    : 'text-[#5A606B] hover:text-[#111317]'
                }`}
              >
                <FileCode2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Raw HTML &amp; Headers</span>
              </button>
            </div>
            <span className="text-xs font-mono text-[#5A606B]">
              Scroll inside viewer to inspect full archived capture
            </span>
          </div>

          {/* Capture Viewport */}
          <div className="bg-[#FAF9F6] max-h-[680px] overflow-y-auto p-4 sm:p-6">
            {viewMode === 'screenshot' && (
              <div>
                {!imgFailed ? (
                  <figure className="space-y-2">
                    <img
                      src={resolveDisplayAssetUrl(activeExhibit.screenshotPath)}
                      alt={`Full-page archival capture of ${activeExhibit.title}`}
                      referrerPolicy="no-referrer"
                      onError={() => setImgFailed(true)}
                      className="w-full h-auto border border-[#DFDCD4] rounded shadow-xs bg-white"
                    />
                    <figcaption className="text-xs font-editorial italic text-[#5A606B]">
                      {activeExhibit.exhibitCode} — Full-page Chromium capture of{' '}
                      {activeExhibit.sourceUrl} preserved verbatim on {activeExhibit.capturedIso}.
                    </figcaption>
                  </figure>
                ) : (
                  <div className="p-8 border border-[#DFDCD4] rounded-md bg-white text-center space-y-2">
                    <ImageIcon className="w-6 h-6 mx-auto text-[#5A606B]" aria-hidden="true" />
                    <div className="text-sm font-semibold text-[#111317]">
                      Archival screenshot asset unavailable in preview
                    </div>
                    <p className="text-xs text-[#5A606B]">
                      Switch to Verbatim Transcript or download the full repository ZIP package.
                    </p>
                  </div>
                )}
              </div>
            )}

            {viewMode === 'text' && (
              <div>
                {loadingCapture ? (
                  <div className="text-xs font-mono text-[#5A606B] py-8">
                    Loading verbatim transcript…
                  </div>
                ) : captureError ? (
                  <div className="text-xs font-mono text-[#B91C1C] py-4">{captureError}</div>
                ) : (
                  <pre className="p-5 bg-white border border-[#DFDCD4] rounded-md text-xs font-mono text-[#1F2937] whitespace-pre-wrap leading-relaxed">
                    {loadedText}
                  </pre>
                )}
              </div>
            )}

            {viewMode === 'html' && (
              <div className="space-y-4">
                {loadingCapture ? (
                  <div className="text-xs font-mono text-[#5A606B] py-8">
                    Loading raw HTML &amp; HTTP response headers…
                  </div>
                ) : captureError ? (
                  <div className="text-xs font-mono text-[#B91C1C] py-4">{captureError}</div>
                ) : (
                  <>
                    {loadedHeaders && (
                      <div>
                        <div className="text-xs font-mono font-semibold text-[#5A606B] mb-1.5">
                          HTTP Response Headers (Captured {activeExhibit.capturedIso})
                        </div>
                        <pre className="p-4 bg-[#111317] text-[#E5E7EB] rounded-md text-xs font-mono overflow-x-auto whitespace-pre-wrap">
                          {loadedHeaders}
                        </pre>
                      </div>
                    )}
                    <div>
                      <div className="text-xs font-mono font-semibold text-[#5A606B] mb-1.5">
                        Verbatim Raw HTML Source ({loadedHtml.length.toLocaleString()} characters)
                      </div>
                      <pre className="p-4 bg-white border border-[#DFDCD4] rounded-md text-xs font-mono text-[#1F2937] overflow-x-auto whitespace-pre-wrap">
                        {loadedHtml}
                      </pre>
                    </div>
                  </>
                )}
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
};
