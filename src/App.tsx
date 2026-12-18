import { useEffect, useState } from 'react';
import { TopBar, type SectionId } from './components/TopBar';
import { CaseOverview } from './components/CaseOverview';
import { SideBySideComparison } from './components/SideBySideComparison';
import { BountyAuditSection } from './components/BountyAuditSection';
import { SeedForgeryLab } from './components/SeedForgeryLab';
import { ZkpVerifierSection, type RepoManifest } from './components/ZkpVerifierSection';
import { ReadmeExportSection } from './components/ReadmeExportSection';
import { ARCHITECT_BTC_ADDRESS, ARCHITECT_HANDLE } from './crypto/btcAddress';
import type { ZkProofBundle } from './crypto/zkpVerifier';

const ROUTE_TO_SECTION: Record<string, SectionId> = {
  '': 'case',
  '/': 'case',
  story: 'case',
  case: 'case',
  compare: 'compare',
  verify: 'compare',
  lab: 'forgery',
  forgery: 'forgery',
  evidence: 'bounty',
  bounty: 'bounty',
  releases: 'readme',
  download: 'readme',
  readme: 'readme',
};

const SECTION_TO_HASH: Record<SectionId, string> = {
  case: '#/story',
  compare: '#/compare',
  forgery: '#/lab',
  bounty: '#/evidence',
  readme: '#/releases',
};

function resolveInitialSection(): SectionId {
  if (typeof window === 'undefined') return 'case';
  const rawHash = window.location.hash.replace(/^#\/?/, '').split('?')[0].toLowerCase();
  if (rawHash && rawHash in ROUTE_TO_SECTION) {
    return ROUTE_TO_SECTION[rawHash];
  }
  const params = new URLSearchParams(window.location.search);
  const spaRoute = (params.get('route') || '').replace(/^\/+/, '').toLowerCase();
  if (spaRoute && spaRoute in ROUTE_TO_SECTION) {
    return ROUTE_TO_SECTION[spaRoute];
  }
  return 'case';
}

export default function App() {
  const [activeSection, setActiveSection] = useState<SectionId>(resolveInitialSection);
  const [compareSubView, setCompareSubView] = useState<'side-by-side' | 'deep-zkp'>('side-by-side');
  const [autoRunSignal, setAutoRunSignal] = useState(0);
  const [verifiedCount, setVerifiedCount] = useState<number | null>(null);
  const [loadedManifest, setLoadedManifest] = useState<RepoManifest | null>(null);
  const [loadedProofs, setLoadedProofs] = useState<ZkProofBundle[]>([]);

  useEffect(() => {
    const onHashChange = () => {
      const next = resolveInitialSection();
      setActiveSection(next);
    };
    window.addEventListener('hashchange', onHashChange);
    window.addEventListener('popstate', onHashChange);
    return () => {
      window.removeEventListener('hashchange', onHashChange);
      window.removeEventListener('popstate', onHashChange);
    };
  }, []);

  const updateUrlHash = (targetHash: string) => {
    if (typeof window === 'undefined' || window.location.hash === targetHash) return;
    if (window.location.protocol === 'file:') {
      window.location.hash = targetHash;
      return;
    }
    try {
      window.history.pushState(null, '', targetHash);
    } catch {
      window.location.hash = targetHash;
    }
  };

  const handleNavigate = (section: SectionId) => {
    setActiveSection(section);
    if (section === 'compare') {
      setCompareSubView('side-by-side');
    }
    updateUrlHash(SECTION_TO_HASH[section]);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleVerifyAllClick = () => {
    setActiveSection('compare');
    setCompareSubView('side-by-side');
    setAutoRunSignal((n) => n + 1);
    updateUrlHash(SECTION_TO_HASH.compare);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#F9F8F5] text-[#111317]">
      <TopBar
        activeSection={activeSection}
        onNavigate={handleNavigate}
        onVerifyAllClick={handleVerifyAllClick}
      />

      <main className="flex-1 w-full max-w-[1200px] mx-auto px-4 sm:px-6 py-8 sm:py-12">
        {activeSection === 'case' && (
          <CaseOverview
            onNavigate={handleNavigate}
            onVerifyAllClick={handleVerifyAllClick}
            verifiedCount={verifiedCount}
          />
        )}

        {activeSection === 'compare' && (
          <div className="space-y-8">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div
                role="tablist"
                aria-label="Comparison and ZKP verification views"
                className="inline-flex items-center gap-1 p-1 bg-[#F1EFEA] rounded-lg"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={compareSubView === 'side-by-side'}
                  onClick={() => setCompareSubView('side-by-side')}
                  className={`px-3.5 py-2 text-xs font-semibold rounded-md cursor-pointer transition-colors whitespace-nowrap ${
                    compareSubView === 'side-by-side'
                      ? 'bg-white text-[#111317] shadow-xs'
                      : 'text-[#5A606B] hover:text-[#111317]'
                  }`}
                >
                  1. Visual Side-by-Side Comparison
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={compareSubView === 'deep-zkp'}
                  onClick={() => setCompareSubView('deep-zkp')}
                  className={`px-3.5 py-2 text-xs font-semibold rounded-md cursor-pointer transition-colors whitespace-nowrap ${
                    compareSubView === 'deep-zkp'
                      ? 'bg-white text-[#111317] shadow-xs'
                      : 'text-[#5A606B] hover:text-[#111317]'
                  }`}
                >
                  2. Full Technical ZKP Inspector &amp; File Upload
                </button>
              </div>
              <span className="text-xs text-[#5A606B]">
                Every check runs live in your browser with real math
              </span>
            </div>

            {compareSubView === 'side-by-side' ? (
              <SideBySideComparison
                autoRunSignal={autoRunSignal}
                onVerificationComplete={(count, manifest, proofs) => {
                  setVerifiedCount(count);
                  setLoadedManifest(manifest);
                  setLoadedProofs(proofs);
                }}
                onOpenDeepZkp={() => {
                  setCompareSubView('deep-zkp');
                  setAutoRunSignal((n) => n + 1);
                  window.scrollTo({ top: 0, behavior: 'smooth' });
                }}
              />
            ) : (
              <ZkpVerifierSection
                autoRunSignal={autoRunSignal}
                onVerificationComplete={(count, manifest, proofs) => {
                  setVerifiedCount(count);
                  setLoadedManifest(manifest);
                  setLoadedProofs(proofs);
                }}
              />
            )}
          </div>
        )}

        {activeSection === 'bounty' && (
          <BountyAuditSection onVerifyAllClick={handleVerifyAllClick} />
        )}
        {activeSection === 'forgery' && <SeedForgeryLab />}
        {activeSection === 'readme' && (
          <ReadmeExportSection
            loadedManifest={loadedManifest}
            loadedProofs={loadedProofs}
          />
        )}
      </main>

      <footer className="border-t border-[#DFDCD4] bg-[#F1EFEA]/60 mt-16">
        <div className="max-w-[1200px] mx-auto px-4 sm:px-6 py-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 text-xs text-[#5A606B]">
          <div className="space-y-0.5">
            <div>
              PROOF-OF-NOTHING · Architect:{' '}
              <strong className="text-[#111317] font-mono">{ARCHITECT_HANDLE}</strong> · BTC:{' '}
              <code className="font-mono text-[#111317]">{ARCHITECT_BTC_ADDRESS}</code>
            </div>
            <div>
              Formatted for GitHub Pages static hosting on the <code className="font-mono">sha-256</code>{' '}
              repository with relative paths &amp; SPA fallback routing.
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-4">
            <a
              href="./SHA256SUMS"
              download="SHA256SUMS"
              className="font-mono font-semibold text-[#111317] hover:underline"
            >
              SHA256SUMS
            </a>
            <a
              href="./PROOF-OF-NOTHING-complete-package.zip"
              download="PROOF-OF-NOTHING-complete-package.zip"
              className="font-semibold text-[#1D4ED8] hover:underline"
            >
              Complete Package (.zip)
            </a>
            <a
              href="./evidence/ARCHIVAL_RECORD.md"
              download="ARCHIVAL_RECORD.md"
              className="hover:text-[#111317] hover:underline"
            >
              Archival Record
            </a>
            <a
              href="https://github.com/Cicada1033/PROOF-OF-NOTHING"
              target="_blank"
              rel="noreferrer"
              className="hover:text-[#111317] hover:underline"
            >
              GitHub Repository
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
