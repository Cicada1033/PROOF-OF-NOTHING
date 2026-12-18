import React, { useState } from 'react';
import { ExternalLink } from 'lucide-react';
import {
  AUDIT_MATRIX,
  FORENSIC_TIMELINE,
  type TimelineEvent,
} from '../data/dossierContent';
import { EvidenceArchivePanel } from './EvidenceArchivePanel';

type FilterCategory = 'all' | TimelineEvent['category'];

const FILTER_OPTIONS: Array<{ id: FilterCategory; label: string }> = [
  { id: 'all', label: 'All Events' },
  { id: 'standards', label: 'Standards & Seeds' },
  { id: 'contradictions', label: 'Contradictions' },
  { id: 'bounty', label: 'Bounty & Claude Claim' },
  { id: 'zkp', label: 'PROOF-OF-NOTHING' },
];

interface BountyAuditSectionProps {
  onVerifyAllClick?: () => void;
}

export const BountyAuditSection: React.FC<BountyAuditSectionProps> = ({
  onVerifyAllClick,
}) => {
  const [filter, setFilter] = useState<FilterCategory>('all');

  const visibleEvents =
    filter === 'all'
      ? FORENSIC_TIMELINE
      : FORENSIC_TIMELINE.filter((ev) => ev.category === filter);

  return (
    <div className="space-y-14">
      {/* Header */}
      <header className="border-b border-[#DFDCD4] pb-6 space-y-3">
        <div className="text-xs uppercase tracking-widest text-[#5A606B] flex flex-wrap items-center gap-2">
          <span>Primary Source Investigation</span>
          <span aria-hidden="true">·</span>
          <span>words.filippo.io/seeds-bounty</span>
          <span aria-hidden="true">·</span>
          <span>saweis.net/posts/nist-curve-seed-origins.html</span>
        </div>
        <h2 className="font-editorial text-3xl sm:text-4xl font-semibold text-[#111317]">
          Dissecting Filippo’s Bounty, the saweis.net “False Proof,” &amp; Claude’s October 2026 Claim
        </h2>
        <p className="text-base text-[#374151] leading-relaxed max-w-3xl">
          How an open $12,288 / $36,864 SHA-1 preimage bounty — originally built on Jerry Solinas’s
          lost English-phrase story — was closed three years later by Anthropic’s Claude team
          (including <code className="font-mono text-sm">saweis.net</code> author Stephen A. Weis)
          via a completely different{' '}
          <code className="font-mono text-sm">lrand48()</code> timestamp mechanism while leaving the
          14 hand-crafted <code className="font-mono text-sm text-[#B91C1C]">MinghuaQu</code> seeds
          in ANSI X9.62 unaddressed.
        </p>
      </header>

      {/* Primary Source Cards (3-column structured prose without nested boxes) */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        <article className="bg-white border border-[#DFDCD4] rounded-lg p-6 space-y-3">
          <div className="flex items-center justify-between gap-2 text-xs text-[#5A606B]">
            <span className="font-mono font-semibold text-[#111317]">SOURCE 01</span>
            <a
              href="https://words.filippo.io/seeds-bounty/"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-[#1D4ED8] hover:underline"
            >
              <span>words.filippo.io</span>
              <ExternalLink className="w-3 h-3" aria-hidden="true" />
            </a>
          </div>
          <h3 className="font-editorial text-xl font-semibold text-[#111317]">
            Filippo Valsorda’s Seeds Bounty (Oct 2023)
          </h3>
          <p className="text-sm text-[#374151] leading-relaxed">
            Offered <strong>$12,288</strong> (tripled to <strong>$36,864</strong> for a 501(c)(3)
            charity) to recover pre-seeds for the five NIST prime curves (P-192, P-224, P-256,
            P-384, P-521). Explicitly framed as a <strong>SHA-1 passphrase-cracking challenge</strong>{' '}
            targeting Jerry Solinas’s rumored English sentences (e.g.{' '}
            <code className="font-mono text-xs">SHA1("Jerry deserves a raise.")</code>) with a
            counter under 2,400.
          </p>
          <div className="pt-3 border-t border-[#EFECE6] text-xs text-[#5A606B]">
            <strong className="text-[#B91C1C]">Critical Flaw:</strong> Explicitly excluded ANSI
            X9.62 binary-field curves (where <code className="font-mono">MinghuaQu</code> is
            plainly visible) and included an open clause accepting any origin discovery — creating
            the exact loophole later used to close the bounty via{' '}
            <code className="font-mono">lrand48()</code> instead of SHA-1 preimages.
          </div>
        </article>

        <article className="bg-white border border-[#DFDCD4] rounded-lg p-6 space-y-3">
          <div className="flex items-center justify-between gap-2 text-xs text-[#5A606B]">
            <span className="font-mono font-semibold text-[#111317]">SOURCE 02</span>
            <a
              href="https://saweis.net/posts/nist-curve-seed-origins.html"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-[#1D4ED8] hover:underline"
            >
              <span>saweis.net</span>
              <ExternalLink className="w-3 h-3" aria-hidden="true" />
            </a>
          </div>
          <h3 className="font-editorial text-xl font-semibold text-[#111317]">
            Stephen A. Weis’s “False Proof” Defense
          </h3>
          <p className="text-sm text-[#374151] leading-relaxed">
            Acknowledges that ANSI X9.62 embeds{' '}
            <code className="font-mono text-xs text-[#B91C1C]">4D696E676875615175</code>{' '}
            (<strong>MinghuaQu</strong>) across multiple binary-field seeds, yet concludes that
            co-mingling “perfectly valid joke seeds” with the NIST prime seeds makes manipulation{' '}
            <em>“less credible.”</em> Simultaneously reports that 2018 FOIA requests to NIST and NSA
            produced zero generation records.
          </p>
          <div className="pt-3 border-t border-[#EFECE6] text-xs text-[#5A606B]">
            <strong className="text-[#B91C1C]">Logical Inversion:</strong> Proving that a Certicom
            cryptographer hand-injected his own ASCII name into 14 standardized curve seeds does{' '}
            <em>not</em> prove random selection — it proves the IEEE 1363 seed pipeline had zero
            rigidity controls against arbitrary human input.
          </div>
        </article>

        <article className="bg-white border border-[#DFDCD4] rounded-lg p-6 space-y-3">
          <div className="flex items-center justify-between gap-2 text-xs text-[#5A606B]">
            <span className="font-mono font-semibold text-[#111317]">SOURCE 03</span>
            <span className="font-mono text-[#B91C1C]">OCT 15, 2026 CLAIM</span>
          </div>
          <h3 className="font-editorial text-xl font-semibold text-[#111317]">
            Claude’s lrand48() Bounty Claim &amp; Goalpost Shift
          </h3>
          <p className="text-sm text-[#374151] leading-relaxed">
            In October 2026, an Anthropic research team — including{' '}
            <strong>Stephen A. Weis</strong> himself alongside Nicholas Carlini — ran Claude and
            claimed Valsorda’s $36,864 charity bounty by asserting the five NIST prime seeds were
            generated by POSIX <code className="font-mono text-xs">lrand48()</code> seeded with
            1997–98 Unix timestamps, donating the prize to ISRG.
          </p>
          <div className="pt-3 border-t border-[#EFECE6] text-xs text-[#5A606B]">
            <strong className="text-[#B91C1C]">Exposed Contradiction:</strong> If the seeds came
            from <code className="font-mono">lrand48(timestamp)</code>, Jerry Solinas’s 2014 emails
            about lost English joke phrases were false — and using a 48-bit weak LCG over 32-bit
            timestamps still gives zero cryptographic proof against selective re-running, while
            leaving Minghua Qu’s 14 fabricated ANSI X9.62 seeds untouched.
          </div>
        </article>
      </section>

      {/* Mathematical Case for Cicada1033 Key Ownership + Full Live Archival Captures */}
      <EvidenceArchivePanel onVerifyAllClick={onVerifyAllClick} />

      {/* Side-by-Side Comparison Matrix */}
      <section className="space-y-4">
        <div>
          <h3 className="font-editorial text-2xl font-semibold text-[#111317]">
            Forensic Contradiction Matrix
          </h3>
          <p className="text-sm text-[#5A606B] mt-1">
            Direct comparison of claims across all four sources on origin premise, Minghua Qu
            injection, bounty mechanics, and mathematical verifiability.
          </p>
        </div>

        <div className="overflow-x-auto bg-white border border-[#DFDCD4] rounded-lg">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-[#DFDCD4] bg-[#F1EFEA] text-xs uppercase tracking-wider text-[#5A606B]">
                <th className="py-3.5 px-4 font-semibold w-40">Audit Dimension</th>
                <th className="py-3.5 px-4 font-semibold">Filippo’s Bounty (2023)</th>
                <th className="py-3.5 px-4 font-semibold">saweis.net Defense</th>
                <th className="py-3.5 px-4 font-semibold">Claude / Anthropic Claim (2026)</th>
                <th className="py-3.5 px-4 font-semibold text-[#111317]">
                  PROOF-OF-NOTHING Audit
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EFECE6]">
              {AUDIT_MATRIX.map((row) => (
                <tr key={row.dimension} className="align-top">
                  <th
                    scope="row"
                    className="py-4 px-4 font-semibold text-[#111317] bg-[#FAF9F6]"
                  >
                    {row.dimension}
                  </th>
                  <td className="py-4 px-4 text-[#374151] leading-relaxed">{row.filippoBounty}</td>
                  <td className="py-4 px-4 text-[#374151] leading-relaxed">{row.saweisDefense}</td>
                  <td className="py-4 px-4 text-[#374151] leading-relaxed">{row.claudeClaim}</td>
                  <td className="py-4 px-4 text-[#111317] font-medium leading-relaxed bg-[#15803D]/[0.03]">
                    {row.proofOfNothing}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Chronological Forensic Timeline with Interactive Filter Controls */}
      <section className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h3 className="font-editorial text-2xl font-semibold text-[#111317]">
              Chronology of Contradictions (1997 – 2026)
            </h3>
            <p className="text-sm text-[#5A606B] mt-0.5">
              Filter documented milestones across standards, shifting cover stories, and the bounty
              claim.
            </p>
          </div>

          <div
            role="group"
            aria-label="Filter timeline events"
            className="flex items-center gap-1 p-1 bg-[#F1EFEA] rounded-lg overflow-x-auto"
          >
            {FILTER_OPTIONS.map((opt) => {
              const active = filter === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setFilter(opt.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'bg-white text-[#111317] shadow-xs'
                      : 'text-[#5A606B] hover:text-[#111317]'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        <ol className="divide-y divide-[#DFDCD4] border-t border-b border-[#DFDCD4] bg-white rounded-lg overflow-hidden">
          {visibleEvents.map((ev) => (
            <li
              key={ev.id}
              className="p-5 sm:p-6 grid grid-cols-1 md:grid-cols-12 gap-4 items-start"
            >
              <div className="md:col-span-3 space-y-1">
                <div className="font-mono text-sm font-semibold text-[#111317] tabular-nums">
                  {ev.year}
                </div>
                <div className="text-xs text-[#5A606B]">{ev.dateLabel}</div>
                <div className="text-xs font-medium text-[#5A606B] pt-1">{ev.actor}</div>
              </div>
              <div className="md:col-span-9 space-y-2">
                <h4 className="font-editorial text-lg font-semibold text-[#111317]">{ev.title}</h4>
                <p className="text-sm text-[#374151] leading-relaxed">{ev.summary}</p>
                <p className="text-xs text-[#5A606B] pt-1">
                  <span className="font-semibold text-[#B91C1C]">Forensic finding:</span>{' '}
                  {ev.forensicNote}
                </p>
              </div>
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
};
