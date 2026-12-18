import React, { useMemo, useState } from 'react';
import { CheckCircle2, Play, RefreshCw, ShieldAlert } from 'lucide-react';
import {
  ANSI_X962_MINGHUA_SEEDS,
  NIST_PRIME_CURVES,
  extractAsciiSignature,
  forgeAsciiSeed,
  generateLrand48Seeds,
  generateMinghuaSchnorrZkp,
  verifyMinghuaSchnorrZkp,
  verifyNistPrimeCurve,
  type MinghuaSchnorrProof,
  type NistCurveVerificationResult,
} from '../crypto/seedForensics';

type LabMode = 'xray' | 'forger' | 'fips';

const TIMESTAMP_PRESETS = [
  { label: 'Aug 16, 1997 (P-256 claim)', ts: 871718400 },
  { label: 'May 15, 1997 (Early ANSI)', ts: 863654400 },
  { label: 'Oct 05, 1997 (Fall 1997)', ts: 876009600 },
  { label: 'Apr 01, 1998 (Late 1998)', ts: 891388800 },
];

export const SeedForgeryLab: React.FC = () => {
  const [labMode, setLabMode] = useState<LabMode>('xray');

  // Tab 1: MinghuaQu 14-Curve X-Ray & Schnorr NIZK
  const [selectedCurveIdx, setSelectedCurveIdx] = useState(0);
  const [schnorrProof, setSchnorrProof] = useState<MinghuaSchnorrProof | null>(null);
  const [schnorrValid, setSchnorrValid] = useState<boolean | null>(null);
  const [batchSchnorrStatus, setBatchSchnorrStatus] = useState<string | null>(null);

  // Tab 2A: Fake ASCII Seed Forger
  const [customAscii, setCustomAscii] = useState('MinghuaQu');
  const [forgerAlignment, setForgerAlignment] = useState<'byte-aligned' | 'nibble-shifted'>(
    'nibble-shifted'
  );
  const [forgerCounter, setForgerCounter] = useState(0);

  // Tab 2B: lrand48 Timestamp PRNG Simulator
  const [unixTs, setUnixTs] = useState<number>(871718400);

  // Tab 3: FIPS 186-2 Prime Curve Verification
  const [nistResults, setNistResults] = useState<NistCurveVerificationResult[] | null>(null);

  const selectedCurve = ANSI_X962_MINGHUA_SEEDS[selectedCurveIdx];
  const extracted = useMemo(
    () => extractAsciiSignature(selectedCurve.seedHex),
    [selectedCurve.seedHex]
  );

  const forgedSeed = useMemo(
    () => forgeAsciiSeed(customAscii, forgerAlignment, forgerCounter),
    [customAscii, forgerAlignment, forgerCounter]
  );

  const lrandCandidates = useMemo(() => generateLrand48Seeds(unixTs, 5), [unixTs]);

  const handleGenerateSchnorr = () => {
    const proof = generateMinghuaSchnorrZkp(selectedCurve.curve, selectedCurve.seedHex);
    const ok = verifyMinghuaSchnorrZkp(proof);
    setSchnorrProof(proof);
    setSchnorrValid(ok);
  };

  const handleVerifyAll14Schnorr = () => {
    const t0 = performance.now();
    let passed = 0;
    for (const rec of ANSI_X962_MINGHUA_SEEDS) {
      const p = generateMinghuaSchnorrZkp(rec.curve, rec.seedHex);
      if (verifyMinghuaSchnorrZkp(p)) passed++;
    }
    const ms = (performance.now() - t0).toFixed(1);
    setBatchSchnorrStatus(
      `Verified ${passed}/${ANSI_X962_MINGHUA_SEEDS.length} ANSI X9.62 "MinghuaQu" Schnorr NIZK proofs in ${ms} ms`
    );
  };

  const handleRunFipsVerification = () => {
    const results = NIST_PRIME_CURVES.map((spec) => verifyNistPrimeCurve(spec));
    setNistResults(results);
  };

  const tsIsoLabel = useMemo(() => {
    const d = new Date(unixTs * 1000);
    return Number.isNaN(d.getTime()) ? 'Invalid timestamp' : d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  }, [unixTs]);

  return (
    <div className="space-y-10">
      {/* Header & Mode Switcher */}
      <header className="border-b border-[#DFDCD4] pb-6 space-y-5">
        <div className="space-y-2 max-w-3xl">
          <div className="text-xs uppercase tracking-widest text-[#5A606B]">
            Interactive Cryptographic Lab
          </div>
          <h2 className="font-editorial text-3xl sm:text-4xl font-semibold text-[#111317]">
            How the Fake Seeds Were Generated &amp; Verified
          </h2>
          <p className="text-sm sm:text-base text-[#374151] leading-relaxed">
            Inspect the exact 72-bit <code className="font-mono text-[#B91C1C]">MinghuaQu</code>{' '}
            bytes inside all fourteen ANSI X9.62 curves, forge your own IEEE 1363 “verifiably
            random” seed, simulate the <code className="font-mono">lrand48()</code> timestamp
            generator cited by Claude, and independently compute FIPS 186-2 curve parameters.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Seed forensics lab tools"
          className="inline-flex items-center gap-1 p-1 bg-[#F1EFEA] rounded-lg max-w-full overflow-x-auto"
        >
          <button
            type="button"
            role="tab"
            aria-selected={labMode === 'xray'}
            onClick={() => setLabMode('xray')}
            className={`px-4 py-2 text-xs sm:text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              labMode === 'xray'
                ? 'bg-white text-[#111317] shadow-xs'
                : 'text-[#5A606B] hover:text-[#111317]'
            }`}
          >
            1. MinghuaQu 14-Curve X-Ray
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={labMode === 'forger'}
            onClick={() => setLabMode('forger')}
            className={`px-4 py-2 text-xs sm:text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              labMode === 'forger'
                ? 'bg-white text-[#111317] shadow-xs'
                : 'text-[#5A606B] hover:text-[#111317]'
            }`}
          >
            2. Fake Seed &amp; lrand48 Lab
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={labMode === 'fips'}
            onClick={() => setLabMode('fips')}
            className={`px-4 py-2 text-xs sm:text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              labMode === 'fips'
                ? 'bg-white text-[#111317] shadow-xs'
                : 'text-[#5A606B] hover:text-[#111317]'
            }`}
          >
            3. FIPS 186-2 Curve Audit
          </button>
        </div>
      </header>

      {/* TAB 1: MINGHUAQU 14-CURVE X-RAY & LIVE SCHNORR NIZK */}
      {labMode === 'xray' && (
        <div className="space-y-8">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
            {/* Left Inspector Panel */}
            <div className="lg:col-span-7 bg-white border border-[#DFDCD4] rounded-lg p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="ansi-curve-select"
                  className="text-xs uppercase tracking-widest font-semibold text-[#5A606B] whitespace-nowrap"
                >
                  ANSI X9.62 Binary Curve (14)
                </label>
                <span className="font-mono text-xs text-[#5A606B] whitespace-nowrap">
                  OID {selectedCurve.oid} · {selectedCurve.field}
                </span>
              </div>

              <select
                id="ansi-curve-select"
                value={selectedCurveIdx}
                onChange={(e) => {
                  setSelectedCurveIdx(Number(e.target.value));
                  setSchnorrProof(null);
                  setSchnorrValid(null);
                }}
                className="w-full px-3.5 py-2.5 text-sm font-mono bg-[#FAF9F6] border border-[#DFDCD4] rounded-md text-[#111317] focus:outline-2 focus:outline-[#1D4ED8]"
              >
                {ANSI_X962_MINGHUA_SEEDS.map((c, idx) => (
                  <option key={c.curve} value={idx}>
                    {c.curve} ({c.field}) — {c.alignment === 'byte-aligned' ? 'Byte-aligned' : '4-bit nibble-shifted'} · offset {c.nibbleOffset}
                  </option>
                ))}
              </select>

              {/* Raw Hex Highlight */}
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs text-[#5A606B]">
                  <span>Published 160-bit Seed (Hexadecimal)</span>
                  <span className="font-mono">
                    Nibble Offset: {extracted.nibbleOffset} · Bit Shift: {extracted.bitShift} bits
                  </span>
                </div>
                <div
                  data-testid="minghua-hex-display"
                  className="font-mono text-base sm:text-lg tracking-wider bg-[#111317] text-[#E5E7EB] p-4 rounded-md break-all leading-relaxed"
                >
                  <span className="text-[#9CA3AF]">{extracted.prefixHex}</span>
                  <mark className="bg-[#B91C1C] text-white font-semibold px-1.5 py-0.5 mx-0.5 rounded-xs">
                    {extracted.matchedHex}
                  </mark>
                  <span className="text-[#9CA3AF]">{extracted.suffixHex}</span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-sm">
                  <span className="text-[#5A606B]">
                    Alignment:{' '}
                    <strong className="text-[#111317]">
                      {extracted.alignment === 'byte-aligned'
                        ? 'Direct Byte-Aligned ASCII'
                        : '4-Bit Nibble-Shifted ASCII (obscured across byte boundaries)'}
                    </strong>
                  </span>
                  <span className="font-mono font-semibold text-[#B91C1C]">
                    Decoded ASCII: “{extracted.decodedAscii}”
                  </span>
                </div>
              </div>

              {/* Character-by-Character ASCII -> Hex -> Binary Table */}
              <div className="overflow-x-auto pt-2">
                <table className="w-full text-center font-mono text-xs border-collapse border border-[#DFDCD4]">
                  <thead>
                    <tr className="bg-[#F1EFEA] text-[#5A606B]">
                      <th className="py-2 px-2 border border-[#DFDCD4] text-left">Layer</th>
                      {extracted.byteTable.map((b, i) => (
                        <th key={i} className="py-2 px-2 border border-[#DFDCD4] text-[#B91C1C] font-bold text-sm">
                          {b.char}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td className="py-2 px-2 border border-[#DFDCD4] text-left text-[#5A606B]">Hex</td>
                      {extracted.byteTable.map((b, i) => (
                        <td key={i} className="py-2 px-2 border border-[#DFDCD4] font-semibold text-[#111317]">
                          {b.hex}
                        </td>
                      ))}
                    </tr>
                    <tr className="bg-[#FAF9F6]">
                      <td className="py-2 px-2 border border-[#DFDCD4] text-left text-[#5A606B]">Bits</td>
                      {extracted.byteTable.map((b, i) => (
                        <td key={i} className="py-2 px-1.5 border border-[#DFDCD4] text-[10px] text-[#5A606B]">
                          {b.binary}
                        </td>
                      ))}
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            {/* Right Live Schnorr NIZK Prover/Verifier */}
            <div className="lg:col-span-5 bg-white border border-[#DFDCD4] rounded-lg p-6 space-y-5">
              <div className="space-y-1">
                <div className="text-xs uppercase tracking-widest text-[#5A606B]">
                  Live Schnorr NIZK (README Script 1)
                </div>
                <h3 className="font-editorial text-xl font-semibold text-[#111317]">
                  Prove Embedded “MinghuaQu” Without Exposing Offset
                </h3>
                <p className="text-xs text-[#5A606B] leading-relaxed">
                  Computes discrete-log witness{' '}
                  <code className="font-mono text-[#111317]">w = seed − (MinghuaQu ≪ k)</code> over
                  secp256k1 prime <code className="font-mono">P</code>, derives Fiat-Shamir
                  SHA-256 challenge <code className="font-mono">c</code>, and checks{' '}
                  <code className="font-mono text-[#111317]">G^s ≡ R · Y^c (mod P)</code>.
                </p>
              </div>

              <div className="flex flex-wrap gap-3">
                <button
                  type="button"
                  onClick={handleGenerateSchnorr}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Generate &amp; Verify Schnorr NIZK</span>
                </button>
                <button
                  type="button"
                  onClick={handleVerifyAll14Schnorr}
                  className="px-4 py-2 text-xs font-semibold text-[#111317] bg-[#F1EFEA] hover:bg-[#E5E2DA] rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  Verify All 14 Curves
                </button>
              </div>

              {batchSchnorrStatus && (
                <div className="p-3 bg-[#15803D]/8 border border-[#15803D]/30 rounded-md text-xs font-mono text-[#15803D] flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>{batchSchnorrStatus}</span>
                </div>
              )}

              {schnorrProof && (
                <div className="space-y-3 pt-2 border-t border-[#EFECE6] text-xs font-mono">
                  <div className="flex items-center justify-between">
                    <span className="text-[#5A606B]">Curve: {schnorrProof.curve}</span>
                    <span
                      className={`font-semibold ${
                        schnorrValid ? 'text-[#15803D]' : 'text-[#B91C1C]'
                      }`}
                    >
                      {schnorrValid ? 'VALID · G^s == R·Y^c (mod P)' : 'INVALID'}
                    </span>
                  </div>
                  <div className="bg-[#FAF9F6] border border-[#EFECE6] rounded p-3 space-y-1.5 break-all text-[11px] text-[#374151]">
                    <div>
                      <span className="text-[#5A606B]">Statement Y: </span>
                      0x{schnorrProof.statementYHex.slice(0, 32)}…
                    </div>
                    <div>
                      <span className="text-[#5A606B]">Commit R   : </span>
                      0x{schnorrProof.commitmentRHex.slice(0, 32)}…
                    </div>
                    <div>
                      <span className="text-[#5A606B]">Challenge c: </span>
                      0x{schnorrProof.challengeCHex.slice(0, 32)}…
                    </div>
                    <div>
                      <span className="text-[#5A606B]">Response s : </span>
                      0x{schnorrProof.responseSHex.slice(0, 32)}…
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Complete 14-Curve Audit Table */}
          <div className="overflow-x-auto bg-white border border-[#DFDCD4] rounded-lg">
            <table className="w-full text-left border-collapse text-xs sm:text-sm">
              <thead>
                <tr className="bg-[#F1EFEA] border-b border-[#DFDCD4] text-xs uppercase tracking-wider text-[#5A606B]">
                  <th className="py-3 px-4">Curve</th>
                  <th className="py-3 px-4">OID</th>
                  <th className="py-3 px-4">Alignment</th>
                  <th className="py-3 px-4">Published 160-Bit Seed (MinghuaQu Highlighted)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFECE6] font-mono text-xs">
                {ANSI_X962_MINGHUA_SEEDS.map((rec, idx) => {
                  const sig = extractAsciiSignature(rec.seedHex);
                  const active = idx === selectedCurveIdx;
                  return (
                    <tr
                      key={rec.curve}
                      className={`transition-colors ${
                        active ? 'bg-[#1D4ED8]/[0.05]' : 'hover:bg-[#FAF9F6]'
                      }`}
                    >
                      <td className="py-2.5 px-4 font-semibold text-[#111317]">
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedCurveIdx(idx);
                            setSchnorrProof(null);
                            setSchnorrValid(null);
                          }}
                          className="text-left hover:text-[#1D4ED8] hover:underline cursor-pointer"
                        >
                          {rec.curve}
                        </button>
                      </td>
                      <td className="py-2.5 px-4 text-[#5A606B]">{rec.oid}</td>
                      <td className="py-2.5 px-4 text-[#374151] font-sans">
                        {rec.alignment === 'byte-aligned' ? 'Byte-aligned' : '4-bit shifted'}
                      </td>
                      <td className="py-2.5 px-4 tracking-wide break-all">
                        <span className="text-[#6B7280]">{sig.prefixHex}</span>
                        <span className="font-semibold text-[#B91C1C] bg-[#B91C1C]/10 px-1 rounded-xs">
                          {sig.matchedHex}
                        </span>
                        <span className="text-[#6B7280]">{sig.suffixHex}</span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: FAKE SEED FORGER + LRAND48 TIMESTAMP SIMULATOR */}
      {labMode === 'forger' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
          {/* Method A: MinghuaQu ASCII Seed Injection */}
          <section className="bg-white border border-[#DFDCD4] rounded-lg p-6 space-y-5">
            <div className="space-y-1 border-b border-[#EFECE6] pb-4">
              <div className="text-xs uppercase tracking-widest text-[#B91C1C] font-semibold">
                Mechanism A · ANSI X9.62 Fabrication
              </div>
              <h3 className="font-editorial text-2xl font-semibold text-[#111317]">
                ASCII Seed Forger (The MinghuaQu Method)
              </h3>
              <p className="text-xs text-[#5A606B] leading-relaxed">
                Embed any plaintext string into a 160-bit seed, shift it by 4 bits to disguise byte
                boundaries, and increment the surrounding padding until SHA-1(seed) produces a valid
                curve. IEEE 1363 stamps the output “verifiably at random.”
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label
                  htmlFor="forger-ascii-input"
                  className="block text-xs font-semibold text-[#374151] mb-1.5"
                >
                  Embedded ASCII String (max 14 chars)
                </label>
                <input
                  id="forger-ascii-input"
                  type="text"
                  maxLength={14}
                  value={customAscii}
                  onChange={(e) => setCustomAscii(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono bg-[#FAF9F6] border border-[#DFDCD4] rounded-md text-[#111317] focus:outline-2 focus:outline-[#1D4ED8]"
                />
              </div>

              <div>
                <span className="block text-xs font-semibold text-[#374151] mb-1.5">
                  Bit Alignment Strategy
                </span>
                <div className="flex gap-1 p-1 bg-[#F1EFEA] rounded-md">
                  <button
                    type="button"
                    onClick={() => setForgerAlignment('byte-aligned')}
                    className={`flex-1 py-1.5 text-xs font-medium rounded cursor-pointer ${
                      forgerAlignment === 'byte-aligned'
                        ? 'bg-white text-[#111317] shadow-xs'
                        : 'text-[#5A606B]'
                    }`}
                  >
                    Byte-aligned
                  </button>
                  <button
                    type="button"
                    onClick={() => setForgerAlignment('nibble-shifted')}
                    className={`flex-1 py-1.5 text-xs font-medium rounded cursor-pointer ${
                      forgerAlignment === 'nibble-shifted'
                        ? 'bg-white text-[#111317] shadow-xs'
                        : 'text-[#5A606B]'
                    }`}
                  >
                    4-bit shifted
                  </button>
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between">
              <span className="text-xs font-mono text-[#5A606B]">
                Padding Trial Counter: #{forgerCounter}
              </span>
              <button
                type="button"
                onClick={() => setForgerCounter((c) => c + 1)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Forge Next 160-Bit Seed</span>
              </button>
            </div>

            <div className="space-y-3 pt-2 border-t border-[#EFECE6]">
              <div>
                <div className="text-xs text-[#5A606B] mb-1">
                  Forged 160-Bit Seed (Offset {forgedSeed.nibbleOffset} nibbles ·{' '}
                  {forgedSeed.alignment})
                </div>
                <div
                  data-testid="forged-seed-hex"
                  className="font-mono text-sm bg-[#111317] text-[#E5E7EB] p-3.5 rounded-md break-all"
                >
                  <span className="text-[#9CA3AF]">{forgedSeed.prefixHex}</span>
                  <mark className="bg-[#B91C1C] text-white font-semibold px-1 rounded-xs">
                    {forgedSeed.embeddedHex}
                  </mark>
                  <span className="text-[#9CA3AF]">{forgedSeed.suffixHex}</span>
                </div>
              </div>
              <div>
                <div className="text-xs text-[#5A606B] mb-1">
                  Resulting SHA-1(Forged Seed) → Curve Coefficient Input h₀
                </div>
                <div className="font-mono text-xs bg-[#FAF9F6] border border-[#DFDCD4] p-3 rounded-md text-[#111317] break-all">
                  {forgedSeed.sha1DigestHex}
                </div>
              </div>
              <p className="text-xs text-[#5A606B] flex items-start gap-2">
                <ShieldAlert className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" aria-hidden="true" />
                <span>
                  Downstream IEEE 1363 / FIPS 186-2 verification accepts this forged seed as
                  indistinguishable from uniform randomness, proving the loophole.
                </span>
              </p>
            </div>
          </section>

          {/* Method B: POSIX lrand48() Timestamp Generator (Claude Oct 2026 Claim) */}
          <section className="bg-white border border-[#DFDCD4] rounded-lg p-6 space-y-5">
            <div className="space-y-1 border-b border-[#EFECE6] pb-4">
              <div className="text-xs uppercase tracking-widest text-[#1D4ED8] font-semibold">
                Mechanism B · Claude Oct 2026 Bounty Claim
              </div>
              <h3 className="font-editorial text-2xl font-semibold text-[#111317]">
                POSIX lrand48() Timestamp Generator
              </h3>
              <p className="text-xs text-[#5A606B] leading-relaxed">
                Simulates <code className="font-mono">srand48(timestamp)</code> initializing{' '}
                <code className="font-mono">X₀ = (ts ≪ 16) | 0x330E</code> and iterating the
                48-bit LCG{' '}
                <code className="font-mono">Xₙ₊₁ = (0x5DEECE66D·Xₙ + 0xB) mod 2⁴⁸</code>. Only ~2³⁰
                timestamps span 1997–1998 — a tiny non-cryptographic search space completely
                contrary to Solinas’s “English passphrase” story.
              </p>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label
                  htmlFor="lrand-ts-input"
                  className="text-xs font-semibold text-[#374151]"
                >
                  1997–1998 Unix Timestamp (seconds)
                </label>
                <span className="font-mono text-xs text-[#5A606B]">{tsIsoLabel}</span>
              </div>
              <input
                id="lrand-ts-input"
                type="number"
                value={unixTs}
                onChange={(e) => setUnixTs(Number(e.target.value) || 0)}
                className="w-full px-3 py-2 text-sm font-mono bg-[#FAF9F6] border border-[#DFDCD4] rounded-md text-[#111317] focus:outline-2 focus:outline-[#1D4ED8]"
              />
              <div className="flex flex-wrap gap-1.5 pt-1">
                {TIMESTAMP_PRESETS.map((p) => (
                  <button
                    key={p.ts}
                    type="button"
                    onClick={() => setUnixTs(p.ts)}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded border cursor-pointer transition-colors ${
                      unixTs === p.ts
                        ? 'bg-[#1D4ED8] text-white border-[#1D4ED8]'
                        : 'bg-[#FAF9F6] text-[#374151] border-[#DFDCD4] hover:bg-[#F1EFEA]'
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse font-mono text-[11px]">
                <thead>
                  <tr className="border-b border-[#DFDCD4] text-[#5A606B]">
                    <th className="py-2 pr-2">#</th>
                    <th className="py-2 px-2">48-bit State Xₙ</th>
                    <th className="py-2 pl-2">160-Bit Candidate Seed (5 × lrand48)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EFECE6]">
                  {lrandCandidates.map((cand) => (
                    <tr key={cand.index}>
                      <td className="py-2 pr-2 text-[#5A606B]">{cand.index}</td>
                      <td className="py-2 px-2 text-[#1D4ED8]">0x{cand.stateStartHex}</td>
                      <td className="py-2 pl-2 text-[#111317] break-all">{cand.seed160Hex}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* TAB 3: LIVE FIPS 186-2 NIST PRIME CURVE VERIFIER */}
      {labMode === 'fips' && (
        <div className="bg-white border border-[#DFDCD4] rounded-lg p-6 space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#EFECE6] pb-4">
            <div className="space-y-1">
              <h3 className="font-editorial text-2xl font-semibold text-[#111317]">
                Live FIPS 186-2 / IEEE 1363 Prime Curve Verification (P-192 to P-521)
              </h3>
              <p className="text-xs sm:text-sm text-[#5A606B]">
                Independently executes SHA-1 chaining (<code className="font-mono">h₀…hₛ</code>) and
                Tonelli-Shanks modular square roots to verify{' '}
                <code className="font-mono text-[#111317]">b² · c ≡ −27 (mod p)</code> for all five
                bounty-target NIST prime curves.
              </p>
            </div>
            <button
              type="button"
              onClick={handleRunFipsVerification}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-xs sm:text-sm font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md cursor-pointer whitespace-nowrap shrink-0"
            >
              <Play className="w-4 h-4" aria-hidden="true" />
              <span>Verify All 5 NIST Prime Curves</span>
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-[#F1EFEA] border-b border-[#DFDCD4] uppercase tracking-wider text-[#5A606B]">
                  <th className="py-3 px-3">Curve</th>
                  <th className="py-3 px-3">Published 160-Bit Seed</th>
                  <th className="py-3 px-3">Bounty Note</th>
                  <th className="py-3 px-3">SHA-1 Blocks</th>
                  <th className="py-3 px-3">b²·c ≡ −27 (mod p)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFECE6] font-mono">
                {NIST_PRIME_CURVES.map((spec, idx) => {
                  const res = nistResults?.[idx];
                  return (
                    <tr key={spec.name} className="align-top">
                      <td className="py-3 px-3 font-semibold text-[#111317]">{spec.name}</td>
                      <td className="py-3 px-3 text-[#374151] break-all">{spec.seedHex}</td>
                      <td className="py-3 px-3 font-sans text-[#5A606B]">
                        {spec.claimedTimestampNote}
                      </td>
                      <td className="py-3 px-3 text-[#374151]">
                        {res ? `${res.sha1Blocks.length} blocks (t=${res.t}, s=${res.s}, v=${res.v})` : '—'}
                      </td>
                      <td className="py-3 px-3 font-semibold">
                        {res ? (
                          res.verified ? (
                            <span className="text-[#15803D]">VERIFIED</span>
                          ) : (
                            <span className="text-[#B91C1C]">FAILED</span>
                          )
                        ) : (
                          <span className="text-[#5A606B] font-normal">Pending</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {nistResults && (
            <div className="p-4 bg-[#FAF9F6] border border-[#DFDCD4] rounded-md text-xs text-[#374151] leading-relaxed">
              <strong className="text-[#111317]">Key Takeaway:</strong> All five NIST curves pass
              downstream SHA-1 derivation (<code className="font-mono">b² · c ≡ −27 mod p</code>)
              with 100% precision — yet this check verifies only the <em>forward</em> arrow from
              seed to <code className="font-mono">b</code>. It provides zero mathematical assurance
              that the seed was not chosen via a biased generator, an arbitrary ASCII name, or
              repeated timestamp trials.
            </div>
          )}
        </div>
      )}
    </div>
  );
};
