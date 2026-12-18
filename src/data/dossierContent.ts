export interface TimelineEvent {
  id: string;
  year: string;
  dateLabel: string;
  category: 'standards' | 'contradictions' | 'bounty' | 'zkp';
  title: string;
  actor: string;
  summary: string;
  forensicNote: string;
}

export interface ComparisonRow {
  dimension: string;
  filippoBounty: string;
  saweisDefense: string;
  claudeClaim: string;
  proofOfNothing: string;
}

export const FORENSIC_TIMELINE: TimelineEvent[] = [
  {
    id: 't-1997',
    year: '1997–1998',
    dateLabel: 'Fall 1997 – Sep 1998',
    category: 'standards',
    title: 'ANSI X9.62 Draft & Minghua Qu Binary-Field Seeds',
    actor: 'Jerome A. Solinas (NSA) · Minghua Qu (Certicom) · Alfred Menezes',
    summary:
      'NSA representative Jerry Solinas delivers unexplained 160-bit prime-field seeds to ANSI X9.62 primary author Alfred Menezes. Simultaneously, 14 binary-field (GF(2^m)) curve seeds in the same ANSI X9.62 specification embed the raw 72-bit ASCII string "MinghuaQu" (4D696E676875615175) — 5 byte-aligned and 9 shifted by a 4-bit nibble.',
    forensicNote:
      'Zero generation logs or pre-images are published. IEEE 1363 Section A.12.4 explicitly permits any "arbitrary" bit string as seed input.',
  },
  {
    id: 't-2000',
    year: '2000',
    dateLabel: 'January 2000',
    category: 'standards',
    title: 'NIST FIPS 186-2 Standardizes P-192 Through P-521',
    actor: 'NIST · NSA',
    summary:
      'FIPS 186-2 adopts P-192 (prime192v1) and P-256 (prime256v1) from ANSI X9.62 alongside P-224, P-384, and P-521. Downstream SHA-1 derivation from seed to curve coefficient b is published, while seed provenance remains opaque.',
    forensicNote:
      'Publishing seed -> SHA-1(seed) -> b proves only forward derivation, not how the seed itself was selected.',
  },
  {
    id: 't-2007',
    year: '2007',
    dateLabel: 'January 2007',
    category: 'contradictions',
    title: 'RFC 4753 Claims Curves Were "Chosen Verifiably at Random"',
    actor: 'Jerome A. Solinas (NSA)',
    summary:
      'In RFC 4753, Solinas certifies that the elliptic curve groups were "chosen verifiably at random using SHA-1 as specified in IEEE-1363 from the seed" — language that implies nothing-up-my-sleeve rigidity despite arbitrary seed selection.',
    forensicNote:
      'Directly contradicted by the co-mingled ANSI X9.62 MinghuaQu ASCII seeds and the absence of any verifiable pre-seed.',
  },
  {
    id: 't-2014',
    year: '2014–2015',
    dateLabel: '2014 – 2015',
    category: 'contradictions',
    title: 'The "Forgotten Humorous English Passphrase" Cover Story',
    actor: 'Jerome A. Solinas · Daniel J. Bernstein',
    summary:
      'Pressed by D.J. Bernstein, Solinas claims the seeds were SHA-1 hashes of an ASCII joke written by colleague Bob Reiter ("Give Bob and Jerry a raise" or "Bob and Jerry rule") with a counter, supposedly lost on "a hard drive near the Ark of the Covenant."',
    forensicNote:
      'Establishes a decade-long folklore premise that the five 160-bit seeds are SHA-1 digests of lost English sentences.',
  },
  {
    id: 't-2018',
    year: '2018',
    dateLabel: '2018',
    category: 'contradictions',
    title: 'FOIA Requests to NIST & NSA Yield Zero Records',
    actor: 'Stephen A. Weis (saweis.net)',
    summary:
      'Freedom of Information Act filings to NIST and the NSA produce zero generation documentation from NIST and non-response from the NSA.',
    forensicNote:
      'Despite zero official provenance records, later commentary treats institutional silence as benign.',
  },
  {
    id: 't-2023-we',
    year: '2023',
    dateLabel: 'September 2023',
    category: 'contradictions',
    title: 'saweis.net Publishes "How Were the NIST ECDSA Curve Parameters Generated?"',
    actor: 'Stephen A. Weis',
    summary:
      'Weis documents the 14 MinghuaQu (4D696E676875615175) binary-field seeds in ANSI X9.62 yet argues that co-mingled "joke seeds" make intentional manipulation "less credible" — deflecting the collapse of the "verifiably at random" standard.',
    forensicNote:
      'Conflates proving that ASCII names exist inside ANSI seeds with proving benign generation of the prime-field seeds.',
  },
  {
    id: 't-2023-fil',
    year: '2023',
    dateLabel: 'October 5, 2023',
    category: 'bounty',
    title: 'Filippo Valsorda Launches the $12,288 / $36,864 Seeds Bounty',
    actor: 'Filippo Valsorda & Matchers',
    summary:
      'Inspired directly by saweis.net, Valsorda offers $12,288 ($36,864 to a 501(c)(3) charity) for cracking the pre-seeds of the five NIST prime curves — framed explicitly as a SHA-1 password-cracking challenge against Solinas’s rumored English phrases.',
    forensicNote:
      'Half ($6,144) for at least one pre-seed; full bounty for all five NIST prime-order curve pre-seeds (P-192 to P-521).',
  },
  {
    id: 't-2026-oct',
    year: '2026',
    dateLabel: 'October 15, 2026',
    category: 'bounty',
    title: 'Anthropic / Claude Claims the Bounty via lrand48() Timestamps',
    actor: 'Anthropic Team (incl. Stephen A. Weis & Nicholas Carlini) using Claude',
    summary:
      'An Anthropic team including saweis.net author Stephen A. Weis uses Claude to claim Valsorda’s bounty, asserting the seeds were never SHA-1 hashes of English sentences at all — instead claiming POSIX lrand48() seeded with 1997–1998 Unix timestamps, donating $36,864 to ISRG.',
    forensicNote:
      'Directly falsifies Solinas’s 2014 emails, shifts the bounty target from SHA-1 preimages to a weak 48-bit LCG, and involves the author of saweis.net on the claiming team itself.',
  },
  {
    id: 't-2026-dec',
    year: '2026',
    dateLabel: 'December 2026',
    category: 'zkp',
    title: 'PROOF-OF-NOTHING Publishes 5 Verifiable ZKBoo + P-256 Sigma Proofs',
    actor: 'Cicada1033 / PROOF-OF-NOTHING',
    summary:
      'Releases five zero-leakage non-interactive proofs (ZKBoo 3-Party MPC-in-the-Head 12-round circuits + NIST P-256 Pedersen & Okamoto-Schnorr Sigma proofs) across five sealed verification circuits alongside a byte-level audit of all 14 MinghuaQu seeds.',
    forensicNote:
      'Merkle Root: 142464f48e67647e8bba4d3e58048fcebd01ecd0c8cc62e35dc34ac2782422a1. Independently verifiable offline in browser and Node.js.',
  },
];

export const AUDIT_MATRIX: ComparisonRow[] = [
  {
    dimension: 'Core Origin Premise',
    filippoBounty:
      'Assumed 5 NIST prime seeds are SHA-1 hashes of lost English sentences with a counter (e.g., SHA1("Jerry deserves a raise.")).',
    saweisDefense:
      'Cited second-hand Solinas anecdotes (2014/2024) while labeling the 14 MinghuaQu ANSI X9.62 seeds harmless "joke seeds."',
    claudeClaim:
      'Abandoned SHA-1 English phrases entirely; claimed POSIX lrand48()/drand48() seeded by 1997–98 Unix timestamps.',
    proofOfNothing:
      'Proves all three narratives fail "verifiably at random" rigidity: arbitrary IEEE 1363 inputs accept raw ASCII ("MinghuaQu"), weak LCGs, or arbitrary pre-selected seeds identically.',
  },
  {
    dimension: 'Role of Minghua Qu ("MinghuaQu")',
    filippoBounty:
      'Explicitly excluded binary-field ANSI X9.62 seeds from bounty eligibility despite sharing the exact same 1998 standard.',
    saweisDefense:
      'Noticed 4D696E676875615175 in 8+ seeds, yet argued co-mingling MinghuaQu seeds makes intentional seed manipulation "less credible."',
    claudeClaim:
      'Focused exclusively on the 5 prime-field curves to close the $36,864 charity payout; left the 14 hand-crafted MinghuaQu seeds unaddressed.',
    proofOfNothing:
      'Extracts 4D696E676875615175 across all 14 binary curves (5 byte-aligned, 9 nibble-shifted by 4 bits) and proves each with live Schnorr NIZKs.',
  },
  {
    dimension: 'Bounty Goalpost & Conflict Audit',
    filippoBounty:
      'Framed as a SHA-1 preimage challenge ("cracking these five hashes"); left open "we don’t actually care how you find the seeds."',
    saweisDefense:
      'Authored the foundational post that inspired Filippo’s bounty and framed the community consensus around Solinas’s lost phrases.',
    claudeClaim:
      'Stephen A. Weis (author of saweis.net) joined Anthropic’s Claude team to claim the very bounty inspired by his own article — closing the inquiry by replacing the lost-phrase story with lrand48().',
    proofOfNothing:
      'Documents the institutional loop: the same author who downplayed MinghuaQu seeds later co-claimed the bounty using Claude on a shifted non-SHA-1 premise, declaring NIST curves "rehabilitated."',
  },
  {
    dimension: 'Cryptographic Verifiability',
    filippoBounty:
      'Verifiable only if a pre-seed hashes under SHA-1 directly to the published 160-bit seed.',
    saweisDefense:
      'Narrative compilation of emails, Usenet threads, and unanswered 2018 FOIA requests — zero cryptographic proof of origin.',
    claudeClaim:
      'Demonstrates lrand48() can reproduce byte streams from ~2^30 timestamps, proving weak PRNG entropy rather than cryptographic NUMS rigidity.',
    proofOfNothing:
      'Ships 5 self-contained, zero-leakage ZKBoo 3-Party MPC (12-round) + NIST P-256 Pedersen Sigma proofs with SHA-256/BLAKE3 checksums and Merkle root verification.',
  },
];

export const FOUR_PILLARS = [
  {
    index: '01',
    title: 'The IEEE 1363 Arbitrary-Seed Loophole',
    subtitle: 'Why "Verifiably at Random" Proves Nothing',
    body: 'IEEE 1363 Section A.12.4 instructs implementers to choose an "arbitrary bit string seed" and compute SHA-1(seed) to derive curve parameter b. Because no rigid Nothing-Up-My-Sleeve (NUMS) input is mandated, downstream SHA-1 verification proves only that b came from seed — never that seed was chosen uniformly at random. Hand-crafted ASCII names, low-entropy LCG timestamps, and secretly cherry-picked candidates all pass the exact same check.',
  },
  {
    index: '02',
    title: 'Fourteen Hand-Crafted "MinghuaQu" Seeds in ANSI X9.62',
    subtitle: 'Empirical Proof of Non-Random Seed Injection',
    body: 'Across ANSI X9.62 (1998), fourteen standardized binary-field curves (c2pnb163v1–v3, c2tnb191v1–v3, c2onb191v4–v5, c2tnb239v1–v3, c2onb239v4–v5, c2tnb359v1) contain the exact 72-bit ASCII string "MinghuaQu" (4D696E676875615175) — five byte-aligned and nine shifted by 4 bits. The probability of a single 72-bit human name appearing by chance in one random 160-bit seed is under 1 in 2^66; appearing across 14 standardized curves is mathematical proof of manual seed fabrication.',
  },
  {
    index: '03',
    title: 'How Claude & saweis.net Shifted the Bounty Goalposts',
    subtitle: 'From Lost English SHA-1 Preimages to lrand48() Timestamps',
    body: 'Filippo Valsorda’s October 2023 bounty was explicitly triggered by Stephen A. Weis’s saweis.net post to crack SHA-1 preimages of Jerry Solinas’s rumored English phrases. Three years later, in October 2026, an Anthropic team including Weis himself used Claude to claim the $36,864 charity bounty by abandoning SHA-1 English phrases altogether in favor of POSIX lrand48() seeded with 1997–98 timestamps — contradicting Solinas’s 2014 emails, closing the bounty, and declaring NIST curves "rehabilitated" while sidestepping the MinghuaQu fabrication.',
  },
  {
    index: '04',
    title: 'Zero-Knowledge Cryptographic Verification (5 Real Proofs)',
    subtitle: 'ZKBoo 3-Party MPC-in-the-Head + NIST P-256 Pedersen Sigma',
    body: 'Rather than relying on institutional press releases or unverifiable anecdotes, PROOF-OF-NOTHING publishes five zero-leakage proofs combining 12-round ZKBoo 3-Party MPC boolean circuits with NIST P-256 Pedersen commitments and Fiat-Shamir Okamoto-Schnorr Sigma proofs. Every check — SHA-256, BLAKE3-256, P-256 group equations, MPC tape reconstruction, and Merkle root — runs live right in your browser.',
  },
];
