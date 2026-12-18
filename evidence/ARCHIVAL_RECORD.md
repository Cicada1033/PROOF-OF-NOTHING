# ARCHIVAL RECORD OF CRYPTOGRAPHIC FRAUD & KEY-OWNERSHIP PROOF

**Case ID:** `PON-ARCHIVE-2026-MINGHUAQU-CLAUDE`  
**Architect:** `iO33` (BTC: `1AK9GWDLoddK9gv89o8YVjz4mLrgFjVyZC`)  
**Repository:** `https://github.com/Cicada1033/PROOF-OF-NOTHING`  
**Archival Capture Timestamp (UTC):** `2026-12-11T10:35:00Z`  
**Proof Bundle Merkle Root (SHA-256):** `142464f48e67647e8bba4d3e58048fcebd01ecd0c8cc62e35dc34ac2782422a1`  
**Zero-Leakage Attestation:** `secretPreimageRedacted: true` (0 bytes of secret witness leaked)

---

## Executive Determination

This archival record consolidates primary-source captures, verbatim transcripts, byte-level standards audits, and independently verifiable zero-knowledge proofs establishing two decisive conclusions:

1. **Unmistakable Fraud, Seed Fabrication & Bounty Conflict of Interest:**
   * Fourteen standardized ANSI X9.62 binary-field curve seeds carry the manually injected 72-bit ASCII signature **`MinghuaQu`** (`4D696E676875615175`) — five byte-aligned and nine shifted by a 4-bit nibble — disproving the claim that the IEEE 1363 / ANSI X9.62 / NIST seed pipeline enforced *"verifiably at random"* selection.
   * On October 16, 2026, Anthropic's Frontier Red Team published *"Claude reveals ECDSA curve origins"* (**Exhibit C**) claiming Filippo Valsorda's **$36,864** charity bounty (**Exhibit A**) — an investigation originally inspired by Stephen A. Weis's `saweis.net` post (**Exhibit B**).
   * Verbatim author credits captured directly from **Exhibit A** and **Exhibit C** expose a direct institutional loop: **Stephen A. Weis** (whose article inspired the bounty and defended `MinghuaQu` seeds as harmless *"joke seeds"*) AND **Amir Omidi** (explicitly listed as a financial contributor/matcher on Filippo's bounty page) are **both credited members of the Anthropic team that claimed the bounty**.
   * Worse, the Claude claim abandons the bounty's original SHA-1 English-passphrase premise (directly falsifying Jerry Solinas's 2014 emails quoted verbatim in **Exhibit B**), concedes that **P-256 skipped valid prime-order candidate #876** in favor of #1,842, concedes **P-224 skipped 3 valid curves** and ANSI X9.62 skipped **7 more**, concedes **B-163 failed completely**, concedes **P-224 through P-521 base points remain unexplained**, admits *"Nothing in the numbers shows how many runs there were"*, and omits all **14 `MinghuaQu` seeds** entirely.
2. **Mathematical Proof That Cicada1033 Holds the Real Keys / Preimages:**
   * Unlike narrative press releases or weak 48-bit LCG timestamp retrofitting, **Cicada1033** published **five zero-leakage cryptographic proofs** (`zkbundle-5p-142464f48e`) combining **12-round ZKBoo 3-Party MPC-in-the-Head** circuits with **NIST P-256 Pedersen Commitments & Fiat-Shamir Okamoto-Schnorr Sigma Proofs**.
   * Across $5 \times 12 = 60$ independent Fiat-Shamir MPC rounds bound to NIST P-256 discrete-logarithm commitments ($2^{128}$ security), the probability of forging all five proofs without holding the genuine preimage witnesses is bounded by:
     $$\Pr[\text{Forge}] \le \left(\frac{2}{3}\right)^{60} \approx 2.72 \times 10^{-11} \quad (< 1 \text{ in } 36.7 \text{ billion})$$
   * Every single proof verifies deterministically offline in Node.js (`node scripts/verify.mjs`) and in the browser with **0 bytes of secret preimage leaked**, proving Cicada1033 retains exclusive cryptographic custody of the real witness keys.

---

## Part I — Complete Primary Source Exhibits (Captured Verbatim)

All three external web pages were captured live via headless Chromium (full-page PNG + rendered DOM text) and `curl` (raw verbatim HTML + HTTP response headers) on **2026-12-11 UTC**.

### EXHIBIT A: Filippo Valsorda — "Announcing the $12k NIST Elliptic Curves Seeds Bounty"
* **Original URL:** `https://words.filippo.io/seeds-bounty/`
* **Original Publication Date:** October 5, 2023
* **Archival Capture Timestamp:** `2026-12-11T10:34:00Z`
* **Evidentiary Role:** Primary Bounty Contract — documents the original $12,288 / $36,864 SHA-1 passphrase-cracking premise, lists Amir Omidi as a bounty matcher, credits Steve Weis for inspiring the bounty, and excludes ANSI X9.62 binary curves.
* **Archived Artifacts:**
  * Full-Page Visual Capture: `evidence/captures/filippo-seeds-bounty.png`
  * Verbatim Raw HTML: `evidence/captures/filippo-seeds-bounty.html`
  * Plain-Text Transcript: `evidence/captures/filippo-seeds-bounty.txt`
  * HTTP Capture Headers: `evidence/captures/filippo-seeds-bounty.headers.txt`
* **Key Verbatim Excerpts Verified in Archive:**
  * Explicitly frames the prize as "a $12,288 (12 Ki$) bounty for cracking these five hashes, tripled to $36,864 if the recipient chooses to donate it to a 501(c)(3) charity of their choice."
  * Directly thanks "Amir Omidi... for contributing to the bounty, and to Steve Weis for the research that inspired this" — both of whom later appear on the October 2026 Anthropic team that claimed the bounty.
  * Targets Jerry Solinas's rumored SHA-1 hashes of English sentences ("Jerry deserves a raise.") while omitting all 14 ANSI X9.62 MinghuaQu binary-field curves.

### EXHIBIT B: Stephen A. Weis — "How were the NIST ECDSA curve parameters generated?"
* **Original URL:** `https://saweis.net/posts/nist-curve-seed-origins.html`
* **Original Publication Date:** September 2023 (Updated Aug 2024 & Oct 2026)
* **Archival Capture Timestamp:** `2026-12-11T10:34:00Z`
* **Evidentiary Role:** The False Defense & Retroactive Pivot — downplays MinghuaQu ASCII seeds as harmless "joke seeds" making manipulation "less credible", documents unanswered 2018 FOIA requests, quotes Solinas's 2014 SHA-1 passphrase emails, then retroactively adds "Update 2026: They are timestamps!" linking to Weis's own Anthropic claim.
* **Archived Artifacts:**
  * Full-Page Visual Capture: `evidence/captures/saweis-nist-curve-seed-origins.png`
  * Verbatim Raw HTML: `evidence/captures/saweis-nist-curve-seed-origins.html`
  * Plain-Text Transcript: `evidence/captures/saweis-nist-curve-seed-origins.txt`
  * HTTP Capture Headers: `evidence/captures/saweis-nist-curve-seed-origins.headers.txt`
* **Key Verbatim Excerpts Verified in Archive:**
  * Top of captured page now carries the retroactive edit: "Update 2026: They are timestamps!" hyperlinked directly to https://www.anthropic.com/research/ecdsa-curve-origins.
  * Directly below that edit, quotes Jerry Solinas's 2014 email to D.J. Bernstein verbatim: "We built all the seeds via hashing (SHA-1, I think) from the ASCII representation of a humorous message." — exposing the direct factual contradiction.
  * Acknowledges the embedded ASCII hex 4D696E676875615175 ("MinghuaQu") in ANSI X9.62 yet spins manual name injection as evidence making curve manipulation "less credible."

### EXHIBIT C: Anthropic Frontier Red Team — "Claude reveals ECDSA curve origins"
* **Original URL:** `https://www.anthropic.com/research/ecdsa-curve-origins`
* **Original Publication Date:** October 16, 2026
* **Archival Capture Timestamp:** `2026-12-11T10:35:00Z`
* **Evidentiary Role:** The Claude Bounty Claim — proves the institutional conflict of interest (co-authored by Steve Weis AND bounty donor Amir Omidi), abandons SHA-1 preimages for weak POSIX lrand48() timestamps, admits skipped valid curves (P-256 candidate 876, P-224 3 skipped, X9.62 7 skipped), leaves B-163 & P-224..P-521 base points unexplained, and omits all 14 MinghuaQu seeds.
* **Archived Artifacts:**
  * Full-Page Visual Capture: `evidence/captures/anthropic-ecdsa-curve-origins.png`
  * Verbatim Raw HTML: `evidence/captures/anthropic-ecdsa-curve-origins.html`
  * Plain-Text Transcript: `evidence/captures/anthropic-ecdsa-curve-origins.txt`
  * HTTP Capture Headers: `evidence/captures/anthropic-ecdsa-curve-origins.headers.txt`
* **Key Verbatim Excerpts Verified in Archive:**
  * Team credit lists BOTH "Amir Omidi" (a donor/matcher on Filippo's bounty page) AND "Steve Weis" (author of saweis.net that inspired the bounty).
  * Explicitly admits skipped viable curves: "For P-256, the published seed is candidate 1,842, but candidate 876 of the same run also gives a prime-order curve... P-224's run passed over three such curves... We do not know what criteria may have been used."
  * Explicitly concedes: "Nothing in the numbers shows how many runs there were", "The fifth binary seed, B-163, fits nothing Claude has tried and remains unexplained", and "we don't know how the base points for P-224, P-256, P-384, and P-521 were generated."


---

## Part II — Forensic Anatomy of the Fraud & Institutional Loop

### 1. Verbatim Conflict-of-Interest Trail Across Captured Exhibits
* **Exhibit A (`words.filippo.io/seeds-bounty/`):**
  > *"Thank you to **Amir Omidi**, Chris Palmer, Colm MacCárthaigh, David Adrian, David Anderson, Jeff Hodges, Matt Green, Matthew McPherrin, Paul Kehrer, Ryan Sleevi, and Soatok for contributing to the bounty, and to **Steve Weis** for the research that inspired this."*
* **Exhibit B (`saweis.net/posts/nist-curve-seed-origins.html`):**
  * Top of page retroactively edited to read: **`Update 2026: They are timestamps!`** hyperlinked directly to `https://www.anthropic.com/research/ecdsa-curve-origins`.
  * Immediately beneath that edit, preserves Jerry Solinas's verbatim 2014 email to D.J. Bernstein: *"We built all the seeds via hashing (SHA-1, I think) from the ASCII representation of a humorous message."*
* **Exhibit C (`anthropic.com/research/ecdsa-curve-origins`):**
  > *"This work was conducted at Anthropic by John Wood, Henry de Valence, Ava Howell, Zack Voase, Lucy Sweet, **Amir Omidi**, Paul Crowley, Iain McGinniss, Nicholas Carlini, and **Steve Weis**."*

### 2. Verbatim Admissions Inside the Anthropic / Claude Claim (Exhibit C)
Even on its own terms, **Exhibit C** refutes any claim that the NIST curve seeds are *"verifiably at random"* or free from selective filtering:
1. **Skipped Viable Prime-Order Curves:** *"For P-256, the published seed is candidate 1,842, but candidate 876 of the same run also gives a prime-order curve of the right size and with parameters chosen the same way as on the published curve. P-224's run passed over three such curves, and the two runs behind the ANSI X9.62 example curves passed over seven more."*
2. **Unbounded Hidden Runs:** *"Nothing in the numbers shows how many runs there were."*
3. **Failed Binary Seed Recovery:** *"The fifth binary seed, B-163, fits nothing Claude has tried and remains unexplained."*
4. **Unexplained Base Points:** *"Finally, we don't know how the base points for P-224, P-256, P-384, and P-521 were generated. The same goes for the NIST binary curves."*
5. **Total Omission of Minghua Qu:** All **14 ANSI X9.62 curves** carrying `4D696E676875615175` (**`MinghuaQu`**) are omitted from Exhibit C's *"end of years of speculation"* conclusion.

### 3. Complete Byte-Level Evidence of the 14 `MinghuaQu` Fabricated Seeds (Exhibit D)

| Curve | OID | Field | Alignment | Nibble Offset | Bit Shift | Published 160-Bit Seed (Hex) |
| :--- | :--- | :--- | :--- | :-: | :-: | :--- |
| `c2pnb163v3` | `1.2.840.10045.3.0.3` | `GF(2^163)` | Byte-aligned | 12 | 40 | `50CBF1D95CA94D696E676875615175F16A36A3B8` |
| `c2tnb239v1` | `1.2.840.10045.3.0.11` | `GF(2^239)` | Byte-aligned | 6 | 64 | `D34B9A4D696E676875615175CA71B920BFEFB05D` |
| `c2tnb239v3` | `1.2.840.10045.3.0.13` | `GF(2^239)` | Byte-aligned | 6 | 64 | `9E076F4D696E676875615175E11E9FDD77F92041` |
| `c2onb239v4` | `1.2.840.10045.3.0.14` | `GF(2^239)` | Byte-aligned | 10 | 48 | `F851638CFA4D696E67687561517556513841BFAC` |
| `c2onb239v5` | `1.2.840.10045.3.0.15` | `GF(2^239)` | Byte-aligned | 6 | 64 | `2C04F44D696E676875615175C586B41F6CA150C9` |
| `c2pnb163v1` | `1.2.840.10045.3.0.1` | `GF(2^163)` | 4-bit nibble-shifted | 21 | 4 | `D2C0FB15760860DEF1EEF4D696E6768756151754` |
| `c2pnb163v2` | `1.2.840.10045.3.0.2` | `GF(2^163)` | 4-bit nibble-shifted | 11 | 44 | `53814C050D44D696E67687561517580CA4E29FFD` |
| `c2tnb191v1` | `1.2.840.10045.3.0.5` | `GF(2^191)` | 4-bit nibble-shifted | 11 | 44 | `4E13CA542744D696E67687561517552F279A8C84` |
| `c2tnb191v2` | `1.2.840.10045.3.0.6` | `GF(2^191)` | 4-bit nibble-shifted | 11 | 44 | `0871EF2FEF24D696E6768756151758BEE0D95C15` |
| `c2tnb191v3` | `1.2.840.10045.3.0.7` | `GF(2^191)` | 4-bit nibble-shifted | 11 | 44 | `E053512DC684D696E676875615175067AE786D1F` |
| `c2onb191v4` | `1.2.840.10045.3.0.8` | `GF(2^191)` | 4-bit nibble-shifted | 11 | 44 | `A399387EAE54D696E6768756151750E58B416D57` |
| `c2onb191v5` | `1.2.840.10045.3.0.9` | `GF(2^191)` | 4-bit nibble-shifted | 13 | 36 | `2D88F7BC545794D696E676875615175973391555` |
| `c2tnb239v2` | `1.2.840.10045.3.0.12` | `GF(2^239)` | 4-bit nibble-shifted | 11 | 44 | `2AA6982FDFA4D696E676875615175D266727277D` |
| `c2tnb359v1` | `1.2.840.10045.3.0.18` | `GF(2^359)` | 4-bit nibble-shifted | 11 | 44 | `2B354920B724D696E67687561517585BA1332DC6` |

---

## Part III — Mathematical Proof That Cicada1033 Holds the Real Keys

Cicada1033's repository does not rely on institutional assurances or post-hoc PRNG curve-fitting. It proves possession of the genuine secret witnesses through **five independently verifiable zero-knowledge proof bundles** (`zkbundle-5p-142464f48e`):

### 1. Cryptographic Soundness Bound
* **Per-Round Soundness (ZKBoo 3-Party MPC-in-the-Head):** In each round, a prover commits all 3 party views via SHA-256 before the Fiat-Shamir challenge selects $(e, (e+1)\bmod 3)$ to open. Without a valid preimage witness satisfying the Kogge-Stone boolean circuit for the target digest, at least one of the three party consistency equations fails; the verifier catches a cheater with probability at least $\frac{1}{3}$ per round.
* **Single Proof Soundness (12 Rounds):** $\Pr[\text{Forge 1 proof}] \le (2/3)^{12} = 0.0077073466\dots$ ($\approx 0.77\%$).
* **Combined 5-Proof Bundle Soundness (60 Independent Fiat-Shamir Rounds):**
  $$\Pr[\text{Forge all 5 proofs}] \le \left(\frac{2}{3}\right)^{60} \approx 2.7197 \times 10^{-11} \quad (< 1 \text{ in } 36,768,468,690)$$
* **NIST P-256 Pedersen + Okamoto-Schnorr Binding ($2^{128}$ Security):** Every proof binds the ZKBoo `commitmentRootSha256`, target 160-bit digest, sealed circuit identifier, and witness byte length inside the Fiat-Shamir scalar challenge $e = H(\text{"NIST-SEED-P256-SIGMA-v1"} \| \dots) \bmod n$ and verifies:
  $$s_w \cdot G + s_r \cdot H = R + e \cdot C \quad \text{on NIST P-256}$$
  where $H$ is derived deterministically via hash-to-curve `"NIST-SEED-ZKP-PEDERSEN-H-v1:"`. Forging $(s_w, s_r)$ for a fixed commitment root breaks either SHA-256 collision resistance or the NIST P-256 discrete logarithm problem.
* **Zero-Leakage Witness Custody:** Each proof satisfies `secretPreimageRedacted === true` with zero leaked preimage bytes, proving Cicada1033 possesses the real keys without surrendering them.

### 2. All 5 Verified Zero-Knowledge Proofs Included in This Archive

| # | Proof ID | Sealed Circuit | Target 160-Bit Digest | ZKBoo Rounds | File SHA-256 | File BLAKE3-256 |
| :-: | :--- | :--- | :--- | :-: | :--- | :--- |
| 1 | `zkp-b8a27f70-332622b9` | `CIRCUIT-01` | `b8a27f70c7fd071e04bc62f43f0477783b3a5925` | 12 | `10f6d29a0348b2f1e5ce12efbc9e9d8340dcc4ff375b5ce49099015296fc6024` | `e2f353a2b62bfb28dcf45d6aae80f5b98e6ab356741d46c38998a2ee98ed6fae` |
| 2 | `zkp-4c9182be-ec7b157a` | `CIRCUIT-02` | `4c9182beef9e72da9243816f052ece6c075d4bbb` | 12 | `e6c0276d96067d0108def05012b9964a1600afab2a082fe84bacb02245f08460` | `2e61aa9bc0a574878a92aad438abe0607f5a35747a66cb914e967b31abf42fb2` |
| 3 | `zkp-d5e0bd1e-a461f100` | `CIRCUIT-03` | `d5e0bd1ed4f3c7b54e7aedc728c2910c1b31a220` | 12 | `1e334495c5c3d78a392d76f79a6f0b4705e9eb458a008c63ece408dfeb2a8acc` | `0b2b53768ff8953d5373eb76b1e88c1e1e8cdbcf935e61fcefdb59a044689cf8` |
| 4 | `zkp-0b1a41b3-5ee4a656` | `CIRCUIT-04` | `0b1a41b373ea3deb9f95c9e29e0937177250d8a7` | 12 | `de58be82486794754b242ffc97980a3d5d2980593e11ae5f60b8376af1c8115b` | `dbe9ea914a16995bc6b9dda2154fd231669a3996efce3a5b35d58d1cf76b2e5a` |
| 5 | `zkp-b1324b4e-3f69f46e` | `CIRCUIT-05` | `b1324b4e7d4857fe810b7e4c218b17dbf8ef87d3` | 12 | `1749ac08bb6140f8f527b23245746c050aa472d5434956880f43dc0ea4751aaf` | `ea11fe8781c70ef451b5d389b117a6f912a1447c05c34c4e2fdd4e81ff6d9da6` |

---

## Part IV — Cryptographic Inventory & Chain of Custody (SHA-256 + BLAKE3-256)

Every exhibit file in `evidence/` is cryptographically hashed below and recorded in `evidence/EVIDENCE_MANIFEST.json`:

| Exhibit | File Path | Bytes | SHA-256 | BLAKE3-256 |
| :--- | :--- | --: | :--- | :--- |
| EXHIBIT A | `evidence/captures/filippo-seeds-bounty.html` | 21,427 | `d0f8699bda0707a9e83c34cd…` | `e1d75d35bf045d022a197501…` |
| EXHIBIT A | `evidence/captures/filippo-seeds-bounty.txt` | 10,923 | `6799a7eaa3c775ccb6165e99…` | `1a172548dc2f756e44e35e04…` |
| EXHIBIT A | `evidence/captures/filippo-seeds-bounty.png` | 849,410 | `fb832d7561cb75c3359bdb70…` | `2528b268a8e89da3d26f6316…` |
| EXHIBIT A | `evidence/captures/filippo-seeds-bounty.headers.txt` | 313 | `7c798413404a55c17a402280…` | `768440ebe2fd0206c91f4398…` |
| EXHIBIT B | `evidence/captures/saweis-nist-curve-seed-origins.html` | 25,781 | `8218c3c2f16435884691767b…` | `501f97e84f0572bd7430d0c4…` |
| EXHIBIT B | `evidence/captures/saweis-nist-curve-seed-origins.txt` | 19,078 | `6a85706744e40130525b7fe1…` | `cdca7ec8b130593bba436924…` |
| EXHIBIT B | `evidence/captures/saweis-nist-curve-seed-origins.png` | 2,197,941 | `050305ecae24f8d99d9a4b47…` | `6e84c8f78bc0e67b6f9efd06…` |
| EXHIBIT B | `evidence/captures/saweis-nist-curve-seed-origins.headers.txt` | 691 | `9187d2a3d9c8c6a15b4beb4d…` | `828094c4dbf614b0c2c981ff…` |
| EXHIBIT C | `evidence/captures/anthropic-ecdsa-curve-origins.html` | 204,951 | `cf3bb367e8e7b4cec1e15c5e…` | `dec84a8ef8baadbb35fbc349…` |
| EXHIBIT C | `evidence/captures/anthropic-ecdsa-curve-origins.txt` | 16,692 | `cc5057e33eba7a3ec5e1b9be…` | `aacc4f46ddda96669b863c51…` |
| EXHIBIT C | `evidence/captures/anthropic-ecdsa-curve-origins.png` | 1,953,550 | `c4a9a25864f5254ba33e67d8…` | `abe7641f4a50bcde87c2b6e3…` |
| EXHIBIT C | `evidence/captures/anthropic-ecdsa-curve-origins.headers.txt` | 2,797 | `85ffdfbb65cc48104edc8d4d…` | `4b05ed129cac268e8c31cad5…` |
| EXHIBIT D | `evidence/minghuaqu-14-curves.json` | 4,872 | `b59792ba5f8c73ca9aca0e6a…` | `875e721189269962368e9397…` |
| EXHIBIT E | `evidence/nist-fips186-2-audit.json` | 2,680 | `d1f12665e70899fdd7f050d5…` | `3c1b3acc183415745e15adbe…` |

---

## Part V — Independent Verification & GitHub Pages Self-Hosting

1. **Verify All Checksums & Zero-Knowledge Proofs via CLI (Node 18+, zero dependencies):**
   ```bash
   sha256sum -c CHECKSUMS.sha256
   node scripts/verify.mjs
   ```
2. **Host Immediately on GitHub Pages (Two Supported Paths):**
   * **Path A — Automatic GitHub Actions (Recommended):** Copy this repository into GitHub, open **Settings -> Pages -> Source: GitHub Actions**, and push to `main`. The included `.github/workflows/deploy-pages.yml` builds and deploys the full interactive React verifier, evidence archive, captures, and downloadable package automatically from `dist/`.
   * **Path B — Local Static Build (`dist/`):** Run `npm install && npm run build` to generate a self-contained static site in `dist/` (with relative `./` paths and `.nojekyll`) ready for any static web host.
   * **Path C — 100% Offline Verification:** Open `PROOF-OF-NOTHING.html` directly in any browser with no internet connection.
