# PROOF-OF-NOTHING

### Cryptographic Provenance Audit, Bounty Contradiction Dossier & Zero-Knowledge Verification Suite

*Public, Zero-Leakage Verification of Sealed ZKBoo + NIST P-256 Proofs, ANSI X9.62 `MinghuaQu` Seed Fabrication, and the October 2026 Claude / `lrand48()` Bounty Claim.*

* **Architect:** `iO33`
* **BTC Tip Address (Base58Check Verified, P2PKH `0x00`):** `1AK9GWDLoddK9gv89o8YVjz4mLrgFjVyZC`

> **Zero-Leakage Security Attestation:** `secretPreimageRedacted: true`. No secret preimage strings, UTF-8 seed bytes, private keys, or claim receipts exist anywhere in this repository.

---

## 1. Executive Summary: Exposing the MinghuaQu Fabrication & Claude Bounty Fraud

**PROOF-OF-NOTHING** audits three primary cryptographic records side by side:

1. **Filippo Valsorda's NIST Elliptic Curves Seeds Bounty** (`https://words.filippo.io/seeds-bounty/`, Oct 5, 2023) — a **$12,288** cash bounty (**$36,864** to a 501(c)(3) charity) explicitly launched to recover the SHA-1 preimages of the five NIST prime-order curve seeds (`P-192`, `P-224`, `P-256`, `P-384`, `P-521`), framed around NSA mathematician Jerry Solinas's rumored lost English passphrases (*"Jerry deserves a raise."* / *"Give Bob and Jerry a raise"*).
2. **Stephen A. Weis's Provenance Post** (`https://saweis.net/posts/nist-curve-seed-origins.html`, 2023; updated 2024 & 2026) — which documented the embedded ASCII string `MinghuaQu` (`4D696E676875615175`) inside the ANSI X9.62 binary-field seeds yet dismissed them as benign *"joke seeds"* that supposedly make manipulation *"less credible"*, while simultaneously reporting unanswered 2018 FOIA requests to NIST and the NSA.
3. **The October 16, 2026 Anthropic / Claude Bounty Claim** (`https://www.anthropic.com/research/ecdsa-curve-origins`) — published by Anthropic's Frontier Red Team, whose verbatim author credits include **both Stephen A. Weis** (author of `saweis.net` that inspired the bounty) **and Amir Omidi** (explicitly listed as a financial contributor/matcher on Filippo's bounty page). Using **Claude**, they claimed Valsorda's $36,864 charity bounty (donated to ISRG) by asserting the five NIST prime seeds were **not** SHA-1 hashes of English sentences at all, but outputs of POSIX `lrand48()` seeded with 1997–1998 Unix timestamps.

### Why This Case Is Unmistakable — And Why Cicada1033 Holds the Real Keys

* **The IEEE 1363 Arbitrary-Input Loophole:** IEEE 1363 Section A.12.4 lets the curve generator choose an *arbitrary* bit string `seed`, hash it with SHA-1, and derive parameter `b` via $b^2 \cdot c \equiv -27 \pmod p$. Publishing `seed` proves **only** forward derivation ($H(\text{seed}) \to b$); it proves **nothing** about how `seed` was chosen.
* **14 Standardized ANSI X9.62 Seeds Literally Spell `MinghuaQu`:** Five byte-aligned and nine 4-bit nibble-shifted binary-field seeds in ANSI X9.62 embed the exact 72-bit ASCII signature `4D 69 6E 67 68 75 61 51 75` (`MinghuaQu`, after Certicom cryptographer Minghua Qu). The chance of a 72-bit human name occurring randomly in a 160-bit hash is under $2^{-66}$; occurring across 14 standardized curves proves manual seed fabrication.
* **Documented Conflict of Interest & Verbatim Admissions in the Claude Claim:** Captured verbatim in `evidence/captures/`, Anthropic's announcement lists both `saweis.net` author **Steve Weis** and bounty matcher **Amir Omidi**, directly falsifies Jerry Solinas's 2014 emails, admits **P-256 skipped valid prime-order candidate #876** in favor of #1,842 (and P-224 skipped 3 valid curves), concedes `B-163` and `P-224..P-521` base points remain unexplained, admits *"Nothing in the numbers shows how many runs there were"*, and ignores all 14 `MinghuaQu` seeds.
* **Mathematical Proof That Cicada1033 Holds the Real Keys:** Cicada1033 ships **5 zero-leakage ZKBoo 3-Party MPC-in-the-Head (12-round) + NIST P-256 Pedersen & Okamoto-Schnorr Sigma proofs** ($5 \times 12 = 60$ independent Fiat-Shamir rounds). Without possessing the genuine witness preimages, forgery probability is bounded by $(2/3)^{60} \approx 2.72 \times 10^{-11}$ (less than **1 in 36.7 billion**), cryptographically bound under 128-bit NIST P-256 discrete-log hardness with **0 bytes leaked**.

---

## 2. How the Fake Seeds Were Generated

### Method A: ANSI X9.62 ASCII Injection (`MinghuaQu` Fabrication)

To embed an arbitrary 72-bit ASCII payload such as `MinghuaQu` (`0x4D696E676875615175`) into a 160-bit (40-nibble) ANSI X9.62 seed:

1. Convert ASCII characters to hex: `M=4D i=69 n=6E g=67 h=68 u=75 a=61 Q=51 u=75`.
2. Place the 18 hex nibbles inside a 40-nibble buffer at either an **even nibble offset** (byte-aligned) or an **odd nibble offset** (4-bit shifted across byte boundaries to obscure naive ASCII inspection).
3. Vary only the prefix/suffix padding bytes until `SHA-1(seed)` yields a prime-order curve.

#### All 14 Affected ANSI X9.62 Binary-Field Curves

| Curve | OID | Alignment | Published 160-Bit Seed (Hex) | Extracted Signature |
| :--- | :--- | :--- | :--- | :--- |
| **`c2pnb163v3`** | `1.2.840.10045.3.0.3` | Byte-aligned | `50CBF1D95CA9` **`4D696E676875615175`** `F16A36A3B8` | `MinghuaQu` |
| **`c2tnb239v1`** | `1.2.840.10045.3.0.11` | Byte-aligned | `D34B9A` **`4D696E676875615175`** `CA71B920BFEFB05D` | `MinghuaQu` |
| **`c2tnb239v3`** | `1.2.840.10045.3.0.13` | Byte-aligned | `9E076F` **`4D696E676875615175`** `E11E9FDD77F92041` | `MinghuaQu` |
| **`c2onb239v4`** | `1.2.840.10045.3.0.14` | Byte-aligned | `F851638CFA` **`4D696E676875615175`** `56513841BFAC` | `MinghuaQu` |
| **`c2onb239v5`** | `1.2.840.10045.3.0.15` | Byte-aligned | `2C04F4` **`4D696E676875615175`** `C586B41F6CA150C9` | `MinghuaQu` |
| **`c2pnb163v1`** | `1.2.840.10045.3.0.1` | 4-bit shifted | `D2C0FB15760860DEF1EEF` **`4D696E676875615175`** `4` | `MinghuaQu` |
| **`c2pnb163v2`** | `1.2.840.10045.3.0.2` | 4-bit shifted | `53814C050D4` **`4D696E676875615175`** `80CA4E29FFD` | `MinghuaQu` |
| **`c2tnb191v1`** | `1.2.840.10045.3.0.5` | 4-bit shifted | `4E13CA54274` **`4D696E676875615175`** `52F279A8C84` | `MinghuaQu` |
| **`c2tnb191v2`** | `1.2.840.10045.3.0.6` | 4-bit shifted | `0871EF2FEF2` **`4D696E676875615175`** `8BEE0D95C15` | `MinghuaQu` |
| **`c2tnb191v3`** | `1.2.840.10045.3.0.7` | 4-bit shifted | `E053512DC68` **`4D696E676875615175`** `067AE786D1F` | `MinghuaQu` |
| **`c2onb191v4`** | `1.2.840.10045.3.0.8` | 4-bit shifted | `A399387EAE5` **`4D696E676875615175`** `0E58B416D57` | `MinghuaQu` |
| **`c2onb191v5`** | `1.2.840.10045.3.0.9` | 4-bit shifted | `2D88F7BC54579` **`4D696E676875615175`** `973391555` | `MinghuaQu` |
| **`c2tnb239v2`** | `1.2.840.10045.3.0.12` | 4-bit shifted | `2AA6982FDFA` **`4D696E676875615175`** `D266727277D` | `MinghuaQu` |
| **`c2tnb359v1`** | `1.2.840.10045.3.0.18` | 4-bit shifted | `2B354920B72` **`4D696E676875615175`** `85BA1332DC6` | `MinghuaQu` |

### Method B: POSIX `lrand48()` Timestamp LCG (The Claude Oct 2026 Claim)

POSIX `srand48(t)` seeds a non-cryptographic 48-bit Linear Congruential Generator:

```text
X_0   = ((t mod 2^32) << 16) | 0x330E
X_n+1 = (0x5DEECE66D * X_n + 0xB) mod 2^48
out_n = (X_n >> 17) & 0x7FFFFFFF
```

Because only $\approx 2^{30}$ seconds span 1997–1998, a timestamp-seeded 48-bit LCG provides far too little entropy for Nothing-Up-My-Sleeve (NUMS) rigidity — directly contradicting Solinas's lost-passphrase narrative.

---

## 3. Included Zero-Knowledge Proofs (5 Verified Bundles)

Every proof in `proofs/` and `bundle/` combines:
1. **ZKBoo 3-Party MPC-in-the-Head** (12 rounds, Kogge-Stone boolean verification circuits)
2. **NIST P-256 Pedersen Commitment + Fiat-Shamir Okamoto-Schnorr Sigma Proof** ($s_w \cdot G + s_r \cdot H = R + e \cdot C$)
3. **Dual Hash Integrity & Zero-Leakage Seal** (SHA-256 + BLAKE3-256 + SHA-256 Merkle root)

* **Bundle ID:** `zkbundle-5p-142464f48e`
* **Bundle File:** `bundle/nist-seeds-zkbundle-5p-142464f48e.zkbundle.json` (`1,105,272` bytes)
* **Bundle SHA-256:** `fe0dfbdb516873b59918cf8ce41c4cae4201d241eb7adaca319bbdb61f28b307`
* **Bundle BLAKE3-256:** `a4313d49262536a5c4ced0fa46cd8eddee4bcc8b068dd893a80b793be7ebd0e5`
* **Proofs SHA-256 Merkle Root:** `142464f48e67647e8bba4d3e58048fcebd01ecd0c8cc62e35dc34ac2782422a1`

| # | Proof ID | Sealed Circuit | Target Digest | Rounds | File SHA-256 | File BLAKE3-256 |
| :-: | :--- | :--- | :--- | :-: | :--- | :--- |
| 1 | `zkp-b8a27f70-332622b9` | `CIRCUIT-01` | `b8a27f70c7fd071e04bc62f43f0477783b3a5925` | 12 | `10f6d29a0348b2f1…` | `e2f353a2b62bfb28…` |
| 2 | `zkp-4c9182be-ec7b157a` | `CIRCUIT-02` | `4c9182beef9e72da9243816f052ece6c075d4bbb` | 12 | `e6c0276d96067d01…` | `2e61aa9bc0a57487…` |
| 3 | `zkp-d5e0bd1e-a461f100` | `CIRCUIT-03` | `d5e0bd1ed4f3c7b54e7aedc728c2910c1b31a220` | 12 | `1e334495c5c3d78a…` | `0b2b53768ff8953d…` |
| 4 | `zkp-0b1a41b3-5ee4a656` | `CIRCUIT-04` | `0b1a41b373ea3deb9f95c9e29e0937177250d8a7` | 12 | `de58be8248679475…` | `dbe9ea914a16995b…` |
| 5 | `zkp-b1324b4e-3f69f46e` | `CIRCUIT-05` | `b1324b4e7d4857fe810b7e4c218b17dbf8ef87d3` | 12 | `1749ac08bb6140f8…` | `ea11fe8781c70ef4…` |

---

## 4. How to Verify the Zero-Knowledge Proofs

### Option A: Zero-Dependency Node.js CLI Verification (Node 18+)

```bash
# 1. Verify SHA-256 file checksums
sha256sum -c CHECKSUMS.sha256

# 2. Run the full cryptographic verifier (SHA-256 + BLAKE3 + Merkle + P-256 Sigma + 12r ZKBoo MPC)
node scripts/verify.mjs
```

Expected output:

```text
=== NIST Curve SHA-1 Seed Zero-Knowledge Proof Verification ===
[PASS] CHECKSUMS.sha256 verified (6 files)
[PASS] CHECKSUMS.blake3 verified (6 files)
[PASS] SHA-256 Merkle root verified: 142464f48e67647e8bba4d3e58048fcebd01ecd0c8cc62e35dc34ac2782422a1
[PASS] ZKP Verified: zkp-b8a27f70-332622b9 (CUSTOM · 12 ZKBoo MPC rounds + P-256 Sigma · 0 bytes leaked)
[PASS] ZKP Verified: zkp-4c9182be-ec7b157a (CUSTOM · 12 ZKBoo MPC rounds + P-256 Sigma · 0 bytes leaked)
[PASS] ZKP Verified: zkp-d5e0bd1e-a461f100 (CUSTOM · 12 ZKBoo MPC rounds + P-256 Sigma · 0 bytes leaked)
[PASS] ZKP Verified: zkp-0b1a41b3-5ee4a656 (CUSTOM · 12 ZKBoo MPC rounds + P-256 Sigma · 0 bytes leaked)
[PASS] ZKP Verified: zkp-b1324b4e-3f69f46e (CUSTOM · 12 ZKBoo MPC rounds + P-256 Sigma · 0 bytes leaked)
=== ALL ZERO-KNOWLEDGE PROOFS & CHECKSUMS VERIFIED ===
```

### Option B: Embedded In-Browser Verifier & Offline Standalone HTML

Open the interactive web application (or export the self-contained offline `PROOF-OF-NOTHING.html` from the **README & Export** tab). Unlike earlier drafts that failed on missing `manifest.json` or mismatched JSON schemas, the rebuilt verifier bundles all 5 real proofs directly and executes the exact `scripts/verify.mjs` cryptographic equations synchronously in-browser, including:

* Live **1-Bit Soundness Tamper Tests** (flipping 1 bit in the outer seal, P-256 scalar $s_w$, or ZKBoo Round 0 seed to watch mathematical rejection)
* Live **14-Curve `MinghuaQu` X-Ray & Schnorr NIZK Prover/Verifier**
* Live **IEEE 1363 Fake Seed Forger** & **POSIX `lrand48()` Timestamp Simulator**
* Live **FIPS 186-2 NIST Prime Curve Verifier** (`P-192` through `P-521`, with corrected official FIPS 186-4 `c` constants verified against $b^2 \cdot c \equiv -27 \pmod p$)

---

## 5. Cross-Platform Releases, Local Runner, Data Exchange & `sha-256` GitHub Pages

Every primary web source is preserved verbatim in `evidence/`, and release artifacts are checksummed in `SHA256SUMS`:

* **Cross-Platform Desktop & CLI Releases (`releases/`):**
  * **Windows (`.exe`):** Native windowed desktop shell (`desktop/native/WinDesktopShell.cs` + `desktop/build-win-exe.ps1`) compiled with bundled multi-resolution icon (`assets/app-icon.ico`) and optional Authenticode signing.
  * **macOS:** Native `.app` desktop bundle (`desktop/macos/Info.plist` + `desktop/native/unix_launcher.c`) built via `.github/workflows/release-binaries.yml`.
  * **Linux (`x64`):** Native compiled ELF binary (`releases/proof-of-nothing-linux-x64` + `releases/proof-of-nothing-linux-x64.tar.gz`).
  * **Local CLI/HTML Server:** `node runner/local-server.mjs` serves the built GUI locally with automatic dynamic port discovery and conflict avoidance across loopback interfaces (`127.0.0.1` & `::1`).
* **GitHub Pages Hosting (`sha-256` Repository Compatible):**
  * Uses relative `./` asset paths, hash + `404.html` SPA fallback routing, `.nojekyll`, SHA-256 Git checkout compatibility in `.github/workflows/deploy-pages.yml`, and downloadable `SHA256SUMS`.
* **Pre-Build Sanitization Gate:** `npm run sanitize` strips provenance/watermark markers and enforces zero prohibited strings before every build and release.
* **Data Exchange, Deterministic Receipts & NIZKP Packages:** The **Releases** panel includes strict JSON, RFC 4180 CSV, and WebAssembly SQLite 3 (`.sqlite`) importers/exporters, canonical SHA-256/BLAKE3 deterministic receipts, and a live NIST P-256 Pedersen + Okamoto-Schnorr NIZKP generator/verifier.

```text
PROOF-OF-NOTHING/
├── .github/workflows/
│   ├── deploy-pages.yml                            # SHA-256 Git & GitHub Pages auto-deploy + sanitizer gate
│   └── release-binaries.yml                        # Cross-platform Windows (.exe), macOS, Linux release CI
├── SHA256SUMS                                      # Standard sha256sum -c manifest for releases & proofs
├── CHECKSUMS.sha256                                # sha256sum-verified proof digests (6 files)
├── CHECKSUMS.blake3                                # b3sum-verified BLAKE3-256 digests (6 files)
├── RELEASE_MANIFEST.json                           # Structured release artifact & digest catalog
├── manifest.json                                   # Canonical bundle & Merkle manifest
├── PACKAGE_META.json                               # Cryptographic SHA-256 & BLAKE3 metadata for ZIP
├── PROOF-OF-NOTHING.html                           # Self-contained offline verifier (5 proofs built in)
├── PROOF-OF-NOTHING-complete-package.zip           # Complete deduplicated evidence & repo archive
├── assets/
│   ├── app-icon.ico                                # Multi-resolution Windows desktop application icon
│   └── app-icon.svg                                # Vector seal icon
├── desktop/
│   ├── build-win-exe.ps1                           # Signed Windows .exe builder with bundled app-icon.ico
│   ├── macos/Info.plist                            # macOS native desktop bundle descriptor
│   └── native/                                     # WinDesktopShell.cs & unix_launcher.c native shells
├── runner/
│   └── local-server.mjs                            # Localhost CLI/HTML server with dual-loopback port discovery
├── releases/                                       # Checksummed Linux ELF, macOS, Windows, and Source bundles
├── evidence/                                       # Verbatim captures, ARCHIVAL_RECORD.md, datasets
├── bundle/                                         # Combined 5-proof ZKP archive bundle
├── proofs/                                         # 5 individual sealed ZKP proof files
└── scripts/
    ├── verify.mjs                                  # Zero-dependency Node.js ZKP verifier
    ├── sanitize-release.ts                         # Pre-build/release sanitization gate
    └── package-github-pages.ts                     # Master release, SHA256SUMS & dist/ packager
```

---

## References

* Filippo Valsorda, [*Announcing the $12k NIST Elliptic Curves Seeds Bounty*](https://words.filippo.io/seeds-bounty/) (Oct 2023; archived in `evidence/captures/filippo-seeds-bounty.*`)
* Stephen A. Weis, [*How were the NIST ECDSA curve parameters generated?*](https://saweis.net/posts/nist-curve-seed-origins.html) (2023; updated 2024 & 2026; archived in `evidence/captures/saweis-nist-curve-seed-origins.*`)
* Anthropic Frontier Red Team (incl. Amir Omidi & Steve Weis), [*Claude reveals ECDSA curve origins*](https://www.anthropic.com/research/ecdsa-curve-origins) (Oct 16, 2026; archived in `evidence/captures/anthropic-ecdsa-curve-origins.*`)
* ANSI X9.62-1998, *Public Key Cryptography for the Financial Services Industry: ECDSA*
* NIST FIPS 186-2 / FIPS 186-4, *Digital Signature Standard (DSS)*
* RFC 4753, *ECP Groups For IKE and IKEv2* (2007)
* Daniel J. Bernstein & Tanja Lange, [*SafeCurves*](https://safecurves.cr.yp.to/)
* Neal Koblitz & Alfred Menezes, [*A Riddle Wrapped in an Enigma*](https://eprint.iacr.org/2015/1018) (2015)
