import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { blake3Hex, sha256Hex } from '../src/crypto/primitives';
import {
  ARCHITECT_BTC_ADDRESS,
  ARCHITECT_HANDLE,
} from '../src/crypto/btcAddress';
import {
  UPDATED_README_MD,
  buildStandaloneVerifierHtml,
} from '../src/utils/readmeAndExport';
import {
  compileWindowsPe64Exe,
  verifyWindowsPe64Exe,
} from '../src/compiler/winExeCompiler';
import { runReleaseSanitization } from './sanitize-release';

const ROOT = process.cwd();
const RELEASES_DIR = path.join(ROOT, 'releases');
const ZIP_NAME = 'PROOF-OF-NOTHING-complete-package.zip';
const ZIP_PATH = path.join(ROOT, ZIP_NAME);

fs.mkdirSync(RELEASES_DIR, { recursive: true });

function hashFileAbs(absPath: string): { byteLength: number; sha256Hex: string; blake3Hex: string } {
  const buf = fs.readFileSync(absPath);
  const u8 = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  return {
    byteLength: buf.length,
    sha256Hex: sha256Hex(u8),
    blake3Hex: blake3Hex(u8),
  };
}

// 1. Generate bundled desktop application icons (assets/app-icon.ico + svg + png)
execFileSync('npx', ['--yes', 'tsx', 'scripts/generate-app-icon.ts'], {
  cwd: ROOT,
  stdio: 'inherit',
});

// 2. Refresh canonical README.md and evidence archive
fs.writeFileSync(path.join(ROOT, 'README.md'), UPDATED_README_MD, 'utf8');
execFileSync('npx', ['--yes', 'tsx', 'scripts/build-evidence-archive.ts'], {
  cwd: ROOT,
  stdio: 'inherit',
});

// 3. Pre-build sanitization gate on source & docs
const preSanitize = runReleaseSanitization({
  rootDir: ROOT,
  write: true,
  includeDist: false,
});
if (!preSanitize.passed) {
  throw new Error(
    `Pre-build sanitization failed with ${preSanitize.violations.length} violation(s): ${preSanitize.violations[0]?.file}:${preSanitize.violations[0]?.line}`
  );
}
console.log(`[SANITIZE] Pre-build source & docs passed (${preSanitize.scannedFiles} files).`);

// 4. Write initial standalone offline PROOF-OF-NOTHING.html
const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));
const proofs = manifest.proofs.map((p: { file: string }) =>
  JSON.parse(fs.readFileSync(path.join(ROOT, p.file), 'utf8'))
);
fs.writeFileSync(
  path.join(ROOT, 'PROOF-OF-NOTHING.html'),
  buildStandaloneVerifierHtml(manifest, proofs),
  'utf8'
);

// 5. Compile genuine native Linux x64 ELF launcher binary via gcc
const linuxBinPath = path.join(RELEASES_DIR, 'proof-of-nothing-linux-x64');
execFileSync(
  'gcc',
  [
    '-O2',
    '-Wall',
    '-Wextra',
    path.join(ROOT, 'desktop', 'native', 'unix_launcher.c'),
    '-o',
    linuxBinPath,
  ],
  { cwd: ROOT, stdio: 'inherit' }
);
const elfHeader = fs.readFileSync(linuxBinPath).subarray(0, 4);
if (elfHeader[0] !== 0x7f || elfHeader[1] !== 0x45 || elfHeader[2] !== 0x4c || elfHeader[3] !== 0x46) {
  throw new Error('Compiled Linux binary failed ELF header verification');
}
console.log(`[BUILD] Compiled native Linux x64 ELF binary (${fs.statSync(linuxBinPath).size} bytes).`);

// 5b. Build full 1:1 standalone React GUI + embedded evidence/asset vault HTML and compile Windows x64 PE32+ .exe
const winExePath = path.join(RELEASES_DIR, 'proof-of-nothing-win-x64.exe');
const appBundleHtmlPath = path.join(RELEASES_DIR, 'proof-of-nothing-app-bundle.html');
const iconBuf = fs.readFileSync(path.join(ROOT, 'assets', 'app-icon.ico'));
execFileSync('npx', ['--yes', 'tsx', 'scripts/build-standalone-app-bundle.ts'], {
  cwd: ROOT,
  stdio: 'inherit',
});
const initialAppHtml = fs.readFileSync(appBundleHtmlPath, 'utf8');
const initialWinExe = compileWindowsPe64Exe({
  embeddedHtml: initialAppHtml,
  iconIcoBytes: new Uint8Array(iconBuf.buffer, iconBuf.byteOffset, iconBuf.byteLength),
  extractedHtmlFilename: 'PROOF-OF-NOTHING-GUI.html',
});
const initialWinReport = verifyWindowsPe64Exe(initialWinExe.exeBytes);
if (!initialWinReport.valid) {
  throw new Error(`Compiled Windows PE32+ .exe failed verification: ${initialWinReport.error ?? 'unknown'}`);
}
fs.writeFileSync(winExePath, initialWinExe.exeBytes);
console.log(
  `[BUILD] Compiled 1:1 native Windows x64 PE32+ .exe (${initialWinExe.byteLength} bytes, CheckSum ${initialWinExe.peChecksumHex}).`
);

// 6. Build Vite production GUI (first pass so dist/ can be bundled into cross-platform releases)
execFileSync('npx', ['vite', 'build'], { cwd: ROOT, stdio: 'inherit' });

// 7. Package cross-platform release bundles (Linux ELF, macOS app bundle, Windows shell + icon, Git source)
const pythonReleasePackager = `
import os, tarfile, zipfile

root = os.getcwd()
rel_dir = os.path.join(root, "releases")

def add_tree_tar(tf, src_rel, arc_prefix=""):
    src_abs = os.path.join(root, src_rel)
    if not os.path.exists(src_abs):
        return
    if os.path.isfile(src_abs):
        arc = os.path.join(arc_prefix, os.path.basename(src_rel)) if arc_prefix else src_rel
        tf.add(src_abs, arcname=arc)
        return
    for dp, dns, fns in os.walk(src_abs):
        dns.sort()
        for fn in sorted(fns):
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root)
            if rel.startswith("dist/releases/") or rel.endswith("-complete-package.zip"):
                continue
            arc = os.path.join(arc_prefix, rel) if arc_prefix else rel
            tf.add(full, arcname=arc)

def add_tree_zip(zf, src_rel, arc_prefix=""):
    src_abs = os.path.join(root, src_rel)
    if not os.path.exists(src_abs):
        return
    if os.path.isfile(src_abs):
        arc = os.path.join(arc_prefix, os.path.basename(src_rel)) if arc_prefix else src_rel
        zf.write(src_abs, arc)
        return
    for dp, dns, fns in os.walk(src_abs):
        dns.sort()
        for fn in sorted(fns):
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root)
            if rel.startswith("dist/releases/") or rel.endswith("-complete-package.zip"):
                continue
            arc = os.path.join(arc_prefix, rel) if arc_prefix else rel
            zf.write(full, arc)

# A. Linux x64 native ELF release tarball
with tarfile.open(os.path.join(rel_dir, "proof-of-nothing-linux-x64.tar.gz"), "w:gz") as tf:
    tf.add(os.path.join(rel_dir, "proof-of-nothing-linux-x64"), arcname="proof-of-nothing-linux-x64/proof-of-nothing")
    for p in ["runner/local-server.mjs", "scripts/verify.mjs", "manifest.json", "CHECKSUMS.sha256", "CHECKSUMS.blake3", "assets", "dist", "proofs", "bundle"]:
        add_tree_tar(tf, p, "proof-of-nothing-linux-x64")

# B. macOS Universal .app shell & local runner tarball
with tarfile.open(os.path.join(rel_dir, "proof-of-nothing-macos-universal.tar.gz"), "w:gz") as tf:
    tf.add(os.path.join(root, "desktop/macos/Info.plist"), arcname="PROOF-OF-NOTHING.app/Contents/Info.plist")
    tf.add(os.path.join(root, "desktop/native/unix_launcher.c"), arcname="PROOF-OF-NOTHING.app/Contents/Resources/unix_launcher.c")
    for p in ["runner/local-server.mjs", "scripts/verify.mjs", "manifest.json", "CHECKSUMS.sha256", "CHECKSUMS.blake3", "assets", "dist", "proofs", "bundle"]:
        add_tree_tar(tf, p, "PROOF-OF-NOTHING.app/Contents/Resources")

# C. Windows x64 self-contained .exe + native desktop shell + bundled app-icon.ico + build-win-exe.ps1 ZIP
with zipfile.ZipFile(os.path.join(rel_dir, "proof-of-nothing-win-x64-shell.zip"), "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    zf.write(os.path.join(rel_dir, "proof-of-nothing-win-x64.exe"), "proof-of-nothing-win-x64/PROOF-OF-NOTHING-win-x64.exe")
    for p in ["desktop/native/WinDesktopShell.cs", "desktop/build-win-exe.ps1", "assets/app-icon.ico", "assets/app-icon.svg", "runner/local-server.mjs", "scripts/verify.mjs", "manifest.json", "CHECKSUMS.sha256", "CHECKSUMS.blake3", "dist", "proofs", "bundle"]:
        add_tree_zip(zf, p, "proof-of-nothing-win-x64")

# D. Clean Git-compatible source & proof tarball
with tarfile.open(os.path.join(rel_dir, "proof-of-nothing-source.tar.gz"), "w:gz") as tf:
    for p in ["README.md", "index.html", "package.json", "tsconfig.json", "vite.config.ts", ".env.example", ".gitignore", "manifest.json", "CHECKSUMS.sha256", "CHECKSUMS.blake3", ".github", "assets", "desktop", "runner", "proofs", "bundle", "evidence", "scripts", "src"]:
        add_tree_tar(tf, p, "proof-of-nothing-source")

print("OK")
`;

execFileSync('python3', ['-c', pythonReleasePackager], { cwd: ROOT, stdio: 'inherit' });

// 8. Create master deduplicated repository & evidence ZIP
if (fs.existsSync(ZIP_PATH)) {
  fs.rmSync(ZIP_PATH, { force: true });
}

const pythonMasterZip = `
import os, zipfile

root = os.getcwd()
zip_name = "${ZIP_NAME}"
include_files = [
  "README.md",
  "index.html",
  "package.json",
  "tsconfig.json",
  "vite.config.ts",
  ".env.example",
  ".gitignore",
  "manifest.json",
  "CHECKSUMS.sha256",
  "CHECKSUMS.blake3",
  "PROOF-OF-NOTHING.html",
]
include_dirs = [
  ".github",
  "assets",
  "desktop",
  "runner",
  "proofs",
  "bundle",
  "evidence",
  "scripts",
  "src",
]

count = 0
with zipfile.ZipFile(zip_name, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
  for f in include_files:
    p = os.path.join(root, f)
    if os.path.isfile(p):
      zf.write(p, f)
      count += 1
  for d in include_dirs:
    dp = os.path.join(root, d)
    if not os.path.isdir(dp):
      continue
    for dirpath, dirnames, filenames in os.walk(dp):
      dirnames.sort()
      for fn in sorted(filenames):
        if fn == zip_name:
          continue
        full = os.path.join(dirpath, fn)
        rel = os.path.relpath(full, root)
        zf.write(full, rel)
        count += 1

print(count)
`;

const fileCount = Number(
  execFileSync('python3', ['-c', pythonMasterZip], { cwd: ROOT, encoding: 'utf8' }).trim()
);

const zipHash = hashFileAbs(ZIP_PATH);
const generatedAtIso = new Date().toISOString();

const packageMeta = {
  filename: ZIP_NAME,
  architect: ARCHITECT_HANDLE,
  btcTipAddress: ARCHITECT_BTC_ADDRESS,
  generatedAtIso,
  byteLength: zipHash.byteLength,
  sha256Hex: zipHash.sha256Hex,
  blake3Hex: zipHash.blake3Hex,
  fileCount,
  githubPagesRepo: 'sha-256',
  githubPagesPaths: [
    'Path A: GitHub Actions (.github/workflows/deploy-pages.yml -> dist/ with 404.html SPA fallback)',
    'Path B: Local Dynamic-Port Runner (node runner/local-server.mjs)',
    'Path C: Standalone Air-Gapped PROOF-OF-NOTHING.html',
  ],
};

fs.writeFileSync(
  path.join(ROOT, 'PACKAGE_META.json'),
  JSON.stringify(packageMeta, null, 2) + '\n',
  'utf8'
);

// Update standalone verifier HTML with verified master ZIP SHA-256, rebuild 1:1 standalone app bundle, and compile final Windows .exe
const finalStandaloneHtml = buildStandaloneVerifierHtml(manifest, proofs, zipHash.sha256Hex);
fs.writeFileSync(path.join(ROOT, 'PROOF-OF-NOTHING.html'), finalStandaloneHtml, 'utf8');
execFileSync('npx', ['--yes', 'tsx', 'scripts/build-standalone-app-bundle.ts'], {
  cwd: ROOT,
  stdio: 'inherit',
});
const finalAppBundleHtml = fs.readFileSync(appBundleHtmlPath, 'utf8');
const finalWinExe = compileWindowsPe64Exe({
  embeddedHtml: finalAppBundleHtml,
  iconIcoBytes: new Uint8Array(iconBuf.buffer, iconBuf.byteOffset, iconBuf.byteLength),
  extractedHtmlFilename: 'PROOF-OF-NOTHING-GUI.html',
});
const finalWinReport = verifyWindowsPe64Exe(finalWinExe.exeBytes);
if (!finalWinReport.valid) {
  throw new Error(`Final Windows PE32+ .exe failed verification: ${finalWinReport.error ?? 'unknown'}`);
}
fs.writeFileSync(winExePath, finalWinExe.exeBytes);

// Refresh Windows shell ZIP so it embeds the exact final 1:1 .exe binary
execFileSync(
  'python3',
  [
    '-c',
    `
import os, zipfile
root = os.getcwd()
rel_dir = os.path.join(root, "releases")
def add_tree_zip(zf, src_rel, arc_prefix=""):
    src_abs = os.path.join(root, src_rel)
    if not os.path.exists(src_abs):
        return
    if os.path.isfile(src_abs):
        arc = os.path.join(arc_prefix, os.path.basename(src_rel)) if arc_prefix else src_rel
        zf.write(src_abs, arc)
        return
    for dp, dns, fns in os.walk(src_abs):
        dns.sort()
        for fn in sorted(fns):
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root)
            if rel.startswith("dist/releases/") or rel.endswith("-complete-package.zip"):
                continue
            arc = os.path.join(arc_prefix, rel) if arc_prefix else rel
            zf.write(full, arc)
with zipfile.ZipFile(os.path.join(rel_dir, "proof-of-nothing-win-x64-shell.zip"), "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    zf.write(os.path.join(rel_dir, "proof-of-nothing-win-x64.exe"), "proof-of-nothing-win-x64/PROOF-OF-NOTHING-win-x64.exe")
    for p in ["desktop/native/WinDesktopShell.cs", "desktop/build-win-exe.ps1", "assets/app-icon.ico", "assets/app-icon.svg", "runner/local-server.mjs", "scripts/verify.mjs", "manifest.json", "CHECKSUMS.sha256", "CHECKSUMS.blake3", "dist", "proofs", "bundle"]:
        add_tree_zip(zf, p, "proof-of-nothing-win-x64")
`,
  ],
  { cwd: ROOT, stdio: 'inherit' }
);

// 9. Generate canonical SHA256SUMS and RELEASE_MANIFEST.json
const releaseTargets = [
  {
    id: 'windows-exe',
    platform: 'Windows (x64 PE32+ .exe)',
    title: 'Self-Contained 1:1 Windows x64 GUI Executable (.exe)',
    relPath: 'releases/proof-of-nothing-win-x64.exe',
    kind: 'binary',
    notes: `PE32+ AMD64 WINDOWS_GUI binary (${finalWinExe.peChecksumHex}) containing a 1:1 copy of the full interactive app, all 3 archival web captures (PNG + HTML + transcripts), SQLite 3 WASM, all 5 ZKP proofs, and multi-resolution app-icon.ico (.rsrc).`,
  },
  {
    id: 'standalone-1to1-html',
    platform: 'Standalone 1:1 App HTML',
    title: 'Self-Contained 1:1 Full Interactive App + Evidence Vault (.html)',
    relPath: 'releases/proof-of-nothing-app-bundle.html',
    kind: 'html',
    notes: 'Single-file zero-CORS classic-script HTML containing the exact 1:1 React GUI, all evidence captures, PNG screenshots, SQLite 3 WASM, and all 5 ZKP proofs embedded inline.',
  },
  {
    id: 'linux-elf',
    platform: 'Linux (x64 ELF)',
    title: 'Native Linux x64 Executable Binary',
    relPath: 'releases/proof-of-nothing-linux-x64',
    kind: 'binary',
    notes: 'Compiled native ELF binary with dual-loopback (127.0.0.1 & ::1) dynamic port discovery.',
  },
  {
    id: 'linux-bundle',
    platform: 'Linux (x64)',
    title: 'Linux x64 Complete Desktop & CLI Bundle (.tar.gz)',
    relPath: 'releases/proof-of-nothing-linux-x64.tar.gz',
    kind: 'archive',
    notes: 'Includes native ELF binary, local runner, compiled GUI, icon, and all 5 ZKP proofs.',
  },
  {
    id: 'windows-shell',
    platform: 'Windows (x64)',
    title: 'Windows Native Windowed Desktop Shell + Bundled .ico (.zip)',
    relPath: 'releases/proof-of-nothing-win-x64-shell.zip',
    kind: 'archive',
    notes: 'Includes WinDesktopShell.cs, build-win-exe.ps1 (/win32icon:assets\\app-icon.ico + Authenticode), local runner, and compiled GUI. Signed .exe built in CI on windows-latest.',
  },
  {
    id: 'macos-bundle',
    platform: 'macOS (Universal)',
    title: 'macOS .app Bundle + Native Launcher (.tar.gz)',
    relPath: 'releases/proof-of-nothing-macos-universal.tar.gz',
    kind: 'archive',
    notes: 'Includes PROOF-OF-NOTHING.app Info.plist, unix_launcher.c, local runner, compiled GUI, and icon.',
  },
  {
    id: 'git-source',
    platform: 'Cross-Platform Git Source',
    title: 'Git-Compatible Source & Evidence Release Bundle (.tar.gz)',
    relPath: 'releases/proof-of-nothing-source.tar.gz',
    kind: 'source',
    notes: 'Clean sanitized source tree ready for SHA-1 or SHA-256 Git repositories and GitHub Pages.',
  },
  {
    id: 'complete-zip',
    platform: 'Master Evidence Archive',
    title: 'Complete Evidence & Verification Package (.zip)',
    relPath: ZIP_NAME,
    kind: 'archive',
    notes: 'Deduplicated master archive with all 5 ZKP proofs, verbatim captures, and GitHub Pages workflows.',
  },
  {
    id: 'offline-html',
    platform: 'Air-Gapped Browser',
    title: 'Self-Contained Offline Verifier HTML',
    relPath: 'PROOF-OF-NOTHING.html',
    kind: 'html',
    notes: 'Single-file HTML with all 5 proofs embedded inline for zero-network verification.',
  },
  {
    id: 'app-icon',
    platform: 'Windows Icon Asset',
    title: 'Multi-Resolution Bundled Desktop Icon (32x32 + 64x64 .ico)',
    relPath: 'assets/app-icon.ico',
    kind: 'asset',
    notes: 'RGBA PNG-in-ICO cryptographic seal icon embedded into Windows .exe builds.',
  },
];

const releaseEntries = releaseTargets.map((t) => {
  const h = hashFileAbs(path.join(ROOT, t.relPath));
  return {
    ...t,
    ...h,
  };
});

// Include the 6 immutable proof & bundle files in SHA256SUMS as well
const proofPaths = [
  manifest.bundleFile.repoPath as string,
  ...manifest.proofs.map((p: { repoPath: string }) => p.repoPath),
];

const sha256SumLines = [
  ...releaseEntries.map((e) => `${e.sha256Hex}  ${e.relPath}`),
  ...proofPaths.map((rp) => {
    const h = hashFileAbs(path.join(ROOT, rp));
    return `${h.sha256Hex}  ${rp}`;
  }),
];

fs.writeFileSync(path.join(ROOT, 'SHA256SUMS'), sha256SumLines.join('\n') + '\n', 'utf8');

const releaseManifest = {
  schema: 'proof-of-nothing-release-manifest/v1',
  architect: ARCHITECT_HANDLE,
  btcTipAddress: ARCHITECT_BTC_ADDRESS,
  githubPagesRepository: 'sha-256',
  generatedAtIso,
  merkleRootSha256: manifest.merkleRootSha256,
  sanitizationPassed: true,
  sha256SumsPath: 'SHA256SUMS',
  artifacts: releaseEntries,
};

fs.writeFileSync(
  path.join(ROOT, 'RELEASE_MANIFEST.json'),
  JSON.stringify(releaseManifest, null, 2) + '\n',
  'utf8'
);

// 10. Final Vite build so dist/ includes freshly generated releases/, SHA256SUMS, RELEASE_MANIFEST.json, 404.html, and sql-wasm.wasm
execFileSync('npx', ['vite', 'build'], { cwd: ROOT, stdio: 'inherit' });

// 11. Post-build sanitization check across source, docs, and compiled dist/
const postSanitize = runReleaseSanitization({
  rootDir: ROOT,
  write: false,
  includeDist: true,
});
if (!postSanitize.passed) {
  throw new Error(
    `Post-build sanitization failed with ${postSanitize.violations.length} violation(s): ${postSanitize.violations[0]?.file}:${postSanitize.violations[0]?.line}`
  );
}

console.log(
  `[RELEASE COMPLETE] ${releaseEntries.length} checksummed artifacts written to releases/, SHA256SUMS, RELEASE_MANIFEST.json, and dist/ (sanitized: ${postSanitize.scannedFiles} files).`
);
