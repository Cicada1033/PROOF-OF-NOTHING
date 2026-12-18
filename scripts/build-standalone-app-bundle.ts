/**
 * Single-File 1:1 Standalone React GUI + Embedded Evidence/Asset Vault Bundler
 * Architect: iO33 | BTC: 1AK9GWDLoddK9gv89o8YVjz4mLrgFjVyZC
 *
 * Compiles the exact React application (Tailwind CSS, local @fontsource fonts,
 * all 5 navigation views, ZKP verifier, Seed Forgery Lab, Evidence Captures,
 * SQLite 3 WASM data exchange, Deterministic Receipts, NIZKP builder, and
 * Base58Check validator) into a single zero-CORS classic-script HTML file with
 * every evidence package, PNG screenshot, raw HTML capture, transcript, proof,
 * checksum, and icon embedded inline in window.__PON_EMBEDDED_ASSETS__.
 */

import fs from 'node:fs';
import path from 'node:path';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { build as viteBuild } from 'vite';
import { blake3Hex, sha256Hex } from '../src/crypto/primitives';
import type { EmbeddedVaultAsset } from '../src/utils/embeddedVault';

const TEXT_EXTENSIONS = new Set([
  '.json',
  '.md',
  '.txt',
  '.html',
  '.svg',
  '.mjs',
  '.js',
  '.cs',
  '.c',
  '.ps1',
  '.plist',
  '.sha256',
  '.blake3',
  '.csv',
]);

const MIME_BY_EXT: Record<string, string> = {
  '.json': 'application/json; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.wasm': 'application/wasm',
  '.mjs': 'text/javascript; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.cs': 'text/plain; charset=utf-8',
  '.c': 'text/plain; charset=utf-8',
  '.ps1': 'text/plain; charset=utf-8',
  '.plist': 'application/xml; charset=utf-8',
  '.sha256': 'text/plain; charset=utf-8',
  '.blake3': 'text/plain; charset=utf-8',
};

function collectFilesRecursive(rootDir: string, relDir: string): string[] {
  const absDir = path.join(rootDir, relDir);
  if (!fs.existsSync(absDir) || !fs.statSync(absDir).isDirectory()) return [];
  const results: string[] = [];
  const walk = (dir: string) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name)
    );
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile()) {
        results.push(path.relative(rootDir, full).split(path.sep).join('/'));
      }
    }
  };
  walk(absDir);
  return results;
}

function readAssetForVault(absPath: string, relPath: string): EmbeddedVaultAsset {
  const ext = path.extname(relPath).toLowerCase();
  const base = path.basename(relPath);
  const mime =
    base === 'SHA256SUMS'
      ? 'text/plain; charset=utf-8'
      : MIME_BY_EXT[ext] ?? 'application/octet-stream';
  const isText = base === 'SHA256SUMS' || TEXT_EXTENSIONS.has(ext);
  if (isText) {
    return {
      mime,
      encoding: 'utf8',
      data: fs.readFileSync(absPath, 'utf8'),
    };
  }
  return {
    mime,
    encoding: 'base64',
    data: fs.readFileSync(absPath).toString('base64'),
  };
}

function escapeInlineScript(code: string): string {
  return code.replace(/<\/script/gi, '<\\/script');
}

function escapeInlineStyle(css: string): string {
  return css.replace(/<\/style/gi, '<\\/style');
}

export interface StandaloneBundleSummary {
  outputPath: string;
  byteLength: number;
  sha256Hex: string;
  blake3Hex: string;
  vaultFileCount: number;
  vaultPaths: string[];
}

export async function buildStandaloneAppBundle(
  rootDir = process.cwd()
): Promise<StandaloneBundleSummary> {
  const stageDir = path.join(rootDir, '.standalone-dist');
  const outPath = path.join(rootDir, 'releases', 'proof-of-nothing-app-bundle.html');
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.rmSync(stageDir, { recursive: true, force: true });

  // 1. Compile the exact 1:1 React app into a single classic IIFE JS + single CSS (all fonts inlined)
  await viteBuild({
    root: rootDir,
    configFile: false,
    base: './',
    logLevel: 'warn',
    plugins: [react(), tailwindcss()],
    resolve: {
      alias: {
        '@': rootDir,
      },
    },
    build: {
      outDir: stageDir,
      emptyOutDir: true,
      cssCodeSplit: false,
      assetsInlineLimit: 100_000_000,
      sourcemap: false,
      minify: true,
      rolldownOptions: {
        input: path.join(rootDir, 'src', 'main.tsx'),
        output: {
          format: 'iife',
          name: 'ProofOfNothingApp',
          codeSplitting: false,
          entryFileNames: 'app.iife.js',
          assetFileNames: 'app.[ext]',
        },
      },
    },
  });

  const jsPath = path.join(stageDir, 'app.iife.js');
  if (!fs.existsSync(jsPath)) {
    throw new Error('Standalone IIFE build did not emit app.iife.js');
  }
  const compiledJs = fs.readFileSync(jsPath, 'utf8');

  const cssFiles = fs
    .readdirSync(stageDir)
    .filter((f) => f.endsWith('.css'))
    .sort();
  const compiledCss = cssFiles
    .map((f) => fs.readFileSync(path.join(stageDir, f), 'utf8'))
    .join('\n');

  fs.rmSync(stageDir, { recursive: true, force: true });

  // 2. Pack EVERY evidence exhibit, screenshot, transcript, raw HTML, ZKP proof,
  //    manifest, checksum, icon, desktop script, and SQLite 3 WASM into the vault
  const vault: Record<string, EmbeddedVaultAsset> = {};

  const singleFiles = [
    'manifest.json',
    'CHECKSUMS.sha256',
    'CHECKSUMS.blake3',
    'SHA256SUMS',
    'RELEASE_MANIFEST.json',
    'PACKAGE_META.json',
    'README.md',
    'scripts/verify.mjs',
    'runner/local-server.mjs',
    'desktop/native/WinDesktopShell.cs',
    'desktop/native/unix_launcher.c',
    'desktop/build-win-exe.ps1',
    'desktop/macos/Info.plist',
  ];

  for (const rel of singleFiles) {
    const abs = path.join(rootDir, rel);
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      vault[rel] = readAssetForVault(abs, rel);
    }
  }

  for (const dir of ['proofs', 'bundle', 'evidence', 'assets']) {
    for (const rel of collectFilesRecursive(rootDir, dir)) {
      const abs = path.join(rootDir, rel);
      vault[rel] = readAssetForVault(abs, rel);
    }
  }

  // Embed genuine SQLite 3 WASM binary so SQLite export/import/round-trip works 100% offline under file:///
  const sqlWasmAbs = path.join(rootDir, 'node_modules', 'sql.js', 'dist', 'sql-wasm-browser.wasm');
  if (fs.existsSync(sqlWasmAbs)) {
    vault['assets/sql-wasm-browser.wasm'] = {
      mime: 'application/wasm',
      encoding: 'base64',
      data: fs.readFileSync(sqlWasmAbs).toString('base64'),
    };
  }

  const vaultJsonSafe = JSON.stringify(vault)
    .replace(/</g, '\\u003c')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');

  const faviconDataUrl = vault['assets/app-icon.svg']
    ? `data:image/svg+xml;base64,${Buffer.from(vault['assets/app-icon.svg'].data, 'utf8').toString('base64')}`
    : '';

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>PROOF-OF-NOTHING — NIST Curve Seed Forensic Audit &amp; ZKP Verifier</title>
  <meta name="description" content="Self-contained 1:1 desktop forensic audit and zero-knowledge proof verifier for ANSI X9.62 MinghuaQu seeds and Cicada1033 ZKP bundles." />
  ${faviconDataUrl ? `<link rel="icon" type="image/svg+xml" href="${faviconDataUrl}" />` : ''}
  <style>${escapeInlineStyle(compiledCss)}</style>
</head>
<body class="bg-[#F9F8F5] text-[#111317] antialiased">
  <div id="root"></div>
  <script id="pon-embedded-vault">window.__PON_EMBEDDED_ASSETS__=${vaultJsonSafe};</script>
  <script>${escapeInlineScript(compiledJs)}</script>
</body>
</html>
`;

  fs.writeFileSync(outPath, html, 'utf8');
  const buf = Buffer.from(html, 'utf8');
  const u8 = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  const vaultPaths = Object.keys(vault).sort();

  return {
    outputPath: outPath,
    byteLength: u8.length,
    sha256Hex: sha256Hex(u8),
    blake3Hex: blake3Hex(u8),
    vaultFileCount: vaultPaths.length,
    vaultPaths,
  };
}

// Allow direct CLI execution: npx tsx scripts/build-standalone-app-bundle.ts
const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]).endsWith(path.join('scripts', 'build-standalone-app-bundle.ts'));

if (isMain) {
  buildStandaloneAppBundle()
    .then((summary) => {
      console.log(
        `[STANDALONE 1:1 APP] Wrote ${path.relative(process.cwd(), summary.outputPath)} (${(
          summary.byteLength /
          (1024 * 1024)
        ).toFixed(2)} MB, ${summary.vaultFileCount} embedded vault files, sha256=${summary.sha256Hex.slice(0, 16)}...)`
      );
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
