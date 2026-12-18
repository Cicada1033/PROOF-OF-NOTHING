import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import fs from 'node:fs';
import path from 'node:path';
import { defineConfig, type Plugin } from 'vite';

const CANONICAL_DIRS = ['proofs', 'bundle', 'evidence', 'releases', 'assets'] as const;
const CANONICAL_FILES = [
  'manifest.json',
  'PACKAGE_META.json',
  'RELEASE_MANIFEST.json',
  'SHA256SUMS',
  'CHECKSUMS.sha256',
  'CHECKSUMS.blake3',
  'PROOF-OF-NOTHING.html',
  'PROOF-OF-NOTHING-complete-package.zip',
] as const;

const MIME_BY_EXT: Record<string, string> = {
  '.json': 'application/json; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.zip': 'application/zip',
  '.gz': 'application/gzip',
  '.wasm': 'application/wasm',
  '.sqlite': 'application/vnd.sqlite3',
  '.exe': 'application/vnd.microsoft.portable-executable',
  '.sha256': 'text/plain; charset=utf-8',
  '.blake3': 'text/plain; charset=utf-8',
};

function buildSpaFallback404Html(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>PROOF-OF-NOTHING — Redirecting</title>
  <script>
    (function () {
      var segs = window.location.pathname.split('/').filter(Boolean);
      var last = segs.length > 0 ? segs[segs.length - 1].toLowerCase() : '';
      var known = { story: 'story', compare: 'compare', lab: 'lab', evidence: 'evidence', releases: 'releases' };
      var route = known[last] || 'story';
      var base = window.location.pathname.replace(/\\/[^/]*$/, '/');
      window.location.replace(base + 'index.html#/' + route);
    })();
  </script>
</head>
<body>
  <p>Redirecting to <a href="./index.html">PROOF-OF-NOTHING</a>…</p>
</body>
</html>
`;
}

function canonicalRepoAssetsPlugin(rootDir: string): Plugin {
  let resolvedOutDir = path.resolve(rootDir, 'dist');
  const sqlWasmBrowserSource = path.resolve(
    rootDir,
    'node_modules/sql.js/dist/sql-wasm-browser.wasm'
  );

  const resolveCanonicalFile = (urlPath: string): string | null => {
    const clean = decodeURIComponent(urlPath.split('?')[0]).replace(/^\/+/, '');
    if (!clean || clean.includes('..')) return null;

    if (
      (clean === 'assets/sql-wasm-browser.wasm' || clean === 'assets/sql-wasm.wasm') &&
      fs.existsSync(sqlWasmBrowserSource)
    ) {
      return sqlWasmBrowserSource;
    }

    const isAllowedFile = (CANONICAL_FILES as readonly string[]).includes(clean);
    const isAllowedDir = CANONICAL_DIRS.some((dir) => clean.startsWith(`${dir}/`));
    if (!isAllowedFile && !isAllowedDir) return null;

    const abs = path.resolve(rootDir, clean);
    if (!abs.startsWith(rootDir + path.sep)) return null;
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) return null;
    return abs;
  };

  const attachAssetMiddleware = (middlewares: {
    use: (
      fn: (
        req: { url?: string; method?: string; headers?: Record<string, string | string[] | undefined> },
        res: {
          statusCode: number;
          setHeader: (name: string, value: string) => void;
          end: () => void;
        } & NodeJS.WritableStream,
        next: () => void
      ) => void
    ) => void;
  }) => {
    middlewares.use((req, res, next) => {
      if (!req.url || (req.method !== 'GET' && req.method !== 'HEAD')) {
        return next();
      }
      // Never intercept Vite ESM module transform requests (?import, ?raw, ?inline, ?url)
      if (
        /[?&](import|raw|inline|url)\b/.test(req.url) ||
        req.headers?.['sec-fetch-dest'] === 'script'
      ) {
        return next();
      }
      const filePath = resolveCanonicalFile(req.url);
      if (!filePath) return next();

      const ext = path.extname(filePath).toLowerCase();
      const base = path.basename(filePath);
      const stat = fs.statSync(filePath);
      res.statusCode = 200;
      res.setHeader(
        'Content-Type',
        base === 'SHA256SUMS'
          ? 'text/plain; charset=utf-8'
          : MIME_BY_EXT[ext] ?? 'application/octet-stream'
      );
      res.setHeader('Content-Length', String(stat.size));
      if (req.method === 'HEAD') {
        res.end();
        return;
      }
      fs.createReadStream(filePath).pipe(res);
    });
  };

  return {
    name: 'canonical-repo-assets',
    configResolved(config) {
      resolvedOutDir = path.resolve(rootDir, config.build.outDir);
    },
    configureServer(server) {
      attachAssetMiddleware(server.middlewares);
    },
    configurePreviewServer(server) {
      attachAssetMiddleware(server.middlewares);
    },
    closeBundle(error?: Error) {
      if (error) return;
      const distDir = resolvedOutDir;
      if (!fs.existsSync(distDir)) return;

      for (const dir of CANONICAL_DIRS) {
        const src = path.resolve(rootDir, dir);
        if (fs.existsSync(src)) {
          fs.cpSync(src, path.resolve(distDir, dir), { recursive: true, force: true });
        }
      }
      for (const file of CANONICAL_FILES) {
        const src = path.resolve(rootDir, file);
        if (fs.existsSync(src)) {
          fs.copyFileSync(src, path.resolve(distDir, file));
        }
      }
      if (fs.existsSync(sqlWasmBrowserSource)) {
        const distAssets = path.resolve(distDir, 'assets');
        fs.mkdirSync(distAssets, { recursive: true });
        fs.copyFileSync(
          sqlWasmBrowserSource,
          path.resolve(distAssets, 'sql-wasm-browser.wasm')
        );
      }
      fs.writeFileSync(path.resolve(distDir, '.nojekyll'), '', 'utf8');
      fs.writeFileSync(path.resolve(distDir, '404.html'), buildSpaFallback404Html(), 'utf8');
    },
  };
}

export default defineConfig(() => {
  const rootDir = import.meta.dirname;
  return {
    base: './',
    plugins: [react(), tailwindcss(), canonicalRepoAssetsPlugin(rootDir)],
    resolve: {
      alias: {
        '@': path.resolve(rootDir, '.'),
      },
    },
    server: {
      hmr: process.env.DISABLE_HMR !== 'true',
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
  };
});
