#!/usr/bin/env node
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const MIME_MAP = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.wasm': 'application/wasm',
  '.sqlite': 'application/vnd.sqlite3',
  '.zip': 'application/zip',
  '.gz': 'application/gzip',
  '.md': 'text/markdown; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.csv': 'text/csv; charset=utf-8',
};

function probeHostPort(host, port) {
  return new Promise((resolve) => {
    const tester = net.createServer();
    tester.unref();
    tester.once('error', (err) => {
      if (host === '::1' && (err.code === 'EADDRNOTAVAIL' || err.code === 'EAFNOSUPPORT')) {
        resolve({ available: true, ipv6Skipped: true });
        return;
      }
      resolve({ available: false, code: err.code });
    });
    tester.once('listening', () => {
      const addr = tester.address();
      const boundPort = typeof addr === 'object' && addr ? addr.port : port;
      tester.close(() => resolve({ available: true, port: boundPort }));
    });
    try {
      tester.listen({ host, port, exclusive: true });
    } catch {
      resolve({ available: false, code: 'LISTEN_THROW' });
    }
  });
}

/**
 * Automatic dynamic port discovery with conflict avoidance across both
 * IPv4 (127.0.0.1) and IPv6 (::1) loopback interfaces.
 */
export async function findAvailableLoopbackPort(preferredPort = 8080, maxAttempts = 64) {
  const startPort = Number.isInteger(preferredPort) && preferredPort >= 1024 && preferredPort <= 65000
    ? preferredPort
    : 8080;

  const skippedPorts = [];
  for (let offset = 0; offset < maxAttempts; offset++) {
    const candidate = startPort + offset;
    const v4 = await probeHostPort('127.0.0.1', candidate);
    if (!v4.available) {
      skippedPorts.push({ port: candidate, iface: '127.0.0.1', code: v4.code });
      continue;
    }
    const v6 = await probeHostPort('::1', candidate);
    if (!v6.available) {
      skippedPorts.push({ port: candidate, iface: '::1', code: v6.code });
      continue;
    }
    return { port: candidate, skippedPorts };
  }

  // Fallback to OS-assigned ephemeral port on IPv4 loopback
  const ephemeral = await probeHostPort('127.0.0.1', 0);
  if (!ephemeral.available || !ephemeral.port) {
    throw new Error('Unable to discover an available loopback port');
  }
  return { port: ephemeral.port, skippedPorts };
}

function resolveStaticRoot(explicitRoot) {
  if (explicitRoot) return path.resolve(explicitRoot);
  const distCandidate = path.join(REPO_ROOT, 'dist');
  if (fs.existsSync(path.join(distCandidate, 'index.html'))) {
    return distCandidate;
  }
  return REPO_ROOT;
}

export async function startLocalServer(options = {}) {
  const rootDir = resolveStaticRoot(options.rootDir);
  const preferredPort = options.preferredPort ?? 8080;
  const { port, skippedPorts } = await findAvailableLoopbackPort(preferredPort);

  const server = http.createServer((req, res) => {
    const method = req.method || 'GET';
    if (method !== 'GET' && method !== 'HEAD') {
      res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Method Not Allowed');
      return;
    }

    const rawUrl = (req.url || '/').split('?')[0];
    let decoded = '/';
    try {
      decoded = decodeURIComponent(rawUrl);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad Request');
      return;
    }

    const rel = decoded.replace(/^\/+/, '');
    let targetPath = rel ? path.resolve(rootDir, rel) : path.join(rootDir, 'index.html');

    // Enforce root containment
    if (targetPath !== rootDir && !targetPath.startsWith(rootDir + path.sep)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden');
      return;
    }

    if (fs.existsSync(targetPath) && fs.statSync(targetPath).isDirectory()) {
      targetPath = path.join(targetPath, 'index.html');
    }

    // SPA fallback routing for non-file routes (matches GitHub Pages 404.html behavior)
    if (!fs.existsSync(targetPath) || !fs.statSync(targetPath).isFile()) {
      const hasExt = path.extname(rel).length > 0;
      const spaIndex = path.join(rootDir, 'index.html');
      if (!hasExt && fs.existsSync(spaIndex)) {
        targetPath = spaIndex;
      } else {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not Found');
        return;
      }
    }

    const ext = path.extname(targetPath).toLowerCase();
    const baseName = path.basename(targetPath);
    const contentType =
      baseName === 'SHA256SUMS' || baseName.startsWith('CHECKSUMS.')
        ? 'text/plain; charset=utf-8'
        : MIME_MAP[ext] || 'application/octet-stream';

    const stat = fs.statSync(targetPath);
    res.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': String(stat.size),
      'Cache-Control': 'no-cache',
      'X-Content-Type-Options': 'nosniff',
    });
    if (method === 'HEAD') {
      res.end();
      return;
    }
    fs.createReadStream(targetPath).pipe(res);
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve());
  });

  const url = `http://127.0.0.1:${port}/`;
  return { server, port, url, rootDir, skippedPorts };
}

function openBrowser(url) {
  const platform = process.platform;
  try {
    if (platform === 'win32') {
      spawn('cmd', ['/c', 'start', '', url], { detached: true, stdio: 'ignore' }).unref();
    } else if (platform === 'darwin') {
      spawn('open', [url], { detached: true, stdio: 'ignore' }).unref();
    } else {
      spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).unref();
    }
  } catch {
    // Headless environment; URL is printed to stdout
  }
}

async function runCli() {
  const args = process.argv.slice(2);
  let preferredPort = 8080;
  let rootDir = undefined;
  let shouldOpen = false;
  let shouldVerify = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--port' && args[i + 1]) {
      preferredPort = Number.parseInt(args[++i], 10);
    } else if (arg === '--root' && args[i + 1]) {
      rootDir = args[++i];
    } else if (arg === '--open') {
      shouldOpen = true;
    } else if (arg === '--verify') {
      shouldVerify = true;
    } else if (arg === '--help' || arg === '-h') {
      console.log('Usage: node runner/local-server.mjs [--port 8080] [--root ./dist] [--open] [--verify]');
      process.exit(0);
    }
  }

  if (shouldVerify) {
    const verifyScript = path.join(REPO_ROOT, 'scripts', 'verify.mjs');
    if (fs.existsSync(verifyScript)) {
      execFileSync(process.execPath, [verifyScript], { stdio: 'inherit' });
    }
  }

  const started = await startLocalServer({ preferredPort, rootDir });
  console.log(`PROOF-OF-NOTHING Local Runner (Architect: iO33)`);
  console.log(`Serving: ${started.rootDir}`);
  if (started.skippedPorts.length > 0) {
    console.log(
      `Avoided busy loopback port(s): ${started.skippedPorts.map((s) => `${s.iface}:${s.port}`).join(', ')}`
    );
  }
  console.log(`LISTENING_URL=${started.url}`);

  if (shouldOpen) {
    openBrowser(started.url);
  }

  const shutdown = () => {
    started.server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isDirectRun) {
  runCli().catch((err) => {
    console.error('[RUNNER ERROR]', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
