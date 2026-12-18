/**
 * Self-Contained Embedded Asset Vault & PKZIP Archive Builder
 * Architect: iO33 | BTC: 1AK9GWDLoddK9gv89o8YVjz4mLrgFjVyZC
 *
 * Powers the 1:1 standalone Windows PE32+ .exe GUI bundle so every route,
 * screenshot, transcript, raw HTML capture, ZKP proof, SQLite 3 WASM engine,
 * and download link operates 100% offline under file:/// with zero external files.
 */

export interface EmbeddedVaultAsset {
  mime: string;
  encoding: 'utf8' | 'base64';
  data: string;
}

declare global {
  interface Window {
    __PON_EMBEDDED_ASSETS__?: Record<string, EmbeddedVaultAsset>;
  }
}

const dataUrlCache = new Map<string, string>();
const bytesCache = new Map<string, Uint8Array>();

export function normalizeVaultPath(rawPath: string): string {
  const withoutHash = rawPath.split('#')[0].split('?')[0];
  let clean = withoutHash;
  try {
    clean = decodeURIComponent(withoutHash);
  } catch {
    // Keep raw path if not URI-encoded
  }
  return clean.replace(/^\.?\//, '').replace(/^\/+/, '');
}

export function getEmbeddedVaultMap(): Record<string, EmbeddedVaultAsset> | null {
  if (typeof window === 'undefined') return null;
  const vault = window.__PON_EMBEDDED_ASSETS__;
  return vault && typeof vault === 'object' ? vault : null;
}

export function isEmbeddedExeMode(): boolean {
  return getEmbeddedVaultMap() !== null;
}

export function listEmbeddedVaultPaths(): string[] {
  const vault = getEmbeddedVaultMap();
  return vault ? Object.keys(vault).sort() : [];
}

function decodeBase64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    const buf = Buffer.from(b64, 'base64');
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  const binStr = atob(b64);
  const out = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) {
    out[i] = binStr.charCodeAt(i) & 0xff;
  }
  return out;
}

function encodeBytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
  }
  const chunks: string[] = [];
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    const slice = bytes.subarray(i, Math.min(i + step, bytes.length));
    chunks.push(String.fromCharCode(...slice));
  }
  return btoa(chunks.join(''));
}

export function getEmbeddedAssetEntry(relPath: string): EmbeddedVaultAsset | null {
  const vault = getEmbeddedVaultMap();
  if (!vault) return null;
  const key = normalizeVaultPath(relPath);
  return vault[key] ?? null;
}

export function getEmbeddedAssetText(relPath: string): string | null {
  const entry = getEmbeddedAssetEntry(relPath);
  if (!entry) return null;
  if (entry.encoding === 'utf8') {
    return entry.data;
  }
  return new TextDecoder('utf-8').decode(decodeBase64ToBytes(entry.data));
}

export function getEmbeddedAssetBytes(relPath: string): Uint8Array | null {
  const key = normalizeVaultPath(relPath);
  const cached = bytesCache.get(key);
  if (cached) return cached;

  const entry = getEmbeddedAssetEntry(key);
  if (!entry) return null;

  const bytes =
    entry.encoding === 'base64'
      ? decodeBase64ToBytes(entry.data)
      : new TextEncoder().encode(entry.data);
  bytesCache.set(key, bytes);
  return bytes;
}

export function getEmbeddedAssetDataUrl(relPath: string): string | null {
  const key = normalizeVaultPath(relPath);
  const cached = dataUrlCache.get(key);
  if (cached) return cached;

  const entry = getEmbeddedAssetEntry(key);
  if (!entry) return null;

  let url: string;
  if (entry.encoding === 'base64') {
    url = `data:${entry.mime};base64,${entry.data}`;
  } else {
    const bytes = new TextEncoder().encode(entry.data);
    url = `data:${entry.mime};base64,${encodeBytesToBase64(bytes)}`;
  }
  dataUrlCache.set(key, url);
  return url;
}

/**
 * Resolves a relative repository asset path (`./evidence/...`, `./assets/...`)
 * to an embedded data URI when running inside the self-contained .exe GUI,
 * or keeps the relative URL untouched in normal web hosting.
 */
export function resolveDisplayAssetUrl(relPath: string): string {
  const embedded = getEmbeddedAssetDataUrl(relPath);
  return embedded ?? relPath;
}

// --- Deterministic IEEE 802.3 CRC-32 & Standards-Compliant PKZIP 2.0 Builder ---

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function computeCrc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export interface ZipInputEntry {
  name: string;
  bytes: Uint8Array;
}

/**
 * Builds a deterministic, standards-compliant PKZIP archive (STORE method)
 * compatible with Windows Explorer, macOS Archive Utility, unzip, and Python zipfile.
 */
export function buildStoredZipArchive(entries: ZipInputEntry[]): Uint8Array {
  const encoder = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const centralParts: Uint8Array[] = [];
  let offset = 0;

  // Deterministic DOS date/time: 2026-12-18 00:00:00
  const dosTime = 0x0000;
  const dosDate = ((2026 - 1980) << 9) | (12 << 5) | 18;

  for (const entry of entries) {
    const nameBytes = encoder.encode(entry.name.replace(/^\/+/, ''));
    const data = entry.bytes;
    const crc = computeCrc32(data);
    const size = data.length >>> 0;

    // Local File Header (30 bytes + filename)
    const lfh = new Uint8Array(30 + nameBytes.length);
    const ldv = new DataView(lfh.buffer);
    ldv.setUint32(0, 0x04034b50, true); // Local file header signature
    ldv.setUint16(4, 20, true); // Version needed to extract (2.0)
    ldv.setUint16(6, 0x0800, true); // UTF-8 filename flag
    ldv.setUint16(8, 0, true); // Compression method: 0 (STORE)
    ldv.setUint16(10, dosTime, true);
    ldv.setUint16(12, dosDate, true);
    ldv.setUint32(14, crc, true);
    ldv.setUint32(18, size, true);
    ldv.setUint32(22, size, true);
    ldv.setUint16(26, nameBytes.length, true);
    ldv.setUint16(28, 0, true); // Extra field length
    lfh.set(nameBytes, 30);

    // Central Directory File Header (46 bytes + filename)
    const cdh = new Uint8Array(46 + nameBytes.length);
    const cdv = new DataView(cdh.buffer);
    cdv.setUint32(0, 0x02014b50, true); // Central directory signature
    cdv.setUint16(4, 20, true); // Version made by
    cdv.setUint16(6, 20, true); // Version needed
    cdv.setUint16(8, 0x0800, true); // UTF-8 flag
    cdv.setUint16(10, 0, true); // Compression: STORE
    cdv.setUint16(12, dosTime, true);
    cdv.setUint16(14, dosDate, true);
    cdv.setUint32(16, crc, true);
    cdv.setUint32(20, size, true);
    cdv.setUint32(24, size, true);
    cdv.setUint16(28, nameBytes.length, true);
    cdv.setUint16(30, 0, true); // Extra len
    cdv.setUint16(32, 0, true); // Comment len
    cdv.setUint16(34, 0, true); // Disk number
    cdv.setUint16(36, 0, true); // Internal attrs
    cdv.setUint32(38, 0, true); // External attrs
    cdv.setUint32(42, offset >>> 0, true); // Relative offset of local header
    cdh.set(nameBytes, 46);

    localParts.push(lfh, data);
    centralParts.push(cdh);
    offset += lfh.length + data.length;
  }

  const centralDirOffset = offset;
  let centralDirSize = 0;
  for (const c of centralParts) centralDirSize += c.length;

  // End of Central Directory Record (22 bytes)
  const eocd = new Uint8Array(22);
  const edv = new DataView(eocd.buffer);
  edv.setUint32(0, 0x06054b50, true);
  edv.setUint16(4, 0, true);
  edv.setUint16(6, 0, true);
  edv.setUint16(8, entries.length, true);
  edv.setUint16(10, entries.length, true);
  edv.setUint32(12, centralDirSize >>> 0, true);
  edv.setUint32(16, centralDirOffset >>> 0, true);
  edv.setUint16(20, 0, true);

  const totalSize = centralDirOffset + centralDirSize + eocd.length;
  const out = new Uint8Array(totalSize);
  let cursor = 0;
  for (const part of localParts) {
    out.set(part, cursor);
    cursor += part.length;
  }
  for (const part of centralParts) {
    out.set(part, cursor);
    cursor += part.length;
  }
  out.set(eocd, cursor);
  return out;
}

function triggerBlobDownload(filename: string, bytes: Uint8Array, mime: string): void {
  const ab = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(ab).set(bytes);
  const blob = new Blob([ab], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 4000);
}

/**
 * Reconstructs the complete standalone 1:1 HTML document currently running
 * inside the .exe (with clean empty #root mount point and full embedded vault)
 * so the .exe can even re-compile and download itself offline.
 */
export function buildSelfContainedHtmlSnapshotFromDom(): string | null {
  if (typeof document === 'undefined' || !isEmbeddedExeMode()) return null;
  const clone = document.documentElement.cloneNode(true) as HTMLElement;
  const rootEl = clone.querySelector('#root');
  if (rootEl) {
    rootEl.innerHTML = '';
  }
  return '<!DOCTYPE html>\n' + clone.outerHTML;
}

/**
 * Packages all embedded repository proofs, evidence captures, manifests,
 * checksums, icons, and desktop scripts into a genuine downloadable ZIP.
 */
export function buildEmbeddedEvidencePackageZip(prefix = ''): Uint8Array {
  const paths = listEmbeddedVaultPaths().filter((p) => p !== 'assets/sql-wasm-browser.wasm');
  const entries: ZipInputEntry[] = [];
  for (const relPath of paths) {
    const bytes = getEmbeddedAssetBytes(relPath);
    if (bytes) {
      entries.push({
        name: prefix ? `${prefix}/${relPath}` : relPath,
        bytes,
      });
    }
  }
  return buildStoredZipArchive(entries);
}

let interceptorInstalled = false;

/**
 * Intercepts relative `./...` file download links when running inside the
 * self-contained Windows .exe GUI (file:///) so every download button works
 * directly from the embedded asset vault without external files.
 */
export function installEmbeddedLinkInterceptor(): void {
  if (interceptorInstalled || typeof document === 'undefined' || !isEmbeddedExeMode()) {
    return;
  }
  interceptorInstalled = true;

  document.addEventListener(
    'click',
    (ev) => {
      const target = ev.target as HTMLElement | null;
      const anchor = target?.closest?.('a[href]') as HTMLAnchorElement | null;
      if (!anchor) return;

      const rawHref = anchor.getAttribute('href') || '';
      if (
        !rawHref ||
        rawHref.startsWith('#') ||
        rawHref.startsWith('http://') ||
        rawHref.startsWith('https://') ||
        rawHref.startsWith('mailto:') ||
        rawHref.startsWith('blob:') ||
        rawHref.startsWith('data:')
      ) {
        return;
      }

      const key = normalizeVaultPath(rawHref);
      const downloadName = anchor.getAttribute('download') || key.split('/').pop() || 'download';

      // 1. Direct exact asset in the embedded vault
      const directEntry = getEmbeddedAssetEntry(key);
      if (directEntry) {
        ev.preventDefault();
        const bytes = getEmbeddedAssetBytes(key);
        if (!bytes) return;
        triggerBlobDownload(downloadName, bytes, directEntry.mime);
        return;
      }

      // 2. Master complete package ZIP synthesized directly from embedded vault
      if (key === 'PROOF-OF-NOTHING-complete-package.zip') {
        ev.preventDefault();
        const zipBytes = buildEmbeddedEvidencePackageZip();
        triggerBlobDownload(
          'PROOF-OF-NOTHING-complete-package.zip',
          zipBytes,
          'application/zip'
        );
        return;
      }

      // 3. Offline verifier HTML download synthesized from current 1:1 embedded app
      if (key === 'PROOF-OF-NOTHING.html' || key === 'releases/proof-of-nothing-app-bundle.html') {
        ev.preventDefault();
        const snap = buildSelfContainedHtmlSnapshotFromDom();
        if (snap) {
          triggerBlobDownload(
            downloadName.endsWith('.html') ? downloadName : 'PROOF-OF-NOTHING.html',
            new TextEncoder().encode(snap),
            'text/html;charset=utf-8'
          );
        }
        return;
      }

      // 4. Windows .exe download row inside the embedded Releases table
      if (key === 'releases/proof-of-nothing-win-x64.exe') {
        ev.preventDefault();
        const compileBtn = document.querySelector<HTMLButtonElement>(
          '[data-testid="compile-win-exe-btn"]'
        );
        if (compileBtn) {
          compileBtn.click();
        }
        return;
      }

      // 5. Any other bundled cross-platform archive row in Releases table
      if (key.startsWith('releases/')) {
        ev.preventDefault();
        const baseName = key.split('/').pop() || 'proof-of-nothing-bundle.zip';
        const zipName = baseName.replace(/\.tar\.gz$/, '.zip');
        const folder = zipName.replace(/\.zip$/, '');
        const zipBytes = buildEmbeddedEvidencePackageZip(folder);
        triggerBlobDownload(zipName.endsWith('.zip') ? zipName : `${zipName}.zip`, zipBytes, 'application/zip');
      }
    },
    true
  );
}
