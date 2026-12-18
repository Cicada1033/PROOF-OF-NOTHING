/**
 * Resilient Repository Asset Loader
 * Architect: iO33 | BTC: 1AK9GWDLoddK9gv89o8YVjz4mLrgFjVyZC
 *
 * Loads canonical manifest, 5 immutable ZKP proof byte arrays, bundled Windows .ico,
 * RELEASE_MANIFEST.json, SHA256SUMS, archival records, and the 1:1 standalone app bundle.
 * Priority order:
 *   1. Embedded Asset Vault (window.__PON_EMBEDDED_ASSETS__ when running inside the .exe)
 *   2. Relative / root HTTP fetch (standard web hosting & GitHub Pages)
 *   3. Vite-bundled exact fallback assets
 */

import bundledManifestJson from '../../manifest.json';
import bundledAppIconDataUrl from '../../assets/app-icon.ico?inline';
import bundledReleaseManifestJson from '../../RELEASE_MANIFEST.json';
import bundledSha256SumsRaw from '../../SHA256SUMS?raw';
import type { RepoManifest } from '../components/ZkpVerifierSection';
import type { ZkProofBundle } from '../crypto/zkpVerifier';
import { decodeProofBytes } from '../crypto/zkpVerifier';
import {
  buildSelfContainedHtmlSnapshotFromDom,
  getEmbeddedAssetBytes,
  getEmbeddedAssetText,
  isEmbeddedExeMode,
} from './embeddedVault';

const BUNDLED_PROOF_RAW_LOADERS: Record<string, () => Promise<{ default: string }>> = {
  'proofs/01-custom-zkp-b8a27f70-332622b9.zkproof.json': () =>
    import('../../proofs/01-custom-zkp-b8a27f70-332622b9.zkproof.json?raw'),
  'proofs/02-custom-zkp-4c9182be-ec7b157a.zkproof.json': () =>
    import('../../proofs/02-custom-zkp-4c9182be-ec7b157a.zkproof.json?raw'),
  'proofs/03-custom-zkp-d5e0bd1e-a461f100.zkproof.json': () =>
    import('../../proofs/03-custom-zkp-d5e0bd1e-a461f100.zkproof.json?raw'),
  'proofs/04-custom-zkp-0b1a41b3-5ee4a656.zkproof.json': () =>
    import('../../proofs/04-custom-zkp-0b1a41b3-5ee4a656.zkproof.json?raw'),
  'proofs/05-custom-zkp-b1324b4e-3f69f46e.zkproof.json': () =>
    import('../../proofs/05-custom-zkp-b1324b4e-3f69f46e.zkproof.json?raw'),
};

function candidateUrls(relPath: string): string[] {
  const clean = relPath.replace(/^\.?\//, '');
  const urls = [`./${clean}`, `/${clean}`];
  if (typeof document !== 'undefined' && document.baseURI) {
    try {
      const resolved = new URL(clean, document.baseURI).toString();
      if (!urls.includes(resolved)) urls.push(resolved);
    } catch {
      // Ignore malformed baseURI
    }
  }
  return urls;
}

function decodeBase64DataUrl(dataUrl: string): Uint8Array {
  const commaIdx = dataUrl.indexOf(',');
  if (commaIdx < 0) {
    throw new Error('Invalid inlined binary data URI');
  }
  const b64 = dataUrl.slice(commaIdx + 1);
  const binStr = atob(b64);
  const out = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) {
    out[i] = binStr.charCodeAt(i) & 0xff;
  }
  return out;
}

function isValidIcoHeader(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 22 &&
    bytes[0] === 0x00 &&
    bytes[1] === 0x00 &&
    bytes[2] === 0x01 &&
    bytes[3] === 0x00
  );
}

export async function loadCanonicalManifest(): Promise<RepoManifest> {
  const embedded = getEmbeddedAssetText('manifest.json');
  if (embedded) {
    const parsed = JSON.parse(embedded) as RepoManifest;
    if (parsed && Array.isArray(parsed.proofs)) return parsed;
  }

  for (const url of candidateUrls('manifest.json')) {
    try {
      const resp = await fetch(url);
      if (!resp.ok) continue;
      const parsed = (await resp.json()) as Partial<RepoManifest>;
      if (parsed && parsed.schema === 'nist-seed-zkp-repo-manifest/v1' && Array.isArray(parsed.proofs)) {
        return parsed as RepoManifest;
      }
    } catch {
      // Try next candidate URL or bundled fallback
    }
  }
  return bundledManifestJson as unknown as RepoManifest;
}

export async function loadCanonicalProofRawBytes(repoPath: string): Promise<Uint8Array> {
  const normalized = repoPath.replace(/^\.?\//, '');
  const embedded = getEmbeddedAssetBytes(normalized);
  if (embedded && embedded.length > 32) {
    return embedded;
  }

  for (const url of candidateUrls(normalized)) {
    try {
      const resp = await fetch(url);
      if (!resp.ok) continue;
      const bytes = new Uint8Array(await resp.arrayBuffer());
      // Guard against SPA HTML fallback returning index.html with HTTP 200
      if (bytes.length > 32 && bytes[0] === 0x7b) {
        return bytes;
      }
    } catch {
      // Try next candidate URL or bundled fallback
    }
  }

  const loader = BUNDLED_PROOF_RAW_LOADERS[normalized];
  if (!loader) {
    throw new Error(`Unable to load proof artifact: ${normalized}`);
  }
  const mod = await loader();
  return new TextEncoder().encode(mod.default);
}

export async function loadCanonicalProofs(manifest: RepoManifest): Promise<ZkProofBundle[]> {
  const proofs: ZkProofBundle[] = [];
  for (const entry of manifest.proofs) {
    const rawBytes = await loadCanonicalProofRawBytes(entry.repoPath);
    proofs.push(decodeProofBytes(rawBytes) as ZkProofBundle);
  }
  return proofs;
}

export async function loadBundledAppIconBytes(): Promise<Uint8Array> {
  const embedded = getEmbeddedAssetBytes('assets/app-icon.ico');
  if (embedded && isValidIcoHeader(embedded)) {
    return embedded;
  }

  for (const url of candidateUrls('assets/app-icon.ico')) {
    try {
      const resp = await fetch(url);
      if (!resp.ok) continue;
      const bytes = new Uint8Array(await resp.arrayBuffer());
      if (isValidIcoHeader(bytes)) {
        return bytes;
      }
    } catch {
      // Try next candidate URL or bundled fallback
    }
  }

  if (typeof bundledAppIconDataUrl === 'string' && bundledAppIconDataUrl.startsWith('data:')) {
    const decoded = decodeBase64DataUrl(bundledAppIconDataUrl);
    if (isValidIcoHeader(decoded)) {
      return decoded;
    }
  }

  if (typeof bundledAppIconDataUrl === 'string' && bundledAppIconDataUrl.length > 0) {
    const resp = await fetch(bundledAppIconDataUrl);
    if (resp.ok) {
      const bytes = new Uint8Array(await resp.arrayBuffer());
      if (isValidIcoHeader(bytes)) return bytes;
    }
  }

  throw new Error('Unable to load bundled assets/app-icon.ico');
}

export async function loadOptionalPackageMeta<T = Record<string, unknown>>(): Promise<T | null> {
  const embedded = getEmbeddedAssetText('PACKAGE_META.json');
  if (embedded) {
    try {
      return JSON.parse(embedded) as T;
    } catch {
      // Continue
    }
  }
  for (const url of candidateUrls('PACKAGE_META.json')) {
    try {
      const resp = await fetch(url);
      if (!resp.ok) continue;
      const data = (await resp.json()) as T;
      if (data && typeof data === 'object') return data;
    } catch {
      // Optional metadata
    }
  }
  return null;
}

export async function loadCanonicalReleaseManifest<T>(): Promise<T> {
  const embedded = getEmbeddedAssetText('RELEASE_MANIFEST.json');
  if (embedded) {
    try {
      const parsed = JSON.parse(embedded) as Record<string, unknown>;
      if (parsed && Array.isArray(parsed.artifacts)) return parsed as T;
    } catch {
      // Continue
    }
  }
  for (const url of candidateUrls('RELEASE_MANIFEST.json')) {
    try {
      const resp = await fetch(url);
      if (!resp.ok) continue;
      const parsed = (await resp.json()) as Record<string, unknown>;
      if (parsed && Array.isArray(parsed.artifacts)) {
        return parsed as T;
      }
    } catch {
      // Fallback to bundled manifest
    }
  }
  return bundledReleaseManifestJson as unknown as T;
}

export async function loadCanonicalSha256Sums(): Promise<string> {
  const embedded = getEmbeddedAssetText('SHA256SUMS');
  if (embedded && embedded.includes('proof-of-nothing')) {
    return embedded;
  }
  for (const url of candidateUrls('SHA256SUMS')) {
    try {
      const resp = await fetch(url);
      if (!resp.ok) continue;
      const text = await resp.text();
      if (text && !text.trimStart().startsWith('<!') && text.includes('proof-of-nothing')) {
        return text;
      }
    } catch {
      // Fallback to bundled SHA256SUMS
    }
  }
  return bundledSha256SumsRaw;
}

export async function loadCanonicalArchivalRecord(): Promise<string> {
  const embedded = getEmbeddedAssetText('evidence/ARCHIVAL_RECORD.md');
  if (embedded) return embedded;

  for (const url of candidateUrls('evidence/ARCHIVAL_RECORD.md')) {
    try {
      const resp = await fetch(url);
      if (!resp.ok) continue;
      const text = await resp.text();
      if (text && !text.trimStart().startsWith('<!')) {
        return text;
      }
    } catch {
      // Fallback to bundled archival markdown
    }
  }
  const mod = await import('../../evidence/ARCHIVAL_RECORD.md?raw');
  return mod.default;
}

export async function loadCanonicalEvidenceManifestText(): Promise<string> {
  const embedded = getEmbeddedAssetText('evidence/EVIDENCE_MANIFEST.json');
  if (embedded) return embedded;

  for (const url of candidateUrls('evidence/EVIDENCE_MANIFEST.json')) {
    try {
      const resp = await fetch(url);
      if (!resp.ok) continue;
      const text = await resp.text();
      if (text && text.trimStart().startsWith('{')) {
        return text;
      }
    } catch {
      // Fallback to bundled evidence manifest
    }
  }
  const mod = await import('../../evidence/EVIDENCE_MANIFEST.json?raw');
  return mod.default;
}

/**
 * Loads the complete 1:1 standalone React GUI HTML (with inline IIFE JS,
 * inline CSS/fonts, and full embedded evidence + proof + SQLite WASM vault)
 * for direct compilation into a self-contained Windows PE32+ .exe.
 */
export async function loadStandalone1to1AppHtml(): Promise<string | null> {
  if (isEmbeddedExeMode()) {
    const snap = buildSelfContainedHtmlSnapshotFromDom();
    if (snap && snap.includes('window.__PON_EMBEDDED_ASSETS__')) {
      return snap;
    }
  }

  for (const url of candidateUrls('releases/proof-of-nothing-app-bundle.html')) {
    try {
      const resp = await fetch(url);
      if (!resp.ok) continue;
      const html = await resp.text();
      if (
        html.length > 500_000 &&
        html.includes('window.__PON_EMBEDDED_ASSETS__') &&
        (html.includes('<!DOCTYPE html>') || html.includes('<!doctype html>'))
      ) {
        return html;
      }
    } catch {
      // Try next URL
    }
  }
  return null;
}
