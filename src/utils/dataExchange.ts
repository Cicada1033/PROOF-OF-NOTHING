import initSqlJs, { type SqlJsStatic } from 'sql.js';
import { analyzeAll14MinghuaSeeds } from '../crypto/comparativeMath';
import { ARCHITECT_BTC_ADDRESS, ARCHITECT_HANDLE } from '../crypto/btcAddress';
import { MERKLE_ROOT_SHA256 } from '../crypto/keyOwnershipProof';
import { canonicalStringify } from '../crypto/receipts';
import { sha256Hex } from '../crypto/primitives';
import { getEmbeddedAssetBytes } from './embeddedVault';

export interface AuditRecordRow {
  recordId: string;
  category: 'minghuaqu-seed-audit' | 'zkp-proof-audit';
  identifier: string;
  standardOrBundle: string;
  hexFingerprint: string;
  verdict: 'FAIL' | 'PASS';
  verifiedRoundsOrBits: number;
  sha256Digest: string;
  notes: string;
}

export interface AuditDatasetExport {
  schema: 'proof-of-nothing-audit-dataset/v1';
  repository: 'sha-256';
  architect: string;
  btcTipAddress: string;
  merkleRootSha256: string;
  recordCount: number;
  datasetSha256: string;
  records: AuditRecordRow[];
}

export interface ZkpSummaryInput {
  proofId: string;
  targetDigestHex: string;
  roundsCount: number;
  fileSha256: string;
  valid: boolean;
}

const CSV_HEADERS: Array<keyof AuditRecordRow> = [
  'recordId',
  'category',
  'identifier',
  'standardOrBundle',
  'hexFingerprint',
  'verdict',
  'verifiedRoundsOrBits',
  'sha256Digest',
  'notes',
];

let cachedSqlJs: Promise<SqlJsStatic> | null = null;

async function getSqlJs(): Promise<SqlJsStatic> {
  if (!cachedSqlJs) {
    const embeddedWasm = getEmbeddedAssetBytes('assets/sql-wasm-browser.wasm');
    if (embeddedWasm) {
      const ab = new ArrayBuffer(embeddedWasm.byteLength);
      new Uint8Array(ab).set(embeddedWasm);
      cachedSqlJs = initSqlJs({ wasmBinary: ab });
    } else {
      cachedSqlJs = initSqlJs({
        locateFile: (file: string) => {
          if (typeof window === 'undefined') {
            return `node_modules/sql.js/dist/${file}`;
          }
          return './assets/sql-wasm-browser.wasm';
        },
      });
    }
  }
  return cachedSqlJs;
}

/**
 * Builds the canonical, deterministic dataset of real cryptographic audit rows
 * (all 14 ANSI X9.62 MinghuaQu seed failures + verified Cicada1033 ZKP proofs).
 * Contains zero mock or simulated balances.
 */
export function buildCanonicalAuditDataset(
  zkpSummaries: ZkpSummaryInput[] = []
): AuditDatasetExport {
  const minghua = analyzeAll14MinghuaSeeds();
  const records: AuditRecordRow[] = minghua.audits.map((a, idx) => ({
    recordId: `MQ-${String(idx + 1).padStart(2, '0')}`,
    category: 'minghuaqu-seed-audit',
    identifier: a.curve,
    standardOrBundle: `ANSI X9.62 (${a.oid})`,
    hexFingerprint: a.seedHex,
    verdict: a.overallVerified ? 'PASS' : 'FAIL',
    verifiedRoundsOrBits: a.injectedBitCount,
    sha256Digest: sha256Hex(new TextEncoder().encode(`${a.curve}|${a.seedHex}`)),
    notes: `${a.alignment}; embeds "${a.decodedName}" (${a.injectedBitCount} bits); random odds 10^${a.singleSeedOddsLog10.toFixed(2)}`,
  }));

  for (let i = 0; i < zkpSummaries.length; i++) {
    const z = zkpSummaries[i];
    records.push({
      recordId: `ZKP-${String(i + 1).padStart(2, '0')}`,
      category: 'zkp-proof-audit',
      identifier: z.proofId,
      standardOrBundle: 'zkbundle-5p-142464f48e',
      hexFingerprint: z.targetDigestHex,
      verdict: z.valid ? 'PASS' : 'FAIL',
      verifiedRoundsOrBits: z.roundsCount,
      sha256Digest: z.fileSha256,
      notes: `ZKBoo ${z.roundsCount}-round MPC + NIST P-256 Pedersen Sigma (0 bytes leaked)`,
    });
  }

  const datasetSha256 = sha256Hex(new TextEncoder().encode(canonicalStringify(records)));
  return {
    schema: 'proof-of-nothing-audit-dataset/v1',
    repository: 'sha-256',
    architect: ARCHITECT_HANDLE,
    btcTipAddress: ARCHITECT_BTC_ADDRESS,
    merkleRootSha256: MERKLE_ROOT_SHA256,
    recordCount: records.length,
    datasetSha256,
    records,
  };
}

// ============================================================================
// JSON Exporter & Strict Typed Importer
// ============================================================================

export function exportAuditJson(dataset: AuditDatasetExport): string {
  return JSON.stringify(dataset, null, 2) + '\n';
}

export function importAuditJson(jsonText: string): AuditDatasetExport {
  const parsed = JSON.parse(jsonText) as Partial<AuditDatasetExport>;
  if (!parsed || parsed.schema !== 'proof-of-nothing-audit-dataset/v1') {
    throw new Error('Invalid JSON dataset schema (expected proof-of-nothing-audit-dataset/v1)');
  }
  if (!Array.isArray(parsed.records) || parsed.records.length === 0) {
    throw new Error('JSON dataset contains no audit records');
  }
  const validated: AuditRecordRow[] = parsed.records.map((r, idx) => validateRow(r, idx));
  const recomputedSha = sha256Hex(new TextEncoder().encode(canonicalStringify(validated)));
  if (parsed.datasetSha256 && parsed.datasetSha256 !== recomputedSha) {
    throw new Error('JSON dataset SHA-256 integrity mismatch');
  }
  return {
    schema: 'proof-of-nothing-audit-dataset/v1',
    repository: 'sha-256',
    architect: parsed.architect ?? ARCHITECT_HANDLE,
    btcTipAddress: parsed.btcTipAddress ?? ARCHITECT_BTC_ADDRESS,
    merkleRootSha256: parsed.merkleRootSha256 ?? MERKLE_ROOT_SHA256,
    recordCount: validated.length,
    datasetSha256: recomputedSha,
    records: validated,
  };
}

function validateRow(raw: unknown, idx: number): AuditRecordRow {
  const r = raw as Record<string, unknown>;
  if (!r || typeof r !== 'object') {
    throw new Error(`Row ${idx} is not an object`);
  }
  const category = r.category;
  if (category !== 'minghuaqu-seed-audit' && category !== 'zkp-proof-audit') {
    throw new Error(`Row ${idx} has invalid category "${String(category)}"`);
  }
  const verdict = r.verdict;
  if (verdict !== 'PASS' && verdict !== 'FAIL') {
    throw new Error(`Row ${idx} has invalid verdict "${String(verdict)}"`);
  }
  const numericVal = Number(r.verifiedRoundsOrBits);
  if (!Number.isFinite(numericVal) || numericVal < 0) {
    throw new Error(`Row ${idx} has invalid verifiedRoundsOrBits`);
  }
  return {
    recordId: String(r.recordId ?? '').trim(),
    category,
    identifier: String(r.identifier ?? '').trim(),
    standardOrBundle: String(r.standardOrBundle ?? '').trim(),
    hexFingerprint: String(r.hexFingerprint ?? '').trim(),
    verdict,
    verifiedRoundsOrBits: numericVal,
    sha256Digest: String(r.sha256Digest ?? '').trim(),
    notes: String(r.notes ?? '').trim(),
  };
}

// ============================================================================
// RFC 4180 CSV Exporter & Importer
// ============================================================================

function escapeCsvCell(value: string | number): string {
  const s = String(value);
  if (/[",\r\n]/.test(s)) {
    return '"' + s.replace(/"/g, '""') + '"';
  }
  return s;
}

export function exportAuditCsv(dataset: AuditDatasetExport): string {
  const lines = [CSV_HEADERS.join(',')];
  for (const row of dataset.records) {
    lines.push(CSV_HEADERS.map((col) => escapeCsvCell(row[col])).join(','));
  }
  return lines.join('\n') + '\n';
}

function parseCsvLines(csvText: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < csvText.length; i++) {
    const ch = csvText[i];
    if (inQuotes) {
      if (ch === '"') {
        if (csvText[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      // handled on \n
    } else if (ch === '\n') {
      row.push(field);
      if (row.some((c) => c.length > 0)) rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    if (row.some((c) => c.length > 0)) rows.push(row);
  }
  return rows;
}

export function importAuditCsv(csvText: string): AuditDatasetExport {
  const matrix = parseCsvLines(csvText);
  if (matrix.length < 2) {
    throw new Error('CSV must contain a header row and at least one audit record');
  }
  const header = matrix[0].map((h) => h.trim());
  for (const expected of CSV_HEADERS) {
    if (!header.includes(expected)) {
      throw new Error(`Missing required CSV column "${expected}"`);
    }
  }
  const records: AuditRecordRow[] = [];
  for (let r = 1; r < matrix.length; r++) {
    const cols = matrix[r];
    const obj: Record<string, string> = {};
    header.forEach((h, i) => {
      obj[h] = cols[i] ?? '';
    });
    records.push(validateRow(obj, r - 1));
  }
  const datasetSha256 = sha256Hex(new TextEncoder().encode(canonicalStringify(records)));
  return {
    schema: 'proof-of-nothing-audit-dataset/v1',
    repository: 'sha-256',
    architect: ARCHITECT_HANDLE,
    btcTipAddress: ARCHITECT_BTC_ADDRESS,
    merkleRootSha256: MERKLE_ROOT_SHA256,
    recordCount: records.length,
    datasetSha256,
    records,
  };
}

// ============================================================================
// Genuine SQLite 3.x Binary Database Exporter & Importer (sql.js WebAssembly)
// ============================================================================

export async function exportAuditSqlite(dataset: AuditDatasetExport): Promise<Uint8Array> {
  const SQL = await getSqlJs();
  const db = new SQL.Database();
  try {
    db.run(`
      CREATE TABLE audit_metadata (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE audit_records (
        record_id TEXT PRIMARY KEY,
        category TEXT NOT NULL,
        identifier TEXT NOT NULL,
        standard_or_bundle TEXT NOT NULL,
        hex_fingerprint TEXT NOT NULL,
        verdict TEXT NOT NULL,
        verified_rounds_or_bits INTEGER NOT NULL,
        sha256_digest TEXT NOT NULL,
        notes TEXT NOT NULL
      );
    `);

    const metaStmt = db.prepare('INSERT INTO audit_metadata (key, value) VALUES (?, ?)');
    const metaEntries: Array<[string, string]> = [
      ['schema', dataset.schema],
      ['repository', dataset.repository],
      ['architect', dataset.architect],
      ['btc_tip_address', dataset.btcTipAddress],
      ['merkle_root_sha256', dataset.merkleRootSha256],
      ['dataset_sha256', dataset.datasetSha256],
    ];
    for (const [k, v] of metaEntries) {
      metaStmt.run([k, v]);
    }
    metaStmt.free();

    const rowStmt = db.prepare(`
      INSERT INTO audit_records (
        record_id, category, identifier, standard_or_bundle,
        hex_fingerprint, verdict, verified_rounds_or_bits, sha256_digest, notes
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const r of dataset.records) {
      rowStmt.run([
        r.recordId,
        r.category,
        r.identifier,
        r.standardOrBundle,
        r.hexFingerprint,
        r.verdict,
        r.verifiedRoundsOrBits,
        r.sha256Digest,
        r.notes,
      ]);
    }
    rowStmt.free();

    return db.export();
  } finally {
    db.close();
  }
}

export async function importAuditSqlite(bytes: Uint8Array): Promise<AuditDatasetExport> {
  if (bytes.length < 16) {
    throw new Error('File too small to be a valid SQLite 3 database');
  }
  const magic = new TextDecoder().decode(bytes.subarray(0, 15));
  if (magic !== 'SQLite format 3') {
    throw new Error('Invalid SQLite 3 header magic (expected "SQLite format 3")');
  }

  const SQL = await getSqlJs();
  const db = new SQL.Database(bytes);
  try {
    const metaMap = new Map<string, string>();
    const metaRes = db.exec('SELECT key, value FROM audit_metadata');
    if (metaRes.length > 0) {
      for (const row of metaRes[0].values) {
        metaMap.set(String(row[0]), String(row[1]));
      }
    }

    const recRes = db.exec(`
      SELECT record_id, category, identifier, standard_or_bundle,
             hex_fingerprint, verdict, verified_rounds_or_bits, sha256_digest, notes
      FROM audit_records
      ORDER BY record_id ASC
    `);
    if (recRes.length === 0 || recRes[0].values.length === 0) {
      throw new Error('SQLite database contains no rows in audit_records');
    }

    const records: AuditRecordRow[] = recRes[0].values.map((vals, idx) =>
      validateRow(
        {
          recordId: vals[0],
          category: vals[1],
          identifier: vals[2],
          standardOrBundle: vals[3],
          hexFingerprint: vals[4],
          verdict: vals[5],
          verifiedRoundsOrBits: vals[6],
          sha256Digest: vals[7],
          notes: vals[8],
        },
        idx
      )
    );

    const recomputedSha = sha256Hex(new TextEncoder().encode(canonicalStringify(records)));
    const storedSha = metaMap.get('dataset_sha256');
    if (storedSha && storedSha !== recomputedSha) {
      throw new Error('SQLite audit_metadata dataset_sha256 integrity mismatch');
    }

    return {
      schema: 'proof-of-nothing-audit-dataset/v1',
      repository: 'sha-256',
      architect: metaMap.get('architect') ?? ARCHITECT_HANDLE,
      btcTipAddress: metaMap.get('btc_tip_address') ?? ARCHITECT_BTC_ADDRESS,
      merkleRootSha256: metaMap.get('merkle_root_sha256') ?? MERKLE_ROOT_SHA256,
      recordCount: records.length,
      datasetSha256: recomputedSha,
      records,
    };
  } finally {
    db.close();
  }
}
