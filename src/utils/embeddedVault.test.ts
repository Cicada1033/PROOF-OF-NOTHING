import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildStoredZipArchive, computeCrc32 } from './embeddedVault';

describe('Embedded Asset Vault & PKZIP Builder', () => {
  it('computes standard IEEE 802.3 CRC-32 ("123456789" === 0xCBF43926)', () => {
    const digest = computeCrc32(new TextEncoder().encode('123456789'));
    assert.equal(digest, 0xcbf43926);
  });

  it('builds a valid PKZIP archive verified by Python zipfile.testzip()', () => {
    const entries = [
      { name: 'manifest.json', bytes: new TextEncoder().encode('{"ok":true,"proofs":5}\n') },
      { name: 'evidence/ARCHIVAL_RECORD.md', bytes: new TextEncoder().encode('# PROOF-OF-NOTHING\nArchitect: iO33\n') },
      { name: 'assets/sample.bin', bytes: new Uint8Array([0x00, 0x01, 0x02, 0xff, 0xfe, 0x4d, 0x5a]) },
    ];
    const zipBytes = buildStoredZipArchive(entries);
    assert.equal(zipBytes[0], 0x50); // 'P'
    assert.equal(zipBytes[1], 0x4b); // 'K'
    assert.equal(zipBytes[2], 0x03);
    assert.equal(zipBytes[3], 0x04);

    const tmpZip = path.join(os.tmpdir(), `pon-zip-test-${process.pid}.zip`);
    try {
      fs.writeFileSync(tmpZip, zipBytes);
      const out = execFileSync(
        'python3',
        [
          '-c',
          `import zipfile, sys; zf = zipfile.ZipFile(sys.argv[1]); assert zf.testzip() is None; print(",".join(zf.namelist())); print(len(zf.read("assets/sample.bin")))`,
          tmpZip,
        ],
        { encoding: 'utf8' }
      ).trim();
      const lines = out.split('\n');
      assert.equal(lines[0], 'manifest.json,evidence/ARCHIVAL_RECORD.md,assets/sample.bin');
      assert.equal(lines[1], '7');
    } finally {
      fs.rmSync(tmpZip, { force: true });
    }
  });
});
