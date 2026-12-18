import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  compileWindowsPe64Exe,
  computePeImageChecksum,
  verifyWindowsPe64Exe,
} from './winExeCompiler';

const ROOT = process.cwd();
const ICON_PATH = path.join(ROOT, 'assets', 'app-icon.ico');
const APP_BUNDLE_HTML_PATH = path.join(ROOT, 'releases', 'proof-of-nothing-app-bundle.html');
const STANDALONE_HTML_PATH = path.join(ROOT, 'PROOF-OF-NOTHING.html');

function loadRealIcon(): Uint8Array {
  const buf = fs.readFileSync(ICON_PATH);
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function loadRealHtml(): string {
  if (fs.existsSync(APP_BUNDLE_HTML_PATH)) {
    return fs.readFileSync(APP_BUNDLE_HTML_PATH, 'utf8');
  }
  if (fs.existsSync(STANDALONE_HTML_PATH)) {
    return fs.readFileSync(STANDALONE_HTML_PATH, 'utf8');
  }
  return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>PROOF-OF-NOTHING</title></head><body><h1>PROOF-OF-NOTHING Standalone GUI Verifier</h1></body></html>';
}

describe('Built-in PE32+ Windows x64 .exe Compiler', () => {
  it('compiles a standards-compliant PE32+ AMD64 WINDOWS_GUI executable with icon & full HTML GUI', () => {
    const iconBytes = loadRealIcon();
    const html = loadRealHtml();

    const compiled = compileWindowsPe64Exe({
      embeddedHtml: html,
      iconIcoBytes: iconBytes,
      extractedHtmlFilename: 'PROOF-OF-NOTHING-GUI.html',
      timestampSeconds: 1797552000,
    });

    assert.ok(compiled.byteLength > html.length, 'EXE must contain full embedded HTML GUI');
    assert.equal(compiled.exeBytes[0], 0x4d, 'DOS magic M');
    assert.equal(compiled.exeBytes[1], 0x5a, 'DOS magic Z');
    assert.equal(compiled.entryPointRvaHex, '0x00001000');
    assert.ok(compiled.embeddedIconImages >= 1, 'At least one icon image embedded');
    assert.deepEqual(
      compiled.sections.map((s) => s.name),
      ['.text', '.rdata', '.rsrc', '.data']
    );

    const report = verifyWindowsPe64Exe(compiled.exeBytes);
    assert.equal(report.valid, true, `Verification failed: ${report.error ?? 'unknown'}`);
    assert.equal(report.dosMagicOk, true);
    assert.equal(report.peSignatureOk, true);
    assert.equal(report.machineAmd64Ok, true);
    assert.equal(report.optionalPe32PlusOk, true);
    assert.equal(report.subsystemGuiOk, true);
    assert.equal(report.checksumOk, true);
    assert.equal(report.importsOk, true);
    assert.equal(report.iconResourceOk, true);
    assert.equal(report.payloadIntactOk, true);
    assert.deepEqual(report.importedDlls, ['KERNEL32.dll', 'SHELL32.dll']);
    assert.equal(report.headerChecksumHex, report.computedChecksumHex);
  });

  it('produces bit-for-bit deterministic output for identical inputs', () => {
    const iconBytes = loadRealIcon();
    const html =
      '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Deterministic Build</title></head><body><main>PROOF-OF-NOTHING Deterministic PE32+ Payload</main></body></html>';

    const a = compileWindowsPe64Exe({
      embeddedHtml: html,
      iconIcoBytes: iconBytes,
      extractedHtmlFilename: 'PROOF-OF-NOTHING-GUI.html',
      timestampSeconds: 1797552000,
    });
    const b = compileWindowsPe64Exe({
      embeddedHtml: html,
      iconIcoBytes: iconBytes,
      extractedHtmlFilename: 'PROOF-OF-NOTHING-GUI.html',
      timestampSeconds: 1797552000,
    });

    assert.equal(a.sha256Hex, b.sha256Hex);
    assert.equal(a.blake3Hex, b.blake3Hex);
    assert.equal(a.peChecksumHex, b.peChecksumHex);
    assert.deepEqual(a.exeBytes, b.exeBytes);
  });

  it('rejects any single-bit modification via Win32 PE CheckSum verification', () => {
    const iconBytes = loadRealIcon();
    const html =
      '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Tamper Test</title></head><body><main>PROOF-OF-NOTHING Tamper Verification Payload</main></body></html>';

    const compiled = compileWindowsPe64Exe({
      embeddedHtml: html,
      iconIcoBytes: iconBytes,
    });

    const tampered = new Uint8Array(compiled.exeBytes);
    // Flip 1 bit inside the embedded HTML payload in .data
    const flipIdx = tampered.length - 64;
    tampered[flipIdx] ^= 0x01;

    const report = verifyWindowsPe64Exe(tampered);
    assert.equal(report.valid, false);
    assert.equal(report.checksumOk, false);
    assert.notEqual(report.headerChecksumHex, report.computedChecksumHex);

    // Confirm standalone checksum helper matches
    const dv = new DataView(tampered.buffer);
    const peOff = dv.getUint32(0x3c, true);
    const checksumOff = peOff + 4 + 20 + 64;
    const recomputed = computePeImageChecksum(tampered, checksumOff);
    assert.equal('0x' + recomputed.toString(16).padStart(8, '0'), report.computedChecksumHex);
  });
});
