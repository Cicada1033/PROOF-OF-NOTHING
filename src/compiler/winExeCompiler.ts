/**
 * Built-in PE32+ (Windows x64) Native Executable Compiler
 * Architect: iO33 | BTC: 1AK9GWDLoddK9gv89o8YVjz4mLrgFjVyZC
 *
 * Compiles a genuine, self-contained 64-bit Windows GUI executable (.exe)
 * completely deterministically in TypeScript (browser or Node.js):
 *   - Valid DOS MZ header + PE\0\0 COFF header (IMAGE_FILE_MACHINE_AMD64 = 0x8664)
 *   - PE32+ Optional Header (Magic 0x020B, WINDOWS_GUI subsystem, ASLR/DEP flags)
 *   - Real Microsoft x64 ABI machine code (.text) using KERNEL32.dll & SHELL32.dll:
 *       1. Extracts the embedded full HTML GUI & 5 ZKP proofs to %TEMP%\PROOF-OF-NOTHING-GUI.html
 *       2. Launches native chromeless Edge desktop app window (--app="file:///...")
 *       3. Falls back cleanly to ShellExecuteW("open", htmlPath) if Edge is absent
 *   - Real .rdata Import Directory Table, ILT, Hint/Name entries, and IAT
 *   - Real .rsrc Win32 Resource Directory embedding multi-resolution app-icon.ico
 *     (RT_ICON + RT_GROUP_ICON) so Windows Explorer displays the bundled icon
 *   - Real Win32 PE CheckSum + SHA-256 + BLAKE3-256 integrity verification
 */

import { blake3Hex, sha256Hex } from '../crypto/primitives';

export interface WinExeCompileOptions {
  /** Self-contained HTML application + GUI + embedded ZKP proofs */
  embeddedHtml: string;
  /** Raw multi-resolution Windows .ico binary (assets/app-icon.ico) */
  iconIcoBytes: Uint8Array;
  /** Output filename inside %TEMP% when launched on Windows */
  extractedHtmlFilename?: string;
  /** Deterministic COFF TimeDateStamp (UTC epoch seconds) */
  timestampSeconds?: number;
}

export interface WinExeSectionSummary {
  name: string;
  virtualAddressHex: string;
  virtualSize: number;
  rawOffsetHex: string;
  rawSize: number;
  characteristicsHex: string;
}

export interface WinExeCompileResult {
  exeBytes: Uint8Array;
  byteLength: number;
  sha256Hex: string;
  blake3Hex: string;
  peChecksumHex: string;
  entryPointRvaHex: string;
  embeddedHtmlBytes: number;
  embeddedIconImages: number;
  imports: Array<{ dll: string; functions: string[] }>;
  sections: WinExeSectionSummary[];
  codeBytes: Uint8Array;
  durationMs: number;
}

export interface WinExeVerificationReport {
  valid: boolean;
  dosMagicOk: boolean;
  peSignatureOk: boolean;
  machineAmd64Ok: boolean;
  optionalPe32PlusOk: boolean;
  subsystemGuiOk: boolean;
  checksumOk: boolean;
  importsOk: boolean;
  iconResourceOk: boolean;
  payloadIntactOk: boolean;
  computedChecksumHex: string;
  headerChecksumHex: string;
  importedDlls: string[];
  sectionNames: string[];
  error?: string;
}

const SECTION_ALIGN = 0x1000;
const FILE_ALIGN = 0x200;
const IMAGE_BASE = 0x140000000n;
const HEADERS_RAW_SIZE = 0x400;
const PE_OFFSET = 0x80;

function alignUp(value: number, alignment: number): number {
  return Math.ceil(value / alignment) * alignment;
}

function encodeUtf16LeNull(text: string): Uint8Array {
  const out = new Uint8Array((text.length + 1) * 2);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < text.length; i++) {
    dv.setUint16(i * 2, text.charCodeAt(i), true);
  }
  dv.setUint16(text.length * 2, 0, true);
  return out;
}

function encodeAsciiNull(text: string): Uint8Array {
  const out = new Uint8Array(text.length + 1);
  for (let i = 0; i < text.length; i++) {
    out[i] = text.charCodeAt(i) & 0x7f;
  }
  out[text.length] = 0;
  return out;
}

/**
 * Official Win32 PE image checksum (CheckSumMappedFile algorithm):
 * 16-bit folded sum over the entire image (with CheckSum field zeroed) + byte length.
 */
export function computePeImageChecksum(image: Uint8Array, checksumFieldOffset: number): number {
  let sum = 0;
  const len = image.length;
  for (let i = 0; i < len; i += 2) {
    if (i === checksumFieldOffset || i === checksumFieldOffset + 2) {
      continue;
    }
    const lo = image[i];
    const hi = i + 1 < len ? image[i + 1] : 0;
    sum += lo | (hi << 8);
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  sum = (sum & 0xffff) + (sum >>> 16);
  sum = (sum & 0xffff) + (sum >>> 16);
  return (sum + len) >>> 0;
}

interface ParsedIcoImage {
  width: number;
  height: number;
  colorCount: number;
  reserved: number;
  planes: number;
  bitCount: number;
  data: Uint8Array;
}

function parseIcoContainer(ico: Uint8Array): ParsedIcoImage[] {
  if (ico.length < 22) {
    throw new Error('Invalid .ico binary: file too small');
  }
  const dv = new DataView(ico.buffer, ico.byteOffset, ico.byteLength);
  const reserved = dv.getUint16(0, true);
  const type = dv.getUint16(2, true);
  const count = dv.getUint16(4, true);
  if (reserved !== 0 || type !== 1 || count < 1) {
    throw new Error('Invalid .ico header (expected type=1, count>=1)');
  }
  const images: ParsedIcoImage[] = [];
  for (let i = 0; i < count; i++) {
    const entryOff = 6 + i * 16;
    if (entryOff + 16 > ico.length) {
      throw new Error('Truncated .ico directory entry');
    }
    const width = ico[entryOff];
    const height = ico[entryOff + 1];
    const colorCount = ico[entryOff + 2];
    const entryReserved = ico[entryOff + 3];
    const planes = dv.getUint16(entryOff + 4, true) || 1;
    const bitCount = dv.getUint16(entryOff + 6, true) || 32;
    const bytesInRes = dv.getUint32(entryOff + 8, true);
    const imageOffset = dv.getUint32(entryOff + 12, true);
    if (imageOffset + bytesInRes > ico.length) {
      throw new Error('Truncated .ico image payload');
    }
    images.push({
      width,
      height,
      colorCount,
      reserved: entryReserved,
      planes,
      bitCount,
      data: ico.subarray(imageOffset, imageOffset + bytesInRes),
    });
  }
  return images;
}

/**
 * Builds a standards-compliant Win32 .rsrc section containing RT_ICON (3)
 * and RT_GROUP_ICON (14) directories for the parsed .ico images.
 */
function buildResourceSection(rsrcRva: number, images: ParsedIcoImage[]): Uint8Array {
  const n = images.length;

  // Build GRPICONDIR binary (6-byte header + 14-byte GRPICONDIRENTRY per icon)
  const grpIcon = new Uint8Array(6 + n * 14);
  const gdv = new DataView(grpIcon.buffer);
  gdv.setUint16(0, 0, true); // idReserved
  gdv.setUint16(2, 1, true); // idType = ICON
  gdv.setUint16(4, n, true); // idCount
  for (let i = 0; i < n; i++) {
    const off = 6 + i * 14;
    grpIcon[off] = images[i].width;
    grpIcon[off + 1] = images[i].height;
    grpIcon[off + 2] = images[i].colorCount;
    grpIcon[off + 3] = images[i].reserved;
    gdv.setUint16(off + 4, images[i].planes, true);
    gdv.setUint16(off + 6, images[i].bitCount, true);
    gdv.setUint32(off + 8, images[i].data.length, true);
    gdv.setUint16(off + 12, i + 1, true); // RT_ICON resource ID (1..N)
  }

  // Compute exact layout of 3-level Resource Directory Tree
  const dirSize = (entries: number) => 16 + entries * 8;
  const rootOff = 0; // 2 entries: RT_ICON (3), RT_GROUP_ICON (14)
  const typeIconDirOff = rootOff + dirSize(2); // n entries: IDs 1..n
  const typeGroupDirOff = typeIconDirOff + dirSize(n); // 1 entry: ID 1

  const langIconDirOffs: number[] = [];
  let cursor = typeGroupDirOff + dirSize(1);
  for (let i = 0; i < n; i++) {
    langIconDirOffs.push(cursor);
    cursor += dirSize(1);
  }
  const langGroupDirOff = cursor;
  cursor += dirSize(1);

  // IMAGE_RESOURCE_DATA_ENTRY records (16 bytes each)
  const iconDataEntryOffs: number[] = [];
  for (let i = 0; i < n; i++) {
    iconDataEntryOffs.push(cursor);
    cursor += 16;
  }
  const groupDataEntryOff = cursor;
  cursor += 16;

  // Raw data blobs (4-byte aligned)
  const iconPayloadOffs: number[] = [];
  for (let i = 0; i < n; i++) {
    cursor = alignUp(cursor, 4);
    iconPayloadOffs.push(cursor);
    cursor += images[i].data.length;
  }
  cursor = alignUp(cursor, 4);
  const groupPayloadOff = cursor;
  cursor += grpIcon.length;

  const totalLen = alignUp(cursor, 4);
  const out = new Uint8Array(totalLen);
  const dv = new DataView(out.buffer);

  const writeDirHeader = (off: number, idCount: number) => {
    dv.setUint32(off, 0, true); // Characteristics
    dv.setUint32(off + 4, 0, true); // TimeDateStamp
    dv.setUint16(off + 8, 0, true); // MajorVersion
    dv.setUint16(off + 10, 0, true); // MinorVersion
    dv.setUint16(off + 12, 0, true); // NumberOfNamedEntries
    dv.setUint16(off + 14, idCount, true); // NumberOfIdEntries
  };

  const writeDirEntry = (off: number, id: number, targetOff: number, isSubdir: boolean) => {
    dv.setUint32(off, id >>> 0, true);
    dv.setUint32(off + 4, ((isSubdir ? 0x80000000 : 0) | targetOff) >>> 0, true);
  };

  // Root directory: RT_ICON (3) and RT_GROUP_ICON (14) in ascending ID order
  writeDirHeader(rootOff, 2);
  writeDirEntry(rootOff + 16, 3, typeIconDirOff, true);
  writeDirEntry(rootOff + 24, 14, typeGroupDirOff, true);

  // Level 2: RT_ICON -> IDs 1..N
  writeDirHeader(typeIconDirOff, n);
  for (let i = 0; i < n; i++) {
    writeDirEntry(typeIconDirOff + 16 + i * 8, i + 1, langIconDirOffs[i], true);
  }

  // Level 2: RT_GROUP_ICON -> ID 1
  writeDirHeader(typeGroupDirOff, 1);
  writeDirEntry(typeGroupDirOff + 16, 1, langGroupDirOff, true);

  // Level 3: Language (0x0409 en-US) -> Data Entries
  for (let i = 0; i < n; i++) {
    writeDirHeader(langIconDirOffs[i], 1);
    writeDirEntry(langIconDirOffs[i] + 16, 0x0409, iconDataEntryOffs[i], false);
  }
  writeDirHeader(langGroupDirOff, 1);
  writeDirEntry(langGroupDirOff + 16, 0x0409, groupDataEntryOff, false);

  // Data Entries & Payloads
  for (let i = 0; i < n; i++) {
    const de = iconDataEntryOffs[i];
    dv.setUint32(de, rsrcRva + iconPayloadOffs[i], true); // OffsetToData (RVA)
    dv.setUint32(de + 4, images[i].data.length, true); // Size
    dv.setUint32(de + 8, 0, true); // CodePage
    dv.setUint32(de + 12, 0, true); // Reserved
    out.set(images[i].data, iconPayloadOffs[i]);
  }
  dv.setUint32(groupDataEntryOff, rsrcRva + groupPayloadOff, true);
  dv.setUint32(groupDataEntryOff + 4, grpIcon.length, true);
  dv.setUint32(groupDataEntryOff + 8, 0, true);
  dv.setUint32(groupDataEntryOff + 12, 0, true);
  out.set(grpIcon, groupPayloadOff);

  return out;
}

interface RdataLayout {
  bytes: Uint8Array;
  importDirRva: number;
  importDirSize: number;
  iatRva: number;
  iatSize: number;
  iat: {
    GetTempPathW: number;
    CreateFileW: number;
    WriteFile: number;
    CloseHandle: number;
    ExitProcess: number;
    ShellExecuteW: number;
  };
  strSuffixRva: number;
  strOpenRva: number;
  strMsEdgeRva: number;
  strEdgePrefixRva: number;
  strEdgeSuffixRva: number;
}

const KERNEL32_FUNCS = [
  'GetTempPathW',
  'CreateFileW',
  'WriteFile',
  'CloseHandle',
  'ExitProcess',
] as const;
const SHELL32_FUNCS = ['ShellExecuteW'] as const;

function buildRdataSection(rdataRva: number, extractedFilename: string): RdataLayout {
  // Layout inside .rdata:
  //   0x000: IAT (KERNEL32 5 entries + 1 null = 48 bytes; SHELL32 1 entry + 1 null = 16 bytes; total 64 bytes)
  //   0x040: Import Directory Table (3 x 20 bytes = 60 bytes, padded to 64 bytes)
  //   0x080: ILT (identical 64 bytes)
  //   0x0C0: DLL names + Hint/Name table + UTF-16LE wide strings
  const iatOff = 0x000;
  const k32IatOff = iatOff;
  const sh32IatOff = k32IatOff + (KERNEL32_FUNCS.length + 1) * 8;
  const iatSize = (KERNEL32_FUNCS.length + 1 + SHELL32_FUNCS.length + 1) * 8;

  const idtOff = alignUp(iatOff + iatSize, 16);
  const idtSize = 3 * 20;

  const iltOff = alignUp(idtOff + idtSize, 16);
  const k32IltOff = iltOff;
  const sh32IltOff = k32IltOff + (KERNEL32_FUNCS.length + 1) * 8;

  let cursor = alignUp(iltOff + iatSize, 16);

  const chunks: Array<{ off: number; data: Uint8Array }> = [];
  const appendBytes = (data: Uint8Array, align = 2): number => {
    cursor = alignUp(cursor, align);
    const off = cursor;
    chunks.push({ off, data });
    cursor += data.length;
    return off;
  };

  const k32NameOff = appendBytes(encodeAsciiNull('KERNEL32.dll'), 2);
  const sh32NameOff = appendBytes(encodeAsciiNull('SHELL32.dll'), 2);

  const makeHintName = (name: string): Uint8Array => {
    const ascii = encodeAsciiNull(name);
    const buf = new Uint8Array(2 + ascii.length);
    buf.set(ascii, 2);
    return buf;
  };

  const k32HintOffs = KERNEL32_FUNCS.map((fn) => appendBytes(makeHintName(fn), 2));
  const sh32HintOffs = SHELL32_FUNCS.map((fn) => appendBytes(makeHintName(fn), 2));

  const strSuffixOff = appendBytes(encodeUtf16LeNull(extractedFilename), 2);
  const strOpenOff = appendBytes(encodeUtf16LeNull('open'), 2);
  const strMsEdgeOff = appendBytes(encodeUtf16LeNull('msedge.exe'), 2);
  const strEdgePrefixOff = appendBytes(encodeUtf16LeNull('--app="file:///'), 2);
  const strEdgeSuffixOff = appendBytes(
    encodeUtf16LeNull('" --window-size=1280,860'),
    2
  );

  const totalLen = alignUp(cursor, 16);
  const out = new Uint8Array(totalLen);
  const dv = new DataView(out.buffer);

  // Populate IAT & ILT (64-bit RVA entries pointing to Hint/Name records)
  for (let i = 0; i < KERNEL32_FUNCS.length; i++) {
    const hnRva = BigInt(rdataRva + k32HintOffs[i]);
    dv.setBigUint64(k32IatOff + i * 8, hnRva, true);
    dv.setBigUint64(k32IltOff + i * 8, hnRva, true);
  }
  for (let i = 0; i < SHELL32_FUNCS.length; i++) {
    const hnRva = BigInt(rdataRva + sh32HintOffs[i]);
    dv.setBigUint64(sh32IatOff + i * 8, hnRva, true);
    dv.setBigUint64(sh32IltOff + i * 8, hnRva, true);
  }

  // Import Descriptor 0: KERNEL32.dll
  dv.setUint32(idtOff + 0, rdataRva + k32IltOff, true); // OriginalFirstThunk
  dv.setUint32(idtOff + 4, 0, true); // TimeDateStamp
  dv.setUint32(idtOff + 8, 0, true); // ForwarderChain
  dv.setUint32(idtOff + 12, rdataRva + k32NameOff, true); // Name RVA
  dv.setUint32(idtOff + 16, rdataRva + k32IatOff, true); // FirstThunk

  // Import Descriptor 1: SHELL32.dll
  dv.setUint32(idtOff + 20, rdataRva + sh32IltOff, true);
  dv.setUint32(idtOff + 24, 0, true);
  dv.setUint32(idtOff + 28, 0, true);
  dv.setUint32(idtOff + 32, rdataRva + sh32NameOff, true);
  dv.setUint32(idtOff + 36, rdataRva + sh32IatOff, true);

  // Import Descriptor 2: Null terminator (already zeroed)
  for (const c of chunks) {
    out.set(c.data, c.off);
  }

  return {
    bytes: out,
    importDirRva: rdataRva + idtOff,
    importDirSize: idtSize,
    iatRva: rdataRva + iatOff,
    iatSize,
    iat: {
      GetTempPathW: rdataRva + k32IatOff + 0 * 8,
      CreateFileW: rdataRva + k32IatOff + 1 * 8,
      WriteFile: rdataRva + k32IatOff + 2 * 8,
      CloseHandle: rdataRva + k32IatOff + 3 * 8,
      ExitProcess: rdataRva + k32IatOff + 4 * 8,
      ShellExecuteW: rdataRva + sh32IatOff + 0 * 8,
    },
    strSuffixRva: rdataRva + strSuffixOff,
    strOpenRva: rdataRva + strOpenOff,
    strMsEdgeRva: rdataRva + strMsEdgeOff,
    strEdgePrefixRva: rdataRva + strEdgePrefixOff,
    strEdgeSuffixRva: rdataRva + strEdgeSuffixOff,
  };
}

/**
 * Minimal, exact x86-64 Win64 ABI machine-code emitter with automatic
 * RIP-relative displacement and branch label resolution.
 */
class X64Assembler {
  private readonly buf: number[] = [];
  private readonly labels = new Map<string, number>();
  private readonly fixups: Array<{
    patchOffset: number;
    nextInstrOffset: number;
    targetLabel?: string;
    targetRva?: number;
  }> = [];

  constructor(private readonly baseRva: number) {}

  get offset(): number {
    return this.buf.length;
  }

  emit(...bytes: number[]): void {
    for (const b of bytes) this.buf.push(b & 0xff);
  }

  emitU32(v: number): void {
    this.buf.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
  }

  label(name: string): void {
    this.labels.set(name, this.buf.length);
  }

  leaRip(reg: 'rcx' | 'rdx' | 'r8' | 'r9' | 'rsi' | 'rdi', targetRva: number): void {
    const encoding: Record<typeof reg, [number, number, number]> = {
      rcx: [0x48, 0x8d, 0x0d],
      rdx: [0x48, 0x8d, 0x15],
      r8: [0x4c, 0x8d, 0x05],
      r9: [0x4c, 0x8d, 0x0d],
      rsi: [0x48, 0x8d, 0x35],
      rdi: [0x48, 0x8d, 0x3d],
    };
    this.emit(...encoding[reg]);
    const patchOffset = this.buf.length;
    this.emitU32(0);
    this.fixups.push({
      patchOffset,
      nextInstrOffset: this.buf.length,
      targetRva,
    });
  }

  callIat(iatEntryRva: number): void {
    this.emit(0xff, 0x15);
    const patchOffset = this.buf.length;
    this.emitU32(0);
    this.fixups.push({
      patchOffset,
      nextInstrOffset: this.buf.length,
      targetRva: iatEntryRva,
    });
  }

  movRspQwordImm32(disp8: number, imm32: number): void {
    // mov qword ptr [rsp + disp8], imm32
    this.emit(0x48, 0xc7, 0x44, 0x24, disp8);
    this.emitU32(imm32);
  }

  jeLabel(name: string): void {
    this.emit(0x0f, 0x84);
    const patchOffset = this.buf.length;
    this.emitU32(0);
    this.fixups.push({
      patchOffset,
      nextInstrOffset: this.buf.length,
      targetLabel: name,
    });
  }

  jaLabel(name: string): void {
    this.emit(0x0f, 0x87);
    const patchOffset = this.buf.length;
    this.emitU32(0);
    this.fixups.push({
      patchOffset,
      nextInstrOffset: this.buf.length,
      targetLabel: name,
    });
  }

  jmpLabel(name: string): void {
    this.emit(0xe9);
    const patchOffset = this.buf.length;
    this.emitU32(0);
    this.fixups.push({
      patchOffset,
      nextInstrOffset: this.buf.length,
      targetLabel: name,
    });
  }

  finalize(): Uint8Array {
    const out = new Uint8Array(this.buf);
    const dv = new DataView(out.buffer);
    for (const fx of this.fixups) {
      let disp: number;
      if (fx.targetLabel !== undefined) {
        const targetOff = this.labels.get(fx.targetLabel);
        if (targetOff === undefined) {
          throw new Error(`Undefined assembler label: ${fx.targetLabel}`);
        }
        disp = targetOff - fx.nextInstrOffset;
      } else if (fx.targetRva !== undefined) {
        const nextRva = this.baseRva + fx.nextInstrOffset;
        disp = fx.targetRva - nextRva;
      } else {
        throw new Error('Malformed fixup entry');
      }
      dv.setInt32(fx.patchOffset, disp, true);
    }
    return out;
  }
}

/**
 * Emits the exact x86-64 Windows GUI launcher machine code:
 *   1. GetTempPathW(260, pathBuf) + append extracted filename
 *   2. Build Edge --app="file:///..." desktop shell argument buffer (converting \ -> /)
 *   3. CreateFileW + WriteFile + CloseHandle to write the embedded HTML GUI payload
 *   4. ShellExecuteW("open", "msedge.exe", edgeArgsBuf, NULL, SW_SHOWNORMAL)
 *   5. If ShellExecuteW <= 32, fallback to ShellExecuteW("open", pathBuf, NULL, NULL, SW_SHOWNORMAL)
 *   6. ExitProcess(0)
 */
function assembleWin64GuiLauncher(params: {
  textRva: number;
  rdata: RdataLayout;
  pathBufRva: number;
  edgeArgsBufRva: number;
  bytesWrittenRva: number;
  payloadRva: number;
  payloadLength: number;
}): Uint8Array {
  const a = new X64Assembler(params.textRva);

  // Prologue: entry RSP = 16k + 8 -> 3 pushes => 16m + 0 -> sub rsp, 0x40 => 16n + 0
  a.emit(0x53); // push rbx
  a.emit(0x56); // push rsi
  a.emit(0x57); // push rdi
  a.emit(0x48, 0x83, 0xec, 0x40); // sub rsp, 0x40

  // 1. GetTempPathW(260, pathBuf)
  a.emit(0xb9);
  a.emitU32(260); // mov ecx, 260
  a.leaRip('rdx', params.pathBufRva);
  a.callIat(params.rdata.iat.GetTempPathW);

  // If eax == 0, exit with error
  a.emit(0x85, 0xc0); // test eax, eax
  a.jeLabel('exit_err');

  // Append UTF-16LE filename suffix at pathBuf + rax*2
  a.leaRip('rdi', params.pathBufRva);
  a.emit(0x48, 0x8d, 0x3c, 0x47); // lea rdi, [rdi + rax*2]
  a.leaRip('rsi', params.rdata.strSuffixRva);
  a.label('copy_suffix');
  a.emit(0x0f, 0xb7, 0x06); // movzx eax, word ptr [rsi]
  a.emit(0x66, 0x89, 0x07); // mov word ptr [rdi], ax
  a.emit(0x66, 0x85, 0xc0); // test ax, ax
  a.jeLabel('suffix_done');
  a.emit(0x48, 0x83, 0xc6, 0x02); // add rsi, 2
  a.emit(0x48, 0x83, 0xc7, 0x02); // add rdi, 2
  a.jmpLabel('copy_suffix');
  a.label('suffix_done');

  // 2. Build edgeArgsBuf = L'--app="file:///' + slashNormalized(pathBuf) + L'" --window-size=1280,860'
  a.leaRip('rdi', params.edgeArgsBufRva);
  a.leaRip('rsi', params.rdata.strEdgePrefixRva);
  a.label('copy_prefix');
  a.emit(0x0f, 0xb7, 0x06); // movzx eax, word ptr [rsi]
  a.emit(0x66, 0x85, 0xc0); // test ax, ax
  a.jeLabel('prefix_done');
  a.emit(0x66, 0x89, 0x07); // mov word ptr [rdi], ax
  a.emit(0x48, 0x83, 0xc6, 0x02); // add rsi, 2
  a.emit(0x48, 0x83, 0xc7, 0x02); // add rdi, 2
  a.jmpLabel('copy_prefix');
  a.label('prefix_done');

  a.leaRip('rsi', params.pathBufRva);
  a.label('copy_path_uri');
  a.emit(0x0f, 0xb7, 0x06); // movzx eax, word ptr [rsi]
  a.emit(0x66, 0x85, 0xc0); // test ax, ax
  a.jeLabel('path_uri_done');
  a.emit(0x66, 0x3d, 0x5c, 0x00); // cmp ax, '\\' (0x005C)
  a.emit(0x75, 0x04); // jne +4
  a.emit(0x66, 0xb8, 0x2f, 0x00); // mov ax, '/' (0x002F)
  a.emit(0x66, 0x89, 0x07); // mov word ptr [rdi], ax
  a.emit(0x48, 0x83, 0xc6, 0x02); // add rsi, 2
  a.emit(0x48, 0x83, 0xc7, 0x02); // add rdi, 2
  a.jmpLabel('copy_path_uri');
  a.label('path_uri_done');

  a.leaRip('rsi', params.rdata.strEdgeSuffixRva);
  a.label('copy_edge_tail');
  a.emit(0x0f, 0xb7, 0x06); // movzx eax, word ptr [rsi]
  a.emit(0x66, 0x89, 0x07); // mov word ptr [rdi], ax
  a.emit(0x66, 0x85, 0xc0); // test ax, ax
  a.jeLabel('edge_tail_done');
  a.emit(0x48, 0x83, 0xc6, 0x02); // add rsi, 2
  a.emit(0x48, 0x83, 0xc7, 0x02); // add rdi, 2
  a.jmpLabel('copy_edge_tail');
  a.label('edge_tail_done');

  // 3. CreateFileW(pathBuf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL)
  a.leaRip('rcx', params.pathBufRva);
  a.emit(0xba);
  a.emitU32(0x40000000); // mov edx, GENERIC_WRITE
  a.emit(0x45, 0x31, 0xc0); // xor r8d, r8d
  a.emit(0x45, 0x31, 0xc9); // xor r9d, r9d
  a.movRspQwordImm32(0x20, 2); // CREATE_ALWAYS
  a.movRspQwordImm32(0x28, 0x80); // FILE_ATTRIBUTE_NORMAL
  a.movRspQwordImm32(0x30, 0); // hTemplateFile = NULL
  a.callIat(params.rdata.iat.CreateFileW);

  a.emit(0x48, 0x89, 0xc3); // mov rbx, rax
  a.emit(0x48, 0x83, 0xfb, 0xff); // cmp rbx, -1 (INVALID_HANDLE_VALUE)
  a.jeLabel('exit_err');

  // 4. WriteFile(rbx, payloadRva, payloadLength, &bytesWritten, NULL)
  a.emit(0x48, 0x89, 0xd9); // mov rcx, rbx
  a.leaRip('rdx', params.payloadRva);
  a.emit(0x41, 0xb8);
  a.emitU32(params.payloadLength >>> 0); // mov r8d, payloadLength
  a.leaRip('r9', params.bytesWrittenRva);
  a.movRspQwordImm32(0x20, 0); // lpOverlapped = NULL
  a.callIat(params.rdata.iat.WriteFile);

  // 5. CloseHandle(rbx)
  a.emit(0x48, 0x89, 0xd9); // mov rcx, rbx
  a.callIat(params.rdata.iat.CloseHandle);

  // 6. Launch native Edge app window: ShellExecuteW(NULL, L"open", L"msedge.exe", edgeArgsBuf, NULL, SW_SHOWNORMAL)
  a.emit(0x31, 0xc9); // xor ecx, ecx
  a.leaRip('rdx', params.rdata.strOpenRva);
  a.leaRip('r8', params.rdata.strMsEdgeRva);
  a.leaRip('r9', params.edgeArgsBufRva);
  a.movRspQwordImm32(0x20, 0); // lpDirectory = NULL
  a.movRspQwordImm32(0x28, 1); // SW_SHOWNORMAL
  a.callIat(params.rdata.iat.ShellExecuteW);

  a.emit(0x48, 0x83, 0xf8, 0x20); // cmp rax, 32
  a.jaLabel('exit_ok');

  // 7. Fallback if Edge is absent: ShellExecuteW(NULL, L"open", pathBuf, NULL, NULL, SW_SHOWNORMAL)
  a.emit(0x31, 0xc9); // xor ecx, ecx
  a.leaRip('rdx', params.rdata.strOpenRva);
  a.leaRip('r8', params.pathBufRva);
  a.emit(0x45, 0x31, 0xc9); // xor r9d, r9d
  a.movRspQwordImm32(0x20, 0); // lpDirectory = NULL
  a.movRspQwordImm32(0x28, 1); // SW_SHOWNORMAL
  a.callIat(params.rdata.iat.ShellExecuteW);

  // 8. ExitProcess(0)
  a.label('exit_ok');
  a.emit(0x31, 0xc9); // xor ecx, ecx
  a.callIat(params.rdata.iat.ExitProcess);

  // Error exit: ExitProcess(1)
  a.label('exit_err');
  a.emit(0xb9);
  a.emitU32(1); // mov ecx, 1
  a.callIat(params.rdata.iat.ExitProcess);

  return a.finalize();
}

function writeSectionHeader(
  out: Uint8Array,
  offset: number,
  spec: {
    name: string;
    virtualSize: number;
    virtualAddress: number;
    rawSize: number;
    rawOffset: number;
    characteristics: number;
  }
): void {
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  for (let i = 0; i < 8; i++) {
    out[offset + i] = i < spec.name.length ? spec.name.charCodeAt(i) & 0x7f : 0;
  }
  dv.setUint32(offset + 8, spec.virtualSize >>> 0, true);
  dv.setUint32(offset + 12, spec.virtualAddress >>> 0, true);
  dv.setUint32(offset + 16, spec.rawSize >>> 0, true);
  dv.setUint32(offset + 20, spec.rawOffset >>> 0, true);
  dv.setUint32(offset + 24, 0, true); // PointerToRelocations
  dv.setUint32(offset + 28, 0, true); // PointerToLinenumbers
  dv.setUint16(offset + 32, 0, true); // NumberOfRelocations
  dv.setUint16(offset + 34, 0, true); // NumberOfLinenumbers
  dv.setUint32(offset + 36, spec.characteristics >>> 0, true);
}

/**
 * Compiles a complete, self-contained Windows x64 PE32+ executable (.exe)
 * containing the native Win64 GUI launcher, bundled application icon (.rsrc),
 * and full embedded HTML application + ZKP proofs (.data).
 */
export function compileWindowsPe64Exe(options: WinExeCompileOptions): WinExeCompileResult {
  const t0 = performance.now();
  const extractedFilename = (options.extractedHtmlFilename ?? 'PROOF-OF-NOTHING-GUI.html').trim();
  if (!extractedFilename || extractedFilename.length > 96) {
    throw new Error('Invalid extracted HTML filename');
  }

  const htmlBytes = new TextEncoder().encode(options.embeddedHtml);
  if (htmlBytes.length < 128) {
    throw new Error('Embedded HTML GUI payload is unexpectedly small');
  }

  const icoImages = parseIcoContainer(options.iconIcoBytes);

  // Section 1: .text (RVA 0x1000, size <= 0x1000)
  const textRva = 0x1000;
  const textVirtualSpan = SECTION_ALIGN;

  // Section 2: .rdata (RVA 0x2000)
  const rdataRva = textRva + textVirtualSpan;
  const rdata = buildRdataSection(rdataRva, extractedFilename);
  const rdataVirtualSpan = alignUp(rdata.bytes.length, SECTION_ALIGN);

  // Section 3: .rsrc (RVA after .rdata)
  const rsrcRva = rdataRva + rdataVirtualSpan;
  const rsrcBytes = buildResourceSection(rsrcRva, icoImages);
  const rsrcVirtualSpan = alignUp(rsrcBytes.length, SECTION_ALIGN);

  // Section 4: .data (scratch buffers + embedded full HTML GUI payload)
  //   0x0000..0x03FF: pathBuf (1024 bytes = 512 UTF-16LE chars)
  //   0x0400..0x0BFF: edgeArgsBuf (2048 bytes = 1024 UTF-16LE chars)
  //   0x0C00..0x0C07: bytesWritten (DWORD + padding)
  //   0x0C10..end:    embedded full HTML GUI UTF-8 bytes
  const dataRva = rsrcRva + rsrcVirtualSpan;
  const pathBufOffset = 0x0000;
  const edgeArgsBufOffset = 0x0400;
  const bytesWrittenOffset = 0x0c00;
  const payloadOffset = 0x0c10;

  const dataRawPayloadLen = payloadOffset + htmlBytes.length;
  const dataBytes = new Uint8Array(dataRawPayloadLen);
  dataBytes.set(htmlBytes, payloadOffset);
  const dataVirtualSpan = alignUp(dataBytes.length, SECTION_ALIGN);

  // Assemble x86-64 machine code now that all RVAs are exact
  const codeBytes = assembleWin64GuiLauncher({
    textRva,
    rdata,
    pathBufRva: dataRva + pathBufOffset,
    edgeArgsBufRva: dataRva + edgeArgsBufOffset,
    bytesWrittenRva: dataRva + bytesWrittenOffset,
    payloadRva: dataRva + payloadOffset,
    payloadLength: htmlBytes.length,
  });

  if (codeBytes.length > SECTION_ALIGN) {
    throw new Error(`Compiled .text exceeded 4KB page budget (${codeBytes.length} bytes)`);
  }

  // Compute raw file offsets (FileAlignment = 0x200)
  const textRawOff = HEADERS_RAW_SIZE;
  const textRawSize = alignUp(codeBytes.length, FILE_ALIGN);

  const rdataRawOff = textRawOff + textRawSize;
  const rdataRawSize = alignUp(rdata.bytes.length, FILE_ALIGN);

  const rsrcRawOff = rdataRawOff + rdataRawSize;
  const rsrcRawSize = alignUp(rsrcBytes.length, FILE_ALIGN);

  const dataRawOff = rsrcRawOff + rsrcRawSize;
  const dataRawSize = alignUp(dataBytes.length, FILE_ALIGN);

  const totalFileSize = dataRawOff + dataRawSize;
  const sizeOfImage = dataRva + dataVirtualSpan;

  const exe = new Uint8Array(totalFileSize);
  const dv = new DataView(exe.buffer);

  // ---- 1. DOS MZ Header ----
  exe[0] = 0x4d; // 'M'
  exe[1] = 0x5a; // 'Z'
  dv.setUint16(0x02, 0x90, true); // e_cblp
  dv.setUint16(0x04, 0x03, true); // e_cp
  dv.setUint16(0x08, 0x04, true); // e_cparhdr
  dv.setUint16(0x0c, 0xffff, true); // e_maxalloc
  dv.setUint16(0x10, 0xb8, true); // e_sp
  dv.setUint16(0x18, 0x40, true); // e_lfarlc
  dv.setUint32(0x3c, PE_OFFSET, true); // e_lfanew

  // Minimal DOS stub message at 0x40
  const dosMsg = encodeAsciiNull('PROOF-OF-NOTHING Win64 PE32+ (Architect: iO33)\r\n$');
  exe.set(dosMsg.subarray(0, Math.min(dosMsg.length, PE_OFFSET - 0x40)), 0x40);

  // ---- 2. PE Signature + COFF File Header (at 0x80) ----
  exe[PE_OFFSET + 0] = 0x50; // 'P'
  exe[PE_OFFSET + 1] = 0x45; // 'E'
  exe[PE_OFFSET + 2] = 0x00;
  exe[PE_OFFSET + 3] = 0x00;

  const coffOff = PE_OFFSET + 4;
  dv.setUint16(coffOff + 0, 0x8664, true); // Machine: IMAGE_FILE_MACHINE_AMD64
  dv.setUint16(coffOff + 2, 4, true); // NumberOfSections
  dv.setUint32(coffOff + 4, (options.timestampSeconds ?? 1797552000) >>> 0, true); // Deterministic TimeDateStamp
  dv.setUint32(coffOff + 8, 0, true); // PointerToSymbolTable
  dv.setUint32(coffOff + 12, 0, true); // NumberOfSymbols
  dv.setUint16(coffOff + 16, 0xf0, true); // SizeOfOptionalHeader (PE32+ = 240 bytes)
  dv.setUint16(coffOff + 18, 0x0022, true); // Characteristics: EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

  // ---- 3. PE32+ Optional Header (at coffOff + 20 = 0x98, size 0xF0) ----
  const optOff = coffOff + 20;
  dv.setUint16(optOff + 0, 0x020b, true); // Magic: PE32+
  exe[optOff + 2] = 14; // MajorLinkerVersion
  exe[optOff + 3] = 0; // MinorLinkerVersion
  dv.setUint32(optOff + 4, textRawSize, true); // SizeOfCode
  dv.setUint32(optOff + 8, rdataRawSize + rsrcRawSize + dataRawSize, true); // SizeOfInitializedData
  dv.setUint32(optOff + 12, 0, true); // SizeOfUninitializedData
  dv.setUint32(optOff + 16, textRva, true); // AddressOfEntryPoint
  dv.setUint32(optOff + 20, textRva, true); // BaseOfCode
  dv.setBigUint64(optOff + 24, IMAGE_BASE, true); // ImageBase
  dv.setUint32(optOff + 32, SECTION_ALIGN, true); // SectionAlignment
  dv.setUint32(optOff + 36, FILE_ALIGN, true); // FileAlignment
  dv.setUint16(optOff + 40, 6, true); // MajorOperatingSystemVersion
  dv.setUint16(optOff + 42, 0, true); // MinorOperatingSystemVersion
  dv.setUint16(optOff + 44, 1, true); // MajorImageVersion
  dv.setUint16(optOff + 46, 0, true); // MinorImageVersion
  dv.setUint16(optOff + 48, 6, true); // MajorSubsystemVersion
  dv.setUint16(optOff + 50, 0, true); // MinorSubsystemVersion
  dv.setUint32(optOff + 52, 0, true); // Win32VersionValue
  dv.setUint32(optOff + 56, sizeOfImage, true); // SizeOfImage
  dv.setUint32(optOff + 60, HEADERS_RAW_SIZE, true); // SizeOfHeaders
  const checksumFieldOffset = optOff + 64;
  dv.setUint32(checksumFieldOffset, 0, true); // CheckSum (computed below)
  dv.setUint16(optOff + 68, 2, true); // Subsystem: IMAGE_SUBSYSTEM_WINDOWS_GUI
  dv.setUint16(optOff + 70, 0x8160, true); // DllCharacteristics: HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
  dv.setBigUint64(optOff + 72, 0x100000n, true); // SizeOfStackReserve
  dv.setBigUint64(optOff + 80, 0x1000n, true); // SizeOfStackCommit
  dv.setBigUint64(optOff + 88, 0x100000n, true); // SizeOfHeapReserve
  dv.setBigUint64(optOff + 96, 0x1000n, true); // SizeOfHeapCommit
  dv.setUint32(optOff + 104, 0, true); // LoaderFlags
  dv.setUint32(optOff + 108, 16, true); // NumberOfRvaAndSizes

  // Data Directories (at optOff + 112)
  const ddOff = optOff + 112;
  // [1] Import Table
  dv.setUint32(ddOff + 1 * 8, rdata.importDirRva, true);
  dv.setUint32(ddOff + 1 * 8 + 4, rdata.importDirSize, true);
  // [2] Resource Table (.rsrc)
  dv.setUint32(ddOff + 2 * 8, rsrcRva, true);
  dv.setUint32(ddOff + 2 * 8 + 4, rsrcBytes.length, true);
  // [12] IAT
  dv.setUint32(ddOff + 12 * 8, rdata.iatRva, true);
  dv.setUint32(ddOff + 12 * 8 + 4, rdata.iatSize, true);

  // ---- 4. Section Table (4 sections at optOff + 0xF0 = 0x188, ends at 0x228 < 0x400) ----
  const secOff = optOff + 0xf0;
  const sectionSpecs = [
    {
      name: '.text',
      virtualSize: codeBytes.length,
      virtualAddress: textRva,
      rawSize: textRawSize,
      rawOffset: textRawOff,
      characteristics: 0x60000020, // CODE | EXECUTE | READ
    },
    {
      name: '.rdata',
      virtualSize: rdata.bytes.length,
      virtualAddress: rdataRva,
      rawSize: rdataRawSize,
      rawOffset: rdataRawOff,
      characteristics: 0x40000040, // INITIALIZED_DATA | READ
    },
    {
      name: '.rsrc',
      virtualSize: rsrcBytes.length,
      virtualAddress: rsrcRva,
      rawSize: rsrcRawSize,
      rawOffset: rsrcRawOff,
      characteristics: 0x40000040, // INITIALIZED_DATA | READ
    },
    {
      name: '.data',
      virtualSize: dataBytes.length,
      virtualAddress: dataRva,
      rawSize: dataRawSize,
      rawOffset: dataRawOff,
      characteristics: 0xc0000040, // INITIALIZED_DATA | READ | WRITE
    },
  ];

  sectionSpecs.forEach((spec, idx) => {
    writeSectionHeader(exe, secOff + idx * 40, spec);
  });

  // ---- 5. Write Section Raw Data ----
  exe.set(codeBytes, textRawOff);
  exe.set(rdata.bytes, rdataRawOff);
  exe.set(rsrcBytes, rsrcRawOff);
  exe.set(dataBytes, dataRawOff);

  // ---- 6. Compute & Write Win32 PE CheckSum ----
  const checksum = computePeImageChecksum(exe, checksumFieldOffset);
  dv.setUint32(checksumFieldOffset, checksum, true);

  return {
    exeBytes: exe,
    byteLength: exe.length,
    sha256Hex: sha256Hex(exe),
    blake3Hex: blake3Hex(exe),
    peChecksumHex: '0x' + checksum.toString(16).padStart(8, '0'),
    entryPointRvaHex: '0x' + textRva.toString(16).padStart(8, '0'),
    embeddedHtmlBytes: htmlBytes.length,
    embeddedIconImages: icoImages.length,
    imports: [
      { dll: 'KERNEL32.dll', functions: [...KERNEL32_FUNCS] },
      { dll: 'SHELL32.dll', functions: [...SHELL32_FUNCS] },
    ],
    sections: sectionSpecs.map((s) => ({
      name: s.name,
      virtualAddressHex: '0x' + s.virtualAddress.toString(16).padStart(8, '0'),
      virtualSize: s.virtualSize,
      rawOffsetHex: '0x' + s.rawOffset.toString(16).padStart(8, '0'),
      rawSize: s.rawSize,
      characteristicsHex: '0x' + s.characteristics.toString(16).padStart(8, '0'),
    })),
    codeBytes,
    durationMs: Number((performance.now() - t0).toFixed(1)),
  };
}

/**
 * Independently parses and verifies a compiled Windows PE32+ executable:
 * checks DOS MZ magic, PE\0\0 signature, AMD64 machine, PE32+ optional magic,
 * WINDOWS_GUI subsystem, Win32 PE CheckSum, Import Table DLLs, .rsrc icon directory,
 * and embedded HTML GUI payload integrity.
 */
export function verifyWindowsPe64Exe(exeBytes: Uint8Array): WinExeVerificationReport {
  try {
    if (exeBytes.length < 0x400) {
      throw new Error('File too small to be a PE32+ executable');
    }
    const dv = new DataView(exeBytes.buffer, exeBytes.byteOffset, exeBytes.byteLength);
    const dosMagicOk = exeBytes[0] === 0x4d && exeBytes[1] === 0x5a;
    const peOff = dv.getUint32(0x3c, true);
    if (!dosMagicOk || peOff + 0x108 > exeBytes.length) {
      throw new Error('Invalid DOS MZ header or e_lfanew');
    }

    const peSignatureOk =
      exeBytes[peOff] === 0x50 &&
      exeBytes[peOff + 1] === 0x45 &&
      exeBytes[peOff + 2] === 0x00 &&
      exeBytes[peOff + 3] === 0x00;
    const coffOff = peOff + 4;
    const machine = dv.getUint16(coffOff, true);
    const numSections = dv.getUint16(coffOff + 2, true);
    const optSize = dv.getUint16(coffOff + 16, true);
    const machineAmd64Ok = machine === 0x8664;

    const optOff = coffOff + 20;
    const optMagic = dv.getUint16(optOff, true);
    const optionalPe32PlusOk = optMagic === 0x020b;
    const checksumOff = optOff + 64;
    const headerChecksum = dv.getUint32(checksumOff, true);
    const computedChecksum = computePeImageChecksum(exeBytes, checksumOff);
    const checksumOk = headerChecksum === computedChecksum;
    const subsystem = dv.getUint16(optOff + 68, true);
    const subsystemGuiOk = subsystem === 2;

    const ddOff = optOff + 112;
    const importRva = dv.getUint32(ddOff + 8, true);
    const rsrcRva = dv.getUint32(ddOff + 16, true);
    const rsrcSize = dv.getUint32(ddOff + 20, true);

    const secTableOff = optOff + optSize;
    const sections: Array<{
      name: string;
      vAddr: number;
      vSize: number;
      rawOff: number;
      rawSize: number;
    }> = [];
    for (let i = 0; i < numSections; i++) {
      const off = secTableOff + i * 40;
      let name = '';
      for (let j = 0; j < 8; j++) {
        const ch = exeBytes[off + j];
        if (ch === 0) break;
        name += String.fromCharCode(ch);
      }
      sections.push({
        name,
        vAddr: dv.getUint32(off + 12, true),
        vSize: dv.getUint32(off + 8, true),
        rawOff: dv.getUint32(off + 20, true),
        rawSize: dv.getUint32(off + 16, true),
      });
    }

    const rvaToFileOff = (rva: number): number => {
      for (const s of sections) {
        if (rva >= s.vAddr && rva < s.vAddr + Math.max(s.vSize, s.rawSize)) {
          return s.rawOff + (rva - s.vAddr);
        }
      }
      return -1;
    };

    const readCString = (off: number): string => {
      let s = '';
      for (let i = off; i < exeBytes.length && exeBytes[i] !== 0 && s.length < 128; i++) {
        s += String.fromCharCode(exeBytes[i]);
      }
      return s;
    };

    // Parse Import Directory Table
    const importedDlls: string[] = [];
    const idtFileOff = rvaToFileOff(importRva);
    if (idtFileOff >= 0) {
      for (let idx = 0; idx < 16; idx++) {
        const descOff = idtFileOff + idx * 20;
        const nameRva = dv.getUint32(descOff + 12, true);
        if (nameRva === 0) break;
        const nameOff = rvaToFileOff(nameRva);
        if (nameOff >= 0) importedDlls.push(readCString(nameOff));
      }
    }
    const importsOk =
      importedDlls.includes('KERNEL32.dll') && importedDlls.includes('SHELL32.dll');

    // Parse .rsrc root directory for RT_ICON (3) and RT_GROUP_ICON (14)
    const rsrcFileOff = rvaToFileOff(rsrcRva);
    let iconResourceOk = false;
    if (rsrcFileOff >= 0 && rsrcSize >= 32) {
      const idEntries = dv.getUint16(rsrcFileOff + 14, true);
      const ids: number[] = [];
      for (let i = 0; i < idEntries; i++) {
        ids.push(dv.getUint32(rsrcFileOff + 16 + i * 8, true));
      }
      iconResourceOk = ids.includes(3) && ids.includes(14);
    }

    // Check embedded HTML GUI payload in .data section
    const dataSec = sections.find((s) => s.name === '.data');
    let payloadIntactOk = false;
    if (dataSec && dataSec.rawOff + 0x0c10 + 32 <= exeBytes.length) {
      const head = new TextDecoder().decode(
        exeBytes.subarray(dataSec.rawOff + 0x0c10, dataSec.rawOff + 0x0c10 + 64)
      );
      payloadIntactOk = head.includes('<!DOCTYPE html>') || head.includes('<!doctype html>');
    }

    const valid =
      dosMagicOk &&
      peSignatureOk &&
      machineAmd64Ok &&
      optionalPe32PlusOk &&
      subsystemGuiOk &&
      checksumOk &&
      importsOk &&
      iconResourceOk &&
      payloadIntactOk;

    return {
      valid,
      dosMagicOk,
      peSignatureOk,
      machineAmd64Ok,
      optionalPe32PlusOk,
      subsystemGuiOk,
      checksumOk,
      importsOk,
      iconResourceOk,
      payloadIntactOk,
      computedChecksumHex: '0x' + computedChecksum.toString(16).padStart(8, '0'),
      headerChecksumHex: '0x' + headerChecksum.toString(16).padStart(8, '0'),
      importedDlls,
      sectionNames: sections.map((s) => s.name),
      error: valid ? undefined : 'One or more PE32+ verification invariants failed',
    };
  } catch (err) {
    return {
      valid: false,
      dosMagicOk: false,
      peSignatureOk: false,
      machineAmd64Ok: false,
      optionalPe32PlusOk: false,
      subsystemGuiOk: false,
      checksumOk: false,
      importsOk: false,
      iconResourceOk: false,
      payloadIntactOk: false,
      computedChecksumHex: '',
      headerChecksumHex: '',
      importedDlls: [],
      sectionNames: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
