import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const ROOT = process.cwd();
const ASSETS_DIR = path.join(ROOT, 'assets');
fs.mkdirSync(ASSETS_DIR, { recursive: true });

// Standard CRC32 table for PNG chunks
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type: string, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.length);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.length, false);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  const crcInput = out.subarray(4, 8 + data.length);
  dv.setUint32(8 + data.length, crc32(crcInput), false);
  return out;
}

function renderCryptographicSealPng(size: number): Uint8Array {
  const raw = new Uint8Array((size * 4 + 1) * size);
  const cx = (size - 1) / 2;
  const cy = (size - 1) / 2;
  const maxR = size * 0.46;

  for (let y = 0; y < size; y++) {
    const rowOff = y * (size * 4 + 1);
    raw[rowOff] = 0; // filter type None
    for (let x = 0; x < size; x++) {
      const px = rowOff + 1 + x * 4;
      const dx = x - cx;
      const dy = y - cy;
      const dist = Math.hypot(dx, dy);

      // Default transparent
      let r = 0;
      let g = 0;
      let b = 0;
      let a = 0;

      // Rounded archival seal square
      const rx = Math.abs(dx) / (size * 0.45);
      const ry = Math.abs(dy) / (size * 0.45);
      const corner = Math.max(rx, ry);

      if (corner <= 1.0) {
        // Deep charcoal archival plate (#111317)
        r = 17;
        g = 19;
        b = 23;
        a = 255;

        // Crisp border frame (#DFDCD4)
        if (corner > 0.90) {
          r = 223;
          g = 220;
          b = 212;
        }
        // Concentric verification ring (#1D4ED8 blue)
        else if (Math.abs(dist - maxR * 0.62) < size * 0.055) {
          r = 29;
          g = 78;
          b = 216;
        }
        // Inner emerald verified core (#15803D)
        else if (dist < maxR * 0.28) {
          r = 21;
          g = 128;
          b = 61;
        }
        // Horizontal ledger bar across center (#F9F8F5)
        if (
          Math.abs(dy) < size * 0.045 &&
          Math.abs(dx) > maxR * 0.34 &&
          Math.abs(dx) < maxR * 0.80
        ) {
          r = 249;
          g = 248;
          b = 245;
        }
      }

      raw[px] = r;
      raw[px + 1] = g;
      raw[px + 2] = b;
      raw[px + 3] = a;
    }
  }

  const ihdr = new Uint8Array(13);
  const idv = new DataView(ihdr.buffer);
  idv.setUint32(0, size, false);
  idv.setUint32(4, size, false);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const idat = new Uint8Array(zlib.deflateSync(raw, { level: 9 }));
  const sig = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
  const cIhdr = pngChunk('IHDR', ihdr);
  const cIdat = pngChunk('IDAT', idat);
  const cIend = pngChunk('IEND', new Uint8Array(0));

  const png = new Uint8Array(sig.length + cIhdr.length + cIdat.length + cIend.length);
  let off = 0;
  png.set(sig, off); off += sig.length;
  png.set(cIhdr, off); off += cIhdr.length;
  png.set(cIdat, off); off += cIdat.length;
  png.set(cIend, off);
  return png;
}

function buildMultiResIco(sizes: number[]): Uint8Array {
  const images = sizes.map((sz) => ({ size: sz, data: renderCryptographicSealPng(sz) }));
  const headerSize = 6 + images.length * 16;
  const totalPayload = images.reduce((acc, img) => acc + img.data.length, 0);
  const ico = new Uint8Array(headerSize + totalPayload);
  const dv = new DataView(ico.buffer);

  // ICONDIR
  dv.setUint16(0, 0, true); // reserved
  dv.setUint16(2, 1, true); // type = 1 (ICO)
  dv.setUint16(4, images.length, true);

  let dataOffset = headerSize;
  images.forEach((img, idx) => {
    const entryOff = 6 + idx * 16;
    ico[entryOff] = img.size >= 256 ? 0 : img.size;
    ico[entryOff + 1] = img.size >= 256 ? 0 : img.size;
    ico[entryOff + 2] = 0; // palette colors
    ico[entryOff + 3] = 0; // reserved
    dv.setUint16(entryOff + 4, 1, true); // color planes
    dv.setUint16(entryOff + 6, 32, true); // bits per pixel
    dv.setUint32(entryOff + 8, img.data.length, true); // image bytes
    dv.setUint32(entryOff + 12, dataOffset, true); // offset

    ico.set(img.data, dataOffset);
    dataOffset += img.data.length;
  });

  return ico;
}

const appIconSvg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">
  <rect x="6" y="6" width="116" height="116" rx="14" fill="#111317" stroke="#DFDCD4" stroke-width="6"/>
  <circle cx="64" cy="64" r="36" fill="none" stroke="#1D4ED8" stroke-width="8"/>
  <rect x="22" y="59" width="22" height="10" fill="#F9F8F5"/>
  <rect x="84" y="59" width="22" height="10" fill="#F9F8F5"/>
  <circle cx="64" cy="64" r="16" fill="#15803D"/>
</svg>
`;

const icoBytes = buildMultiResIco([32, 64]);
const png64 = renderCryptographicSealPng(64);

fs.writeFileSync(path.join(ASSETS_DIR, 'app-icon.svg'), appIconSvg, 'utf8');
fs.writeFileSync(path.join(ASSETS_DIR, 'app-icon.ico'), icoBytes);
fs.writeFileSync(path.join(ASSETS_DIR, 'app-icon-64.png'), png64);

console.log(
  `Generated bundled desktop icons: assets/app-icon.ico (${icoBytes.length} bytes, 32x32 + 64x64 RGBA), assets/app-icon.svg, assets/app-icon-64.png`
);
