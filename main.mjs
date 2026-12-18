// Bulk IBAN checksum validator (Node, program/v1).
//
// The whole input is scanned once as raw bytes. Three precomputed
// tables drive the scan: NORM folds each byte (blank bytes map to 0
// and are skipped, lowercase is uppercased), KIND classifies the
// folded byte (1 digit, 2 letter, 0 anything else), and STEP folds
// one character into the running mod-97 remainder -- digits advance
// it by one decimal place, letters by two (A=10 .. Z=35).
//
// IBAN checksumming rotates the first four characters to the end, so
// those are held aside while the body is accumulated, then stepped
// through at the end of the line; a remainder of 1 means valid.
// Shape ([A-Z]{2}[0-9]{2}[A-Z0-9]+, length 15..34) is verified from
// KIND during the same pass. Verdicts are written straight into a
// byte buffer, so a line costs no allocations.
//
// Input: /input/<id>.in -> /output/<id>.out when .in files exist
// (MAKEFUN_OUTPUT_DIR overrides the output directory), otherwise
// stdin -> stdout.
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';

const NORM = new Uint8Array(256);
const KIND = new Uint8Array(256);
for (let b = 0; b < 256; b++) NORM[b] = b;
NORM[9] = NORM[13] = NORM[32] = 0;
for (let b = 97; b <= 122; b++) NORM[b] = b - 32;
for (let b = 48; b <= 57; b++) KIND[b] = 1;
for (let b = 65; b <= 90; b++) KIND[b] = 2;

const STEP = new Uint8Array(97 << 7);
for (let rem = 0; rem < 97; rem++) {
  const base = rem << 7;
  for (let b = 0; b < 128; b++) {
    STEP[base + b] =
      b >= 48 && b <= 57 ? (rem * 10 + b - 48) % 97 :
      b >= 65 && b <= 90 ? (rem * 100 + b - 55) % 97 : rem;
  }
}

function judge(buf) {
  let out = Buffer.allocUnsafe(Math.max(1024, buf.length >> 1));
  let used = 0;
  let i = 0;
  const end = buf.length;
  while (i < end) {
    let h0 = 0, h1 = 0, h2 = 0, h3 = 0;
    let size = 0;
    let shape = true;
    let rem = 0;
    while (i < end) {
      const byte = buf[i++];
      if (byte === 10) break;
      const ch = NORM[byte];
      if (ch === 0) continue;
      const at = size++;
      if (at < 4) {
        if (at === 0) h0 = ch; else if (at === 1) h1 = ch;
        else if (at === 2) h2 = ch; else h3 = ch;
        shape &&= KIND[ch] === (at < 2 ? 2 : 1);
      } else {
        shape &&= KIND[ch] !== 0;
        rem = STEP[(rem << 7) + (ch & 127)];
      }
    }
    if (size === 0 && i >= end) break;
    let valid = false;
    if (shape && size >= 15 && size <= 34) {
      rem = STEP[(rem << 7) + h0];
      rem = STEP[(rem << 7) + h1];
      rem = STEP[(rem << 7) + h2];
      rem = STEP[(rem << 7) + h3];
      valid = rem === 1;
    }
    if (used + 16 > out.length) {
      const grown = Buffer.allocUnsafe(out.length << 1);
      out.copy(grown, 0, 0, used);
      out = grown;
    }
    const letters = KIND[h0] === 2 && KIND[h1] === 2;
    out[used++] = letters ? h0 : 88;
    out[used++] = letters ? h1 : 88;
    if (valid) {
      out[used++] = 32; out[used++] = 86; out[used++] = 65; out[used++] = 76;
      out[used++] = 73; out[used++] = 68; out[used++] = 10;
    } else {
      out[used++] = 32; out[used++] = 73; out[used++] = 78; out[used++] = 86;
      out[used++] = 65; out[used++] = 76; out[used++] = 73; out[used++] = 68;
      out[used++] = 10;
    }
  }
  return out.subarray(0, used);
}

let batch = [];
try {
  batch = readdirSync('/input').filter((name) => name.endsWith('.in')).sort();
} catch {
  batch = [];
}

if (batch.length) {
  const dir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
  mkdirSync(dir, { recursive: true });
  for (const name of batch) {
    const verdict = judge(readFileSync('/input/' + name));
    writeFileSync(dir + '/' + name.slice(0, -3) + '.out', verdict);
  }
} else {
  process.stdout.write(judge(readFileSync(0)));
}
