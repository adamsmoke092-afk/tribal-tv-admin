/**
 * MD5, RFC 1321.
 *
 * Web Crypto deliberately has no MD5, and MovieBox's handshake needs it for
 * three independent values: the body hash inside the canonical string, the
 * reversed-timestamp digest in x-client-token, and the build tag.
 *
 * Ported to match ~/moviebox-test/findings/client.py, which uses hashlib.md5.
 * Verified against RFC 1321 vectors in moviebox.test.ts.
 *
 * Do not "tidy" the byte order. MD5 is little-endian end to end -- the message
 * length, the per-block words, and the final digest. Getting any one of them
 * big-endian produces a digest that looks like a hash and is always wrong,
 * which surfaces upstream as a 403 that reads like an expired token.
 */

const SHIFTS = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];

/**
 * RFC 1321's T table, hardcoded.
 *
 * The table is defined as floor(abs(sin(i + 1)) * 2^32), and computing it that
 * way is what most JS MD5 implementations do. It is also the one place where a
 * digest could depend on floating-point transcendental behaviour: ECMAScript
 * specifies Math.sin as implementation-approximated, not bit-exact. Every
 * engine in use agrees on these 64 values today, and the margin is wide, but
 * "agrees today" is the kind of assumption this project exists to not make.
 * The literals cost 64 lines and remove the question.
 */
const K = new Uint32Array([
  // round 1
  0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
  0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
  0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
  0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
  // round 2
  0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
  0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
  0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
  0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
  // round 3
  0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
  0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
  0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
  0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
  // round 4
  0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
  0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
  0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
  0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
]);

const encoder = new TextEncoder();

function wordsLE(buf: Uint8Array, offset: number, out: Uint32Array): void {
  for (let i = 0; i < 16; i++) {
    const j = offset + i * 4;
    out[i] = (buf[j] | (buf[j + 1] << 8) | (buf[j + 2] << 16) | (buf[j + 3] << 24)) >>> 0;
  }
}

function writeLE(value: number, out: Uint8Array, offset: number): void {
  out[offset] = value & 0xff;
  out[offset + 1] = (value >>> 8) & 0xff;
  out[offset + 2] = (value >>> 16) & 0xff;
  out[offset + 3] = (value >>> 24) & 0xff;
}

export function md5Bytes(input: Uint8Array): Uint8Array {
  const bitLen = input.length * 8;
  const withOne = input.length + 1;
  // Pad to 56 mod 64, then append the 8-byte length.
  const padLen = (56 - (withOne % 64) + 64) % 64;
  const total = withOne + padLen + 8;

  const buf = new Uint8Array(total);
  buf.set(input);
  buf[input.length] = 0x80;

  const lo = bitLen >>> 0;
  const hi = Math.floor(bitLen / 0x100000000) >>> 0;
  writeLE(lo, buf, total - 8);
  writeLE(hi, buf, total - 4);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  const m = new Uint32Array(16);

  for (let off = 0; off < total; off += 64) {
    wordsLE(buf, off, m);

    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;

    for (let i = 0; i < 64; i++) {
      let f: number;
      let g: number;
      if (i < 16) {
        f = (b & c) | (~b & d);
        g = i;
      } else if (i < 32) {
        f = (d & b) | (~d & c);
        g = (5 * i + 1) & 15;
      } else if (i < 48) {
        f = b ^ c ^ d;
        g = (3 * i + 5) & 15;
      } else {
        f = c ^ (b | ~d);
        g = (7 * i) & 15;
      }

      const sum = (a + f + K[i] + m[g]) >>> 0;
      const s = SHIFTS[(i >> 4) * 4 + (i & 3)];
      const rotated = ((sum << s) | (sum >>> (32 - s))) >>> 0;

      a = d;
      d = c;
      c = b;
      b = (b + rotated) >>> 0;
    }

    a0 = (a0 + a) >>> 0;
    b0 = (b0 + b) >>> 0;
    c0 = (c0 + c) >>> 0;
    d0 = (d0 + d) >>> 0;
  }

  const out = new Uint8Array(16);
  writeLE(a0, out, 0);
  writeLE(b0, out, 4);
  writeLE(c0, out, 8);
  writeLE(d0, out, 12);
  return out;
}

export function md5Hex(bytes: Uint8Array): string {
  return Array.from(md5Bytes(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function md5HexUtf8(text: string): string {
  return md5Hex(encoder.encode(text));
}

export function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

/**
 * HMAC-MD5, RFC 2104.
 *
 * The key here is 30 bytes, so the "hash the key first if it exceeds the
 * block size" branch never fires in practice -- but it is kept because the
 * upstream's own library has it and a divergence here would only show up if
 * the secret ever changed length.
 */
export function hmacMd5(key: Uint8Array, data: Uint8Array): Uint8Array {
  const blockSize = 64;
  const k = key.length > blockSize ? md5Bytes(key) : key;

  const keyPad = new Uint8Array(blockSize);
  keyPad.set(k.subarray(0, blockSize));

  const inner = new Uint8Array(blockSize);
  const outer = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    inner[i] = keyPad[i] ^ 0x36;
    outer[i] = keyPad[i] ^ 0x5c;
  }

  return md5Bytes(concat(outer, md5Bytes(concat(inner, data))));
}

export function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}