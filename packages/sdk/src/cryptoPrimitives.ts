/** Pure zero-dependency BLAKE3-256 and SHA-256 primitives for Node.js and browsers. */

const BLAKE3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function g(
  s: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
  mx: number,
  my: number,
): void {
  s[a] = (s[a]! + s[b]! + mx) >>> 0;
  s[d] = rotr32(s[d]! ^ s[a]!, 16);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotr32(s[b]! ^ s[c]!, 12);
  s[a] = (s[a]! + s[b]! + my) >>> 0;
  s[d] = rotr32(s[d]! ^ s[a]!, 8);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotr32(s[b]! ^ s[c]!, 7);
}

function compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counter: number,
  blockLen: number,
  flags: number,
): Uint32Array {
  const s = new Uint32Array(16);
  for (let i = 0; i < 8; i++) s[i] = cv[i]!;
  s[8] = BLAKE3_IV[0]!;
  s[9] = BLAKE3_IV[1]!;
  s[10] = BLAKE3_IV[2]!;
  s[11] = BLAKE3_IV[3]!;
  s[12] = counter >>> 0;
  s[13] = Math.floor(counter / 0x1_0000_0000) >>> 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;

  let m = new Uint32Array(blockWords);
  let next = new Uint32Array(16);
  for (let round = 0; round < 7; round++) {
    g(s, 0, 4, 8, 12, m[0]!, m[1]!);
    g(s, 1, 5, 9, 13, m[2]!, m[3]!);
    g(s, 2, 6, 10, 14, m[4]!, m[5]!);
    g(s, 3, 7, 11, 15, m[6]!, m[7]!);
    g(s, 0, 5, 10, 15, m[8]!, m[9]!);
    g(s, 1, 6, 11, 12, m[10]!, m[11]!);
    g(s, 2, 7, 8, 13, m[12]!, m[13]!);
    g(s, 3, 4, 9, 14, m[14]!, m[15]!);
    if (round < 6) {
      for (let i = 0; i < 16; i++) next[i] = m[MSG_PERM[i]!]!;
      const tmp = m;
      m = next;
      next = tmp;
    }
  }
  for (let i = 0; i < 8; i++) {
    s[i] = (s[i]! ^ s[i + 8]!) >>> 0;
    s[i + 8] = (s[i + 8]! ^ cv[i]!) >>> 0;
  }
  return s;
}

function wordsFromLittleEndian(bytes: Uint8Array, offset: number, len: number): Uint32Array {
  const padded = new Uint8Array(64);
  padded.set(bytes.subarray(offset, offset + len), 0);
  const view = new DataView(padded.buffer);
  const words = new Uint32Array(16);
  for (let i = 0; i < 16; i++) words[i] = view.getUint32(i * 4, true);
  return words;
}

function wordsToBytesLE(words: Uint32Array): Uint8Array {
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) view.setUint32(i * 4, words[i]!, true);
  return out;
}

function parentWords(left: Uint32Array, right: Uint32Array): Uint32Array {
  const words = new Uint32Array(16);
  words.set(left, 0);
  words.set(right, 8);
  return words;
}

function hashChunk(
  input: Uint8Array,
  chunkStart: number,
  chunkLen: number,
  chunkCounter: number,
  isSingleChunkRoot: boolean,
): Uint32Array {
  let cv: Uint32Array = new Uint32Array(BLAKE3_IV);
  const totalBlocks = Math.max(1, Math.ceil(chunkLen / 64));
  for (let b = 0; b < totalBlocks; b++) {
    const start = chunkStart + b * 64;
    const len = Math.min(64, Math.max(0, chunkLen - b * 64));
    let flags = 0;
    if (b === 0) flags |= CHUNK_START;
    if (b === totalBlocks - 1) {
      flags |= CHUNK_END;
      if (isSingleChunkRoot) flags |= ROOT;
    }
    const state = compress(cv, wordsFromLittleEndian(input, start, len), chunkCounter, len, flags);
    cv = state.subarray(0, 8);
  }
  return cv;
}

/** Compute the 32-byte BLAKE3-256 hash of `input` (supports arbitrary lengths). */
export function blake3Hash(input: Uint8Array): Uint8Array {
  if (input.length <= 1024) {
    return wordsToBytesLE(hashChunk(input, 0, input.length, 0, true));
  }
  const cvStack: Uint32Array[] = [];
  const totalChunks = Math.ceil(input.length / 1024);
  for (let c = 0; c < totalChunks - 1; c++) {
    let cv = hashChunk(input, c * 1024, 1024, c, false);
    let completed = c + 1;
    while ((completed & 1) === 0) {
      const left = cvStack.pop()!;
      cv = compress(BLAKE3_IV, parentWords(left, cv), 0, 64, PARENT).subarray(0, 8);
      completed >>>= 1;
    }
    cvStack.push(cv);
  }
  const lastStart = (totalChunks - 1) * 1024;
  let right = hashChunk(input, lastStart, input.length - lastStart, totalChunks - 1, false);
  while (cvStack.length > 1) {
    const left = cvStack.pop()!;
    right = compress(BLAKE3_IV, parentWords(left, right), 0, 64, PARENT).subarray(0, 8);
  }
  const left = cvStack.pop()!;
  const root = compress(BLAKE3_IV, parentWords(left, right), 0, 64, PARENT | ROOT).subarray(0, 8);
  return wordsToBytesLE(root);
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Synchronous FIPS 180-4 SHA-256 for domain-separated seed derivation. */
export function sha256Sync(input: Uint8Array): Uint8Array {
  const bitLen = BigInt(input.length) * 8n;
  const paddedLen = Math.ceil((input.length + 9) / 64) * 64;
  const msg = new Uint8Array(paddedLen);
  msg.set(input, 0);
  msg[input.length] = 0x80;
  new DataView(msg.buffer).setBigUint64(paddedLen - 8, bitLen, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const view = new DataView(msg.buffer);

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15]!, 7) ^ rotr32(w[i - 15]!, 18) ^ (w[i - 15]! >>> 3);
      const s1 = rotr32(w[i - 2]!, 17) ^ rotr32(w[i - 2]!, 19) ^ (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g0 = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g0);
      const t1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g0; g0 = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g0) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, hs[i]!, false);
  return out;
}
