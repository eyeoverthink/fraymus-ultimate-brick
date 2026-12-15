/**
 * Fraymus UltimateBrick (JS / Browser / Node ESM parity module)
 * - Lossless 256-value Variation-Selector codec (U+FE00..U+FE0F + U+E0100..U+E01EF)
 * - Bounds-checked Ring0 x86-32 mini VM
 * - Spec-valid WebAssembly 1.0 builder with ULEB128 custom sections
 * - Unsigned 64-bit FNV-1a checksum tree over 8-byte words (non-cryptographic)
 * - SHA-256 and RFC 6962 Merkle Tree Hash (byte-identical to the Java class)
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const FNV_OFFSET_64 = 14695981039346656037n;
export const FNV_PRIME_64 = 1099511628211n;
export const DEFAULT_X86_PROGRAM = Uint8Array.from([
  0xb8, 0x0a, 0x00, 0x00, 0x00, // MOV EAX, 10
  0x05, 0x05, 0x00, 0x00, 0x00, // ADD EAX, 5
  0xc3                          // RET
]);

export function isVariationSelector(cp) {
  return (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
}

export function encodeVariationByte(byteVal) {
  if (!Number.isInteger(byteVal) || byteVal < 0 || byteVal > 255) {
    throw new RangeError(`Byte value must be in 0..255, got ${byteVal}`);
  }
  return byteVal <= 15 ? 0xfe00 + byteVal : 0xe0100 + (byteVal - 16);
}

export function decodeVariationCodepoint(cp) {
  if (cp >= 0xfe00 && cp <= 0xfe0f) return cp - 0xfe00;
  if (cp >= 0xe0100 && cp <= 0xe01ef) return 16 + (cp - 0xe0100);
  throw new RangeError(`Not a Variation Selector: 0x${cp.toString(16)}`);
}

export function encodeGlyph(carrier, bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
  let out = "";
  for (const ch of carrier) {
    const cp = ch.codePointAt(0);
    if (!isVariationSelector(cp)) out += ch;
  }
  for (let i = 0; i < arr.length; i++) {
    out += String.fromCodePoint(encodeVariationByte(arr[i]));
  }
  return out;
}

export function decodeGlyph(glyph) {
  const out = [];
  for (const ch of glyph) {
    const cp = ch.codePointAt(0);
    if (isVariationSelector(cp)) out.push(decodeVariationCodepoint(cp));
  }
  return Uint8Array.from(out);
}

export function executeX86(codeBytes) {
  const code = codeBytes instanceof Uint8Array ? codeBytes : Uint8Array.from(codeBytes);
  const view = new DataView(code.buffer, code.byteOffset, code.byteLength);
  const regs = new Int32Array(4); // 0=EAX, 1=ECX, 2=EDX, 3=EBX
  const names = ["EAX", "ECX", "EDX", "EBX"];
  const trace = [];
  let output = "";
  let ip = 0;
  let steps = 0;
  let halted = false;
  let truncated = false;

  while (ip < code.length && steps < 100000) {
    const op = code[ip];
    steps++;

    if (op >= 0xb8 && op <= 0xbb) {
      if (ip + 5 > code.length) { truncated = true; break; }
      const imm = view.getInt32(ip + 1, true);
      const idx = op - 0xb8;
      regs[idx] = imm;
      trace.push(`MOV ${names[idx]}, ${imm}`);
      ip += 5;
    } else if (op === 0x05 || op === 0x2d || op === 0x35 || op === 0x25 || op === 0x0d) {
      if (ip + 5 > code.length) { truncated = true; break; }
      const imm = view.getInt32(ip + 1, true);
      if (op === 0x05) { regs[0] = (regs[0] + imm) | 0; trace.push(`ADD EAX, ${imm}`); }
      else if (op === 0x2d) { regs[0] = (regs[0] - imm) | 0; trace.push(`SUB EAX, ${imm}`); }
      else if (op === 0x35) { regs[0] = regs[0] ^ imm; trace.push(`XOR EAX, ${imm}`); }
      else if (op === 0x25) { regs[0] = regs[0] & imm; trace.push(`AND EAX, ${imm}`); }
      else { regs[0] = regs[0] | imm; trace.push(`OR EAX, ${imm}`); }
      ip += 5;
    } else if (op >= 0x40 && op <= 0x43) {
      const idx = op - 0x40;
      regs[idx] = (regs[idx] + 1) | 0;
      trace.push(`INC ${names[idx]}`);
      ip++;
    } else if (op >= 0x48 && op <= 0x4b) {
      const idx = op - 0x48;
      regs[idx] = (regs[idx] - 1) | 0;
      trace.push(`DEC ${names[idx]}`);
      ip++;
    } else if (op === 0xcd) {
      if (ip + 2 > code.length) { truncated = true; break; }
      const imm8 = code[ip + 1];
      if (imm8 === 0x10) output += String.fromCharCode(regs[0] & 0xff);
      else if (imm8 === 0x20) { halted = true; trace.push("INT 0x20 HALT"); ip += 2; break; }
      ip += 2;
    } else if (op === 0x90) {
      trace.push("NOP");
      ip++;
    } else if (op === 0xc3) {
      trace.push(`RET EAX=${regs[0]}`);
      halted = true;
      break;
    } else {
      trace.push(`UNK ${op.toString(16).toUpperCase().padStart(2, "0")}`);
      ip++;
    }
  }

  return {
    eax: regs[0],
    ecx: regs[1],
    edx: regs[2],
    ebx: regs[3],
    halted,
    truncated,
    byteCount: code.length,
    output,
    trace: trace.join("\n")
  };
}

function encodeUleb128(value) {
  const out = [];
  let v = value >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function pushSection(out, id, body) {
  out.push(id, ...encodeUleb128(body.length), ...body);
}

/**
 * Build a spec-valid WebAssembly 1.0 module with exported `run() -> 15`,
 * 64 KiB `memory`, active data segment at 0x00, and ULEB128 custom sections.
 */
export function buildWasmWithCustomSections(payloadBytes, customMap = {}) {
  const payload = payloadBytes instanceof Uint8Array ? payloadBytes : Uint8Array.from(payloadBytes);
  if (payload.length > 65536) {
    throw new RangeError(`Payload exceeds 64 KiB WASM page (${payload.length})`);
  }

  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  pushSection(out, 0x01, [0x01, 0x60, 0x00, 0x01, 0x7f]);
  pushSection(out, 0x03, [0x01, 0x00]);
  pushSection(out, 0x05, [0x01, 0x00, 0x01]);

  const runName = textEncoder.encode("run");
  const memName = textEncoder.encode("memory");
  pushSection(out, 0x07, [
    0x02,
    runName.length, ...runName, 0x00, 0x00,
    memName.length, ...memName, 0x02, 0x00
  ]);
  pushSection(out, 0x0a, [0x01, 0x04, 0x00, 0x41, 0x0f, 0x0b]);
  pushSection(out, 0x0b, [0x01, 0x00, 0x41, 0x00, 0x0b, ...encodeUleb128(payload.length), ...payload]);

  const entries = customMap instanceof Map ? customMap.entries() : Object.entries(customMap);
  for (const [name, data] of entries) {
    const nameBytes = textEncoder.encode(name);
    const dataBytes = typeof data === "string"
      ? textEncoder.encode(data)
      : (data instanceof Uint8Array ? data : Uint8Array.from(data));
    pushSection(out, 0x00, [...encodeUleb128(nameBytes.length), ...nameBytes, ...dataBytes]);
  }
  return Uint8Array.from(out);
}

export function fnv1a64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
  let h = FNV_OFFSET_64;
  for (let i = 0; i < arr.length; i++) {
    h ^= BigInt(arr[i]);
    h = BigInt.asUintN(64, h * FNV_PRIME_64);
  }
  return h;
}

export function merkleRootFnv1a64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
  if (arr.length === 0) {
    const root = fnv1a64(new Uint8Array(0));
    return { leafCount: 0, root, rootHex: "0x" + root.toString(16).padStart(16, "0") };
  }

  let level = [];
  for (let i = 0; i < arr.length; i += 8) {
    level.push(fnv1a64(arr.subarray(i, Math.min(arr.length, i + 8))));
  }
  const leafCount = level.length;
  if (level.length === 1) {
    return { leafCount, root: level[0], rootHex: "0x" + level[0].toString(16).padStart(16, "0") };
  }
  if (level.length % 2 === 1) level.push(level[level.length - 1]);

  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const pair = new Uint8Array(16);
      const dv = new DataView(pair.buffer);
      dv.setBigUint64(0, level[i], true);
      dv.setBigUint64(8, level[i + 1], true);
      next.push(fnv1a64(pair));
    }
    level = next;
    if (level.length > 1 && level.length % 2 === 1) level.push(level[level.length - 1]);
  }
  return {
    leafCount,
    root: level[0],
    rootHex: "0x" + level[0].toString(16).padStart(16, "0")
  };
}

/**
 * Non-cryptographic FNV-1a 64 checksum tree over 8-byte words (the tree above,
 * under a name that says what it is). FNV-1a is not collision-resistant and this
 * tree repeats the last node of an odd level, so different inputs can share a
 * root (for example 24 bytes and the same 24 bytes plus a copy of bytes 16..23).
 * Use it to notice accidental changes, never as proof that data was not edited;
 * use merkleRootSha256 for that.
 */
export const fnvChecksumTree64 = merkleRootFnv1a64;

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

/**
 * SHA-256 (FIPS 180-4), synchronous and dependency-free so it runs in Node and
 * browsers alike. Tested against node:crypto.
 * @param {Uint8Array|number[]} bytes
 * @returns {Uint8Array} 32-byte digest
 */
export function sha256(bytes) {
  const msg = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
  const bitLen = msg.length * 8;
  const padded = new Uint8Array(((msg.length + 9 + 63) >> 6) << 6);
  padded.set(msg);
  padded[msg.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000));
  dv.setUint32(padded.length - 4, bitLen >>> 0);
  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);
  const W = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < padded.length; off += 64) {
    for (let t = 0; t < 16; t++) W[t] = dv.getUint32(off + t * 4);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(W[t - 15], 7) ^ rotr(W[t - 15], 18) ^ (W[t - 15] >>> 3);
      const s1 = rotr(W[t - 2], 17) ^ rotr(W[t - 2], 19) ^ (W[t - 2] >>> 10);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[t] + W[t]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, H[i]);
  return out;
}

const toHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");

/**
 * RFC 6962 Merkle Tree Hash over a list of leaves (section 2.1):
 * leaf = SHA-256(0x00 || data), node = SHA-256(0x01 || left || right), the tree
 * is split at the largest power of two below n, so an odd node is carried up
 * instead of being paired with a copy of itself. Empty list = SHA-256("").
 * @param {Array<Uint8Array|number[]>} leaves
 * @returns {Uint8Array} 32-byte root
 */
export function merkleTreeHashSha256(leaves) {
  const hashLeaf = (data) => {
    const d = data instanceof Uint8Array ? data : Uint8Array.from(data);
    const buf = new Uint8Array(1 + d.length);
    buf[0] = 0x00;
    buf.set(d, 1);
    return sha256(buf);
  };
  const hashNode = (l, r) => {
    const buf = new Uint8Array(65);
    buf[0] = 0x01;
    buf.set(l, 1);
    buf.set(r, 33);
    return sha256(buf);
  };
  if (leaves.length === 0) return sha256(new Uint8Array(0));
  let level = leaves.map(hashLeaf);
  // Bottom-up form of the RFC 6962 recursion: pair left to right, carry an odd last node up unchanged.
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i + 1 < level.length; i += 2) next.push(hashNode(level[i], level[i + 1]));
    if (level.length % 2 === 1) next.push(level[level.length - 1]);
    level = next;
  }
  return level[0];
}

/**
 * RFC 6962 SHA-256 Merkle root over `bytes` split into `leafSize`-byte leaves
 * (the last leaf may be shorter). Byte-identical to Java
 * UltimateBrick.FaceRoundtrip.DNA.merkleRootSha256(data, leafSize).
 * @param {Uint8Array|number[]} bytes
 * @param {number} [leafSize=32]
 * @returns {{ leafCount: number, leafSize: number, root: Uint8Array, rootHex: string }}
 */
export function merkleRootSha256(bytes, leafSize = 32) {
  if (!Number.isInteger(leafSize) || leafSize < 1) throw new RangeError(`leafSize must be a positive integer, got ${leafSize}`);
  const arr = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
  const leaves = [];
  for (let i = 0; i < arr.length; i += leafSize) leaves.push(arr.subarray(i, Math.min(arr.length, i + leafSize)));
  const root = merkleTreeHashSha256(leaves);
  return { leafCount: leaves.length, leafSize, root, rootHex: toHex(root) };
}
