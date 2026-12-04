/**
 * Fraymus UltimateBrick (JS / Browser / Node ESM parity module)
 * - Lossless 256-value Variation-Selector codec (U+FE00..U+FE0F + U+E0100..U+E01EF)
 * - Bounds-checked Ring0 x86-32 mini VM
 * - Spec-valid WebAssembly 1.0 builder with ULEB128 custom sections
 * - Unsigned 64-bit FNV-1a Merkle root over 8-byte words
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
  if (arr.length === 0) return { leafCount: 0, root: fnv1a64(new Uint8Array(0)), rootHex: "" };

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
