import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_X86_PROGRAM,
  encodeGlyph,
  decodeGlyph,
  executeX86,
  buildWasmWithCustomSections,
  merkleRootFnv1a64
} from "../src/ultimate-brick.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

test("Lossless 256-byte Variation-Selector bijection + x86 EAX=15 + truncation guard", () => {
  const all = new Uint8Array(256);
  for (let i = 0; i < 256; i++) all[i] = i;
  const glyph = encodeGlyph("🧠", all);
  const decoded = decodeGlyph(glyph);
  assert.deepEqual(decoded, all);

  const vm = executeX86(decodeGlyph(encodeGlyph("🧠", DEFAULT_X86_PROGRAM)));
  assert.equal(vm.eax, 15);
  assert.equal(vm.halted, true);
  assert.equal(vm.truncated, false);

  const trunc = executeX86(Uint8Array.from([0xb8, 0x0a]));
  assert.equal(trunc.truncated, true);
});

test("Spec-valid WebAssembly 1.0 + ULEB128 custom sections passes WebAssembly.validate & instantiate", async () => {
  const wasm = buildWasmWithCustomSections(DEFAULT_X86_PROGRAM, {
    "fraymus.plasmid": ">FRAYNIX_FACE_PLASMID seed=-1282928691 length=8192",
    "fraymus.x86": DEFAULT_X86_PROGRAM,
    "fraymus.zero_protocol": DEFAULT_X86_PROGRAM,
    "fraymus.powder": [0x01, 0x02],
    "fraymus.scraped_layout": "DOM|Unicode|hash|manifest|provenance"
  });
  assert.equal(WebAssembly.validate(wasm), true);
  const { instance } = await WebAssembly.instantiate(wasm);
  assert.equal(instance.exports.run(), 15);
  const mem = new Uint8Array(instance.exports.memory.buffer);
  assert.deepEqual(mem.slice(0, DEFAULT_X86_PROGRAM.length), DEFAULT_X86_PROGRAM);
});

test("Java UltimateBrick compiles, passes UltimateBrickTest, and matches JS WASM & FNV-1a Merkle root", () => {
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "ubrick-"));
  try {
    execFileSync("javac", [
      "-d", tmpOut,
      path.join(ROOT, "java", "com", "fraymus", "metal", "UltimateBrick.java"),
      path.join(ROOT, "java", "UltimateBrickTest.java")
    ]);
    const mainOut = execFileSync("java", ["-cp", tmpOut, "com.fraymus.metal.UltimateBrick"], { encoding: "utf8" });
    assert.match(mainOut, /EAX=15 verified=true/);

    const testOut = execFileSync("java", ["-cp", tmpOut, "UltimateBrickTest"], { encoding: "utf8" });
    assert.match(testOut, /ALL_JAVA_TESTS_PASS/);

    // Verify Java-emitted WASM bytes match JS-emitted WASM bytes and pass WebAssembly.validate
    const jsWasm = buildWasmWithCustomSections(DEFAULT_X86_PROGRAM, {
      "fraymus.plasmid": ">FRAYNIX_FACE_PLASMID seed=-1282928691 length=8192",
      "fraymus.x86": DEFAULT_X86_PROGRAM,
      "fraymus.zero_protocol": DEFAULT_X86_PROGRAM,
      "fraymus.powder": [0x01, 0x02],
      "fraymus.scraped_layout": "DOM|Unicode|hash|manifest|provenance"
    });
    const jsMerkle = merkleRootFnv1a64(jsWasm);
    assert.match(mainOut, new RegExp(`WASM bytes=${jsWasm.length}`));
    assert.match(mainOut, new RegExp(`FNV1a-64 MerkleRoot=${jsMerkle.rootHex}`));
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("Repo parity: src/ultimate-brick.js matches docs/ultimate-brick.js", (t) => {
  const docsPath = path.join(ROOT, "docs", "ultimate-brick.js");
  if (!fs.existsSync(docsPath)) { t.skip("docs/ not included in published npm tarball"); return; }
  const src = fs.readFileSync(path.join(ROOT, "src", "ultimate-brick.js"), "utf8");
  const docs = fs.readFileSync(docsPath, "utf8");
  assert.equal(docs, src);
});
