// Regression tests (review 2026-12-04): the README promised a domain-separated
// SHA-256 Merkle tree, but JS had no SHA-256 and the only tree was FNV-1a with
// the last node repeated, so two different inputs shared root 0xc0ad1b655b60c27f
// in JS and Java.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  sha256,
  merkleTreeHashSha256,
  merkleRootSha256,
  merkleRootFnv1a64,
  fnvChecksumTree64,
  fnv1a64
} from "../src/ultimate-brick.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const hex = (u8) => Buffer.from(u8).toString("hex");
const nodeSha = (b) => crypto.createHash("sha256").update(b).digest();

// RFC 6962 section 2.1, written as the recursion the RFC gives.
function rfcMth(leaves) {
  const n = leaves.length;
  if (n === 0) return nodeSha(Buffer.alloc(0));
  if (n === 1) return nodeSha(Buffer.concat([Buffer.from([0]), Buffer.from(leaves[0])]));
  let k = 1;
  while (k * 2 < n) k *= 2;
  return nodeSha(Buffer.concat([Buffer.from([1]), rfcMth(leaves.slice(0, k)), rfcMth(leaves.slice(k))]));
}

test("sha256 equals node:crypto across block boundaries", () => {
  for (const n of [0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 1000, 70000]) {
    const b = crypto.randomBytes(n);
    assert.equal(hex(sha256(b)), nodeSha(b).toString("hex"), `length ${n}`);
  }
  assert.equal(hex(sha256(new TextEncoder().encode("abc"))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("merkleTreeHashSha256 matches the Certificate Transparency 8-leaf vector", () => {
  const leaves = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"]
    .map((h) => Buffer.from(h, "hex"));
  assert.equal(hex(merkleTreeHashSha256(leaves)), "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328");
  assert.equal(hex(merkleTreeHashSha256([])), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
});

test("merkleTreeHashSha256 equals the RFC 6962 recursion for 0..40 leaves", () => {
  for (let n = 0; n <= 40; n++) {
    const leaves = Array.from({ length: n }, (_, i) => crypto.randomBytes(i % 5));
    assert.equal(hex(merkleTreeHashSha256(leaves)), rfcMth(leaves).toString("hex"), `${n} leaves`);
  }
});

test("the review's FNV collision pair gets two different SHA-256 roots", () => {
  const three = Uint8Array.from({ length: 24 }, (_, i) => i);
  const four = new Uint8Array(32);
  four.set(three);
  four.set(three.subarray(16, 24), 24);
  // The FNV checksum tree still collides; that is why it is now named a checksum.
  assert.equal(merkleRootFnv1a64(three).rootHex, "0xc0ad1b655b60c27f");
  assert.equal(merkleRootFnv1a64(four).rootHex, "0xc0ad1b655b60c27f");
  assert.equal(fnvChecksumTree64, merkleRootFnv1a64);
  assert.notEqual(merkleRootSha256(three, 8).rootHex, merkleRootSha256(four, 8).rootHex);
  // A one-leaf SHA-256 root is not the plain hash of the data (leaf prefix 0x00).
  assert.notEqual(merkleRootSha256([1, 2, 3]).rootHex, hex(sha256([1, 2, 3])));
});

test("empty input: JS FNV rootHex is the FNV offset, as in Java", () => {
  const r = merkleRootFnv1a64([]);
  assert.equal(r.root, fnv1a64([]));
  assert.equal(r.rootHex, "0xcbf29ce484222325");
});

test("Java merkleRootSha256 and merkleTreeHash give the same roots as JS; Integer seed accepted", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ubrick-sha-"));
  try {
    const inputs = [0, 1, 7, 8, 9, 24, 32, 100, 257, 1000].map((n) => Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 255));
    inputs.forEach((b, i) => fs.writeFileSync(path.join(dir, `in${i}.bin`), b));
    fs.writeFileSync(path.join(dir, "Harness.java"), `
      import com.fraymus.metal.UltimateBrick;
      import java.nio.file.*;
      import java.util.*;
      public class Harness {
        public static void main(String[] a) throws Exception {
          for (int i = 0; i < ${inputs.length}; i++) {
            byte[] d = Files.readAllBytes(Path.of(a[0], "in" + i + ".bin"));
            for (int leaf : new int[]{1, 8, 32}) {
              System.out.println(i + ":" + leaf + ":" + UltimateBrick.FaceRoundtrip.DNA.hex(UltimateBrick.FaceRoundtrip.DNA.merkleRootSha256(d, leaf)));
            }
          }
          Map<String, Object> o = new HashMap<>();
          o.put("seed", 7);
          System.out.println("intseed:" + UltimateBrick.execute("x", o).seed);
        }
      }`);
    execFileSync("javac", ["-d", dir, path.join(ROOT, "java", "com", "fraymus", "metal", "UltimateBrick.java"), path.join(dir, "Harness.java")]);
    const out = execFileSync("java", ["-cp", dir, "Harness", dir], { encoding: "utf8" }).trim().split(/\r?\n/);
    const expected = [];
    inputs.forEach((b, i) => { for (const leaf of [1, 8, 32]) expected.push(`${i}:${leaf}:${merkleRootSha256(b, leaf).rootHex}`); });
    expected.push("intseed:7");
    assert.deepEqual(out, expected);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
