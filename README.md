<!-- status-badge:start -->
[![Status: Maintained](https://img.shields.io/badge/status-Maintained-blue)](#current-status-dec-14-2026) [![ci.yml](https://github.com/eyeoverthink/fraymus-ultimate-brick/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/eyeoverthink/fraymus-ultimate-brick/actions/workflows/ci.yml)
<!-- status-badge:end -->

# `@eyeoverthink/fraymus-ultimate-brick`

Hardened Java 17+ (`com.fraymus.metal.UltimateBrick`) and JavaScript ESM bare-metal toolkit, fixing the 4 concrete bugs in the original `UltimateBrick` prototype:

<!-- status-2026-12-14:start -->
## Current status (Dec 14, 2026)

- **What it is:** A hardened Java 17+ and JavaScript ESM toolkit: lossless glyph codec, bounds-checked x86 mini-VM, Merkle tree and WASM custom-section builder.
- **Live / maintained:** Live: https://eyeoverthink.github.io/fraymus-ultimate-brick/ (version 1.1.0, not published to npm).
- **Just merged:** #1, a real RFC 6962 SHA-256 Merkle tree in JS and Java (the FNV tree is now named a checksum).
- **Open PRs pending:** None.
<!-- status-2026-12-14:end -->

1. **Lossless 256-Value Variation-Selector Codec:** Uses the full 256-codepoint range (`U+FE00..U+FE0F` = `0..15`, `U+E0100..U+E01EF` = `16..255`) instead of masking `& 0xE7` (which corrupted `0xB8 -> 0xA0` in `MOV EAX, 10`).
2. **Bounds-Checked `executeX86` Mini-VM:** Guards all 5-byte and 2-byte instructions against truncated byte slices and maps `EAX/ECX/EDX/EBX` consistently across `MOV`, `INC`, and `DEC`.
3. **Spec-Valid WebAssembly 1.0 + ULEB128 Custom Sections:** Emits valid `Type/Func/Memory/Export/Code/Data` sections plus ULEB128 custom sections verified by `WebAssembly.validate` and `WebAssembly.instantiate` (`run() -> 15`).
4. **RFC 6962 SHA-256 Merkle tree, identical in Java and JS:** `merkleRootSha256(bytes, leafSize = 32)` and `merkleTreeHashSha256(leaves)` in JS, `FaceRoundtrip.DNA.merkleRootSha256(data, leafSize)` and `merkleTreeHash(leaves)` in Java. Leaves are `SHA-256(0x00 || data)`, nodes `SHA-256(0x01 || left || right)`, an odd node is carried up (never paired with a copy of itself), and the empty tree is `SHA-256("")`. Checked against the Certificate Transparency 8-leaf test vector and the RFC 6962 recursion for 0..40 leaves; the JS `sha256` is a dependency-free FIPS 180-4 implementation tested against `node:crypto`.

## What each part is, and is not

- **FNV-1a 64 checksum tree (`merkleRootFnv1a64`, alias `fnvChecksumTree64`):** a *non-cryptographic* checksum over 8-byte words, kept for compatibility (Java and JS give the same value). FNV-1a is not collision-resistant and this tree repeats the last node of an odd level, so different inputs can share a root: the 24 bytes `00..17` and the same bytes followed by a copy of bytes 16..23 both give `0xc0ad1b655b60c27f`. It notices accidents, not edits. Use the SHA-256 tree when tampering matters. Neither tree is signed: a root proves nothing about who produced the data unless you sign it or get it from a trusted place.
- **The variation-selector codec hides bytes in invisible characters.** The encoded text shows only the carrier (for example `Thanks!`); the payload is a run of Unicode variation selectors that most interfaces do not display. This is the well-known way to smuggle invisible instructions into text that a language model or a reviewer will read (prompt injection). Do not feed decoded or carrier text from untrusted sources to a model, and strip `U+FE00..U+FE0F` and `U+E0100..U+E01EF` from untrusted input, for example `text.replace(/[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]/gu, "")`. The codec demonstrates an encoding; it is not a security feature.
- **The x86 mini-VM is a toy:** it decodes a small set of fixed-length opcodes (`MOV r32, imm32`, `ADD EAX, imm32`, `INC`/`DEC`, `RET`, ...) and does not decode ModR/M, so most real x86 encodings (for example `83 C0 05`, `ADD EAX, 5`) are not understood. "Ring0" is a label.
- `WasmScraper.provenance()` (Java) is an unkeyed SHA-256 fingerprint, not provenance.

**Live Studio:** https://eyeoverthink.github.io/fraymus-ultimate-brick/

```bash
npm test
```

## License

Apache-2.0
