# `@eyeoverthink/fraymus-ultimate-brick`

Hardened Java 17+ (`com.fraymus.metal.UltimateBrick`) and JavaScript ESM bare-metal toolkit, fixing the 4 concrete bugs in the original `UltimateBrick` prototype:

<!-- status-2026-12-14:start -->
## Current status (Dec 14, 2026)

- **What it is:** A hardened Java 17+ and JavaScript ESM toolkit: lossless glyph codec, bounds-checked x86 mini-VM, Merkle tree and WASM custom-section builder.
- **Live / maintained:** Live: https://eyeoverthink.github.io/fraymus-ultimate-brick/ (last release 1.0.0).
- **Just merged:** Nothing in this pass.
- **Open PRs pending:** #1 (real RFC 6962 SHA-256 Merkle tree, version 1.1.0) passes its tests but conflicts with main in package.json.
<!-- status-2026-12-14:end -->

1. **Lossless 256-Value Variation-Selector Codec:** Uses the full 256-codepoint range (`U+FE00..U+FE0F` = `0..15`, `U+E0100..U+E01EF` = `16..255`) instead of masking `& 0xE7` (which corrupted `0xB8 -> 0xA0` in `MOV EAX, 10`).
2. **Bounds-Checked `executeX86` Mini-VM:** Guards all 5-byte and 2-byte instructions against truncated byte slices and maps `EAX/ECX/EDX/EBX` consistently across `MOV`, `INC`, and `DEC`.
3. **Spec-Valid WebAssembly 1.0 + ULEB128 Custom Sections:** Emits valid `Type/Func/Memory/Export/Code/Data` sections plus ULEB128 custom sections verified by `WebAssembly.validate` and `WebAssembly.instantiate` (`run() -> 15`).
4. **FNV-1a 64 Merkle + Domain-Separated SHA-256:** Matches 8-byte-word FNV-1a 64 Merkle roots across Java and JS, and domain-separates SHA-256 leaves (`0x00`) vs parents (`0x01`).

**Live Studio:** https://eyeoverthink.github.io/fraymus-ultimate-brick/

```bash
npm test
```

## License

Apache-2.0
