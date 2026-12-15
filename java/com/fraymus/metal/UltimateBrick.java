package com.fraymus.metal;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * UltimateBrick — Zero-Protocol + Face-Roundtrip + WASM-Scraper
 * Zero external dependencies — JDK 17+ standard library only.
 */
public final class UltimateBrick {

    public static final String ID = "ultimate";
    public static final String TITLE = "Ultimate — Zero-Protocol + Face-Roundtrip + WASM-Scraper";
    public static final long SEED_DEFAULT = 1337L;
    public static final double PHI = 1.618033988749895;
    public static final double PHI_75 = 4721424167835376.00;
    public static final long FNV_OFFSET = 0xcbf29ce484222325L;
    public static final long FNV_PRIME = 1099511628211L;

    private UltimateBrick() {}

    // ========= ZERO PROTOCOL =========
    public static final class ZeroProtocol {
        private ZeroProtocol() {}

        // Lossless 256-value Variation Selector mapping:
        //   0..15   -> U+FE00..U+FE0F   (16 selectors)
        //   16..255 -> U+E0100..U+E01EF (240 selectors)
        public static boolean isVs(int cp) {
            return (cp >= 0xFE00 && cp <= 0xFE0F) || (cp >= 0xE0100 && cp <= 0xE01EF);
        }

        public static int toVs(int value) {
            if (value < 0 || value > 255) {
                throw new IllegalArgumentException("Byte value must be in 0..255, got " + value);
            }
            return value <= 15 ? 0xFE00 + value : 0xE0100 + (value - 16);
        }

        public static int fromVs(int cp) {
            if (cp >= 0xFE00 && cp <= 0xFE0F) return cp - 0xFE00;
            if (cp >= 0xE0100 && cp <= 0xE01EF) return 16 + (cp - 0xE0100);
            throw new IllegalArgumentException("Not a Variation Selector: 0x" + Integer.toHexString(cp));
        }

        public static String cleanCarrier(String s) {
            StringBuilder sb = new StringBuilder();
            s.codePoints().forEach(cp -> {
                if (!isVs(cp)) sb.appendCodePoint(cp);
            });
            return sb.toString();
        }

        public static String encodeGlyph(String carrier, byte[] bytes) {
            String clean = cleanCarrier(carrier);
            StringBuilder sb = new StringBuilder(clean);
            for (byte b : bytes) {
                sb.appendCodePoint(toVs(b & 0xFF));
            }
            return sb.toString();
        }

        public static byte[] decodeGlyph(String glyph) {
            List<Byte> out = new ArrayList<>();
            glyph.codePoints().forEach(cp -> {
                if (isVs(cp)) out.add((byte) fromVs(cp));
            });
            byte[] arr = new byte[out.size()];
            for (int i = 0; i < arr.length; i++) {
                arr[i] = out.get(i);
            }
            return arr;
        }

        public static final class ExecResult {
            public int eax, ebx, ecx, edx;
            public String trace = "";
            public String output = "";
            public boolean halted = false;
            public boolean truncated = false;
            public int byteCount;

            public int[] regs() {
                return new int[]{eax, ebx, ecx, edx};
            }
        }

        // Bounds-checked Ring0 x86-32 mini VM:
        // Register encoding for B8..BB, 40..43, 48..4B: 0=EAX, 1=ECX, 2=EDX, 3=EBX
        public static ExecResult executeX86(byte[] code) {
            ExecResult r = new ExecResult();
            r.byteCount = code.length;
            int[] regs = new int[4]; // [0]=EAX, [1]=ECX, [2]=EDX, [3]=EBX
            String[] names = {"EAX", "ECX", "EDX", "EBX"};
            StringBuilder trace = new StringBuilder();
            StringBuilder out = new StringBuilder();
            int ip = 0;
            int steps = 0;
            final int MAX_STEPS = 100_000;

            while (ip < code.length && steps < MAX_STEPS) {
                int op = code[ip] & 0xFF;
                steps++;

                if (op >= 0xB8 && op <= 0xBB) {
                    if (ip + 5 > code.length) { r.truncated = true; break; }
                    int imm = ByteBuffer.wrap(code, ip + 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                    int idx = op - 0xB8;
                    regs[idx] = imm;
                    trace.append("MOV ").append(names[idx]).append(", ").append(imm).append('\n');
                    ip += 5;
                } else if (op == 0x05 || op == 0x2D || op == 0x35 || op == 0x25 || op == 0x0D) {
                    if (ip + 5 > code.length) { r.truncated = true; break; }
                    int imm = ByteBuffer.wrap(code, ip + 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                    if (op == 0x05) { regs[0] += imm; trace.append("ADD EAX, ").append(imm).append('\n'); }
                    else if (op == 0x2D) { regs[0] -= imm; trace.append("SUB EAX, ").append(imm).append('\n'); }
                    else if (op == 0x35) { regs[0] ^= imm; trace.append("XOR EAX, ").append(imm).append('\n'); }
                    else if (op == 0x25) { regs[0] &= imm; trace.append("AND EAX, ").append(imm).append('\n'); }
                    else { regs[0] |= imm; trace.append("OR EAX, ").append(imm).append('\n'); }
                    ip += 5;
                } else if (op >= 0x40 && op <= 0x43) {
                    int idx = op - 0x40;
                    regs[idx]++;
                    trace.append("INC ").append(names[idx]).append('\n');
                    ip++;
                } else if (op >= 0x48 && op <= 0x4B) {
                    int idx = op - 0x48;
                    regs[idx]--;
                    trace.append("DEC ").append(names[idx]).append('\n');
                    ip++;
                } else if (op == 0xCD) {
                    if (ip + 2 > code.length) { r.truncated = true; break; }
                    int imm8 = code[ip + 1] & 0xFF;
                    if (imm8 == 0x10) {
                        out.append((char) (regs[0] & 0xFF));
                    } else if (imm8 == 0x20) {
                        r.halted = true;
                        trace.append("INT 0x20 HALT\n");
                        ip += 2;
                        break;
                    }
                    ip += 2;
                } else if (op == 0x90) {
                    trace.append("NOP\n");
                    ip++;
                } else if (op == 0xC3) {
                    trace.append("RET EAX=").append(regs[0]).append('\n');
                    r.halted = true;
                    break;
                } else {
                    trace.append(String.format("UNK %02X%n", op));
                    ip++;
                }
            }

            r.eax = regs[0];
            r.ecx = regs[1];
            r.edx = regs[2];
            r.ebx = regs[3];
            r.trace = trace.toString();
            r.output = out.toString();
            return r;
        }
    }

    // ========= FACE ROUNDTRIP =========
    public static final class FaceRoundtrip {
        private FaceRoundtrip() {}

        public static final class PowderProtocol {
            public int[] sobel(int[] depth, int w, int h) {
                int[] out = new int[w * h];
                for (int y = 1; y < h - 1; y++) {
                    for (int x = 1; x < w - 1; x++) {
                        int gx = -depth[(y - 1) * w + x - 1] + depth[(y - 1) * w + x + 1]
                                - 2 * depth[y * w + x - 1] + 2 * depth[y * w + x + 1]
                                - depth[(y + 1) * w + x - 1] + depth[(y + 1) * w + x + 1];
                        int gy = -depth[(y - 1) * w + x - 1] - 2 * depth[(y - 1) * w + x] - depth[(y - 1) * w + x + 1]
                                + depth[(y + 1) * w + x - 1] + 2 * depth[(y + 1) * w + x] + depth[(y + 1) * w + x + 1];
                        out[y * w + x] = (int) Math.sqrt(gx * gx + gy * gy);
                    }
                }
                return out;
            }
        }

        public static final class DNA {
            public static final long SEED = -1282928691L;

            public static String pack32(String bases32) {
                long v = 0;
                for (char c : bases32.toCharArray()) {
                    int b = c == 'A' ? 0 : c == 'C' ? 1 : c == 'G' ? 2 : 3;
                    v = (v << 2) | b;
                }
                return String.format("%016x", v);
            }

            public static long fnv1a64(byte[] data) {
                long h = FNV_OFFSET;
                for (byte b : data) {
                    h ^= (b & 0xFFL);
                    h *= FNV_PRIME;
                }
                return h;
            }

            public static long fnv1a(String s) {
                return fnv1a64(s.getBytes(StandardCharsets.UTF_8));
            }

            public static long merkleRootFnv1a64(byte[] data) {
                if (data.length == 0) return fnv1a64(new byte[0]);
                List<Long> level = new ArrayList<>();
                for (int i = 0; i < data.length; i += 8) {
                    int end = Math.min(data.length, i + 8);
                    level.add(fnv1a64(Arrays.copyOfRange(data, i, end)));
                }
                if (level.size() == 1) return level.get(0);
                if (level.size() % 2 == 1) level.add(level.get(level.size() - 1));
                while (level.size() > 1) {
                    List<Long> next = new ArrayList<>();
                    for (int i = 0; i < level.size(); i += 2) {
                        byte[] pair = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
                                .putLong(level.get(i))
                                .putLong(level.get(i + 1))
                                .array();
                        next.add(fnv1a64(pair));
                    }
                    level = next;
                    if (level.size() > 1 && level.size() % 2 == 1) {
                        level.add(level.get(level.size() - 1));
                    }
                }
                return level.get(0);
            }

            public static byte[] sha256(byte[] d) {
                try {
                    return MessageDigest.getInstance("SHA-256").digest(d);
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            }

            public static byte[] merkleLeaf(byte[] data) {
                byte[] buf = new byte[1 + data.length];
                buf[0] = 0x00;
                System.arraycopy(data, 0, buf, 1, data.length);
                return sha256(buf);
            }

            public static byte[] merkleParent(byte[] left, byte[] right) {
                byte[] buf = new byte[1 + left.length + right.length];
                buf[0] = 0x01;
                System.arraycopy(left, 0, buf, 1, left.length);
                System.arraycopy(right, 0, buf, 1 + left.length, right.length);
                return sha256(buf);
            }

            /**
             * RFC 6962 Merkle Tree Hash (section 2.1) built from merkleLeaf/merkleParent:
             * an odd node is carried up, never paired with a copy of itself.
             * Empty list = SHA-256 of nothing. Same bytes as JS merkleTreeHashSha256.
             */
            public static byte[] merkleTreeHash(List<byte[]> leaves) {
                if (leaves.isEmpty()) return sha256(new byte[0]);
                List<byte[]> level = new ArrayList<>();
                for (byte[] leaf : leaves) level.add(merkleLeaf(leaf));
                while (level.size() > 1) {
                    List<byte[]> next = new ArrayList<>();
                    for (int i = 0; i + 1 < level.size(); i += 2) next.add(merkleParent(level.get(i), level.get(i + 1)));
                    if (level.size() % 2 == 1) next.add(level.get(level.size() - 1));
                    level = next;
                }
                return level.get(0);
            }

            /** RFC 6962 SHA-256 Merkle root over data split into leafSize-byte leaves; same as JS merkleRootSha256. */
            public static byte[] merkleRootSha256(byte[] data, int leafSize) {
                if (leafSize < 1) throw new IllegalArgumentException("leafSize must be positive");
                List<byte[]> leaves = new ArrayList<>();
                for (int i = 0; i < data.length; i += leafSize) {
                    leaves.add(Arrays.copyOfRange(data, i, Math.min(data.length, i + leafSize)));
                }
                return merkleTreeHash(leaves);
            }

            public static String hex(byte[] b) {
                StringBuilder sb = new StringBuilder(b.length * 2);
                for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
                return sb.toString();
            }
        }

        public static final class Wasm {
            private Wasm() {}

            private static void writeUleb128(ByteArrayOutputStream out, int value) {
                int v = value;
                do {
                    int b = v & 0x7F;
                    v >>>= 7;
                    if (v != 0) b |= 0x80;
                    out.write(b);
                } while (v != 0);
            }

            private static void writeSection(ByteArrayOutputStream out, int id, byte[] body) {
                out.write(id);
                writeUleb128(out, body.length);
                out.write(body, 0, body.length);
            }

            /**
             * Build a spec-valid WebAssembly 1.0 module with exported `run() -> 15`,
             * 64 KiB `memory`, active data segment at 0x00, and ULEB128 custom sections.
             */
            public static byte[] buildWasmWithCustomSections(byte[] payload, Map<String, byte[]> custom) {
                if (payload.length > 65536) {
                    throw new IllegalArgumentException("Payload exceeds 64 KiB WASM page: " + payload.length);
                }
                ByteArrayOutputStream wasm = new ByteArrayOutputStream();
                // Magic + version 1
                wasm.writeBytes(new byte[]{0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00});
                // Type: () -> i32
                writeSection(wasm, 0x01, new byte[]{0x01, 0x60, 0x00, 0x01, 0x7F});
                // Function: 1 func of type 0
                writeSection(wasm, 0x03, new byte[]{0x01, 0x00});
                // Memory: 1 page (64 KiB)
                writeSection(wasm, 0x05, new byte[]{0x01, 0x00, 0x01});
                // Export: "run" (func 0), "memory" (mem 0)
                ByteArrayOutputStream exp = new ByteArrayOutputStream();
                byte[] runName = "run".getBytes(StandardCharsets.UTF_8);
                byte[] memName = "memory".getBytes(StandardCharsets.UTF_8);
                exp.write(0x02);
                writeUleb128(exp, runName.length); exp.writeBytes(runName); exp.write(0x00); exp.write(0x00);
                writeUleb128(exp, memName.length); exp.writeBytes(memName); exp.write(0x02); exp.write(0x00);
                writeSection(wasm, 0x07, exp.toByteArray());
                // Code: i32.const 15 (0x41 0x0F), end (0x0B)
                writeSection(wasm, 0x0A, new byte[]{0x01, 0x04, 0x00, 0x41, 0x0F, 0x0B});
                // Data: active segment mem 0 @ i32.const 0
                ByteArrayOutputStream dataSec = new ByteArrayOutputStream();
                dataSec.writeBytes(new byte[]{0x01, 0x00, 0x41, 0x00, 0x0B});
                writeUleb128(dataSec, payload.length);
                dataSec.writeBytes(payload);
                writeSection(wasm, 0x0B, dataSec.toByteArray());

                // Custom sections (0x00)
                if (custom != null) {
                    for (Map.Entry<String, byte[]> e : custom.entrySet()) {
                        byte[] nameBytes = e.getKey().getBytes(StandardCharsets.UTF_8);
                        byte[] dataBytes = e.getValue();
                        ByteArrayOutputStream sec = new ByteArrayOutputStream();
                        writeUleb128(sec, nameBytes.length);
                        sec.writeBytes(nameBytes);
                        sec.writeBytes(dataBytes);
                        writeSection(wasm, 0x00, sec.toByteArray());
                    }
                }
                return wasm.toByteArray();
            }
        }

        public static final class EmojiCarrier {
            public String hideWasmInEmoji(byte[] wasm) {
                return ZeroProtocol.encodeGlyph("🧠", wasm);
            }

            public byte[] reveal(String glyph) {
                return ZeroProtocol.decodeGlyph(glyph);
            }
        }
    }

    // ========= WASM SCRAPER =========
    public static final class WasmScraper {
        public byte[] transmute(byte[] payload, String ext) {
            Map<String, byte[]> custom = new LinkedHashMap<>();
            custom.put("fraymus.plasmid", ">FRAYNIX_FACE_PLASMID seed=-1282928691 length=8192".getBytes(StandardCharsets.UTF_8));
            custom.put("fraymus." + ext, payload);
            custom.put("fraymus.zero_protocol", new byte[]{(byte) 0xB8, 0x0A, 0x00, 0x00, 0x00, 0x05, 0x05, 0x00, 0x00, 0x00, (byte) 0xC3});
            custom.put("fraymus.powder", new byte[]{0x01, 0x02});
            custom.put("fraymus.scraped_layout", "DOM|Unicode|hash|manifest|provenance".getBytes(StandardCharsets.UTF_8));
            return FaceRoundtrip.Wasm.buildWasmWithCustomSections(payload, custom);
        }

        public String provenance(byte[] wasm) {
            byte[] h = FaceRoundtrip.DNA.sha256(wasm);
            return Base64.getEncoder().encodeToString(h).substring(0, 16);
        }
    }

    // ========= SKILL FEDERATION ROUTER =========
    public static final class RouteResult {
        public long seed;
        public String genome;
        public long[] hypervector;
        public double seal;
        public String[] domains;
        public String routing;
        public String glyph;
        public byte[] decoded;
        public int eax;
        public boolean verified;
        public byte[] wasm;
        public long merkleRoot;
    }

    public static RouteResult route(String intent, long seed) {
        RouteResult r = new RouteResult();
        r.seed = seed;
        String low = intent.toLowerCase();
        List<String> dom = new ArrayList<>();
        if (low.matches(".*(glyph|emoji|x86|bare.metal|zero.protocol|ring0|b8 0a|mov eax).*")) dom.add("baremetal");
        if (low.matches(".*(face|plasmid|dna|humpty|powder|voice|wave|φ).*")) dom.add("genesis");
        if (low.matches(".*(scrape|base44|dom|html|wasm.scraper|perception|emoji-cpu).*")) dom.add("io");
        if (low.matches(".*(wasm|transmute|png|plasmid).*")) dom.add("transmutation");
        if (dom.isEmpty()) dom.add("genesis");
        r.domains = dom.toArray(new String[0]);

        StringBuilder gb = new StringBuilder();
        long s = seed;
        for (int i = 0; i < 64; i++) {
            s += 0x9e3779b97f4a7c15L;
            long z = s;
            z = (z ^ (z >>> 30)) * 0xbf58476d1ce4e5b9L;
            z = (z ^ (z >>> 27)) * 0x94d049bb133111ebL;
            z = z ^ (z >>> 31);
            gb.append("ACGT".charAt((int) (z & 3)));
        }
        r.genome = gb.toString();
        r.hypervector = new long[]{
                seed,
                seed ^ 0x9e3779b97f4a7c15L,
                FaceRoundtrip.DNA.fnv1a(low),
                (long) PHI_75
        };
        r.seal = PHI_75;
        r.routing = String.join("+", r.domains) + "@" + seed;
        return r;
    }

    public static RouteResult execute(String intent, Map<String, Object> opts) {
        long seed = opts.get("seed") instanceof Number n ? n.longValue() : SEED_DEFAULT;
        RouteResult rr = route(intent, seed);
        byte[] code = new byte[]{(byte) 0xB8, 0x0A, 0x00, 0x00, 0x00, 0x05, 0x05, 0x00, 0x00, 0x00, (byte) 0xC3};
        String glyph = ZeroProtocol.encodeGlyph("🧠", code);
        byte[] decoded = ZeroProtocol.decodeGlyph(glyph);
        ZeroProtocol.ExecResult ex = ZeroProtocol.executeX86(decoded);
        rr.glyph = glyph;
        rr.decoded = decoded;
        rr.eax = ex.eax;
        rr.verified = Arrays.equals(code, decoded) && ex.halted && !ex.truncated && ex.eax == 15;
        rr.wasm = new WasmScraper().transmute(code, "x86");
        rr.merkleRoot = FaceRoundtrip.DNA.merkleRootFnv1a64(rr.wasm);
        return rr;
    }

    public static void main(String[] args) {
        Map<String, Object> opts = new HashMap<>();
        opts.put("seed", SEED_DEFAULT);
        RouteResult r = execute("zero-protocol face-roundtrip wasm-scraper B8 0A 00 00 00 05 05 00 00 00 C3", opts);
        System.out.println("FRAYMUS ULTIMATE JAVA BARE-METAL");
        System.out.println("Route: " + r.routing + " domains=" + Arrays.toString(r.domains));
        System.out.println("Glyph codePoints=" + r.glyph.codePoints().count() + " decoded=" + r.decoded.length + " EAX=" + r.eax + " verified=" + r.verified);
        System.out.println("WASM bytes=" + r.wasm.length + " FNV1a-64 MerkleRoot=0x" + String.format("%016x", r.merkleRoot));
        System.out.println("SHA-256 RFC6962 MerkleRoot(leaf=32)=" + FaceRoundtrip.DNA.hex(FaceRoundtrip.DNA.merkleRootSha256(r.wasm, 32)));
    }
}
