import com.fraymus.metal.UltimateBrick;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

public class UltimateBrickTest {
    public static void main(String[] args) {
        // 1. Lossless 256-byte round-trip across ALL 0..255 byte values
        byte[] allBytes = new byte[256];
        for (int i = 0; i < 256; i++) allBytes[i] = (byte) i;
        String glyph = UltimateBrick.ZeroProtocol.encodeGlyph("🧠", allBytes);
        byte[] decoded = UltimateBrick.ZeroProtocol.decodeGlyph(glyph);
        if (!Arrays.equals(allBytes, decoded)) {
            throw new AssertionError("256-byte lossless VS roundtrip failed");
        }

        // 2. Execute MOV EAX,10; ADD EAX,5; RET -> EAX=15
        Map<String, Object> opts = new HashMap<>();
        opts.put("seed", UltimateBrick.SEED_DEFAULT);
        UltimateBrick.RouteResult rr = UltimateBrick.execute("zero-protocol wasm-scraper", opts);
        if (!rr.verified || rr.eax != 15) {
            throw new AssertionError("Expected verified=true EAX=15, got verified=" + rr.verified + " EAX=" + rr.eax);
        }

        // 3. Truncated x86 payload does not throw IndexOutOfBoundsException
        UltimateBrick.ZeroProtocol.ExecResult trunc = UltimateBrick.ZeroProtocol.executeX86(new byte[]{(byte) 0xB8, 0x0A});
        if (!trunc.truncated) {
            throw new AssertionError("Expected truncated=true on short MOV");
        }

        // 4. Domain-separated RFC-6962 style SHA-256 Merkle leaf != parent
        byte[] leafA = UltimateBrick.FaceRoundtrip.DNA.merkleLeaf(new byte[]{1, 2, 3});
        byte[] leafB = UltimateBrick.FaceRoundtrip.DNA.merkleLeaf(new byte[]{4, 5, 6});
        byte[] parentAB = UltimateBrick.FaceRoundtrip.DNA.merkleParent(leafA, leafB);
        byte[] parentBA = UltimateBrick.FaceRoundtrip.DNA.merkleParent(leafB, leafA);
        if (Arrays.equals(parentAB, parentBA)) {
            throw new AssertionError("Merkle parent must not be commutative");
        }

        System.out.println("ALL_JAVA_TESTS_PASS wasmBytes=" + rr.wasm.length);
    }
}
