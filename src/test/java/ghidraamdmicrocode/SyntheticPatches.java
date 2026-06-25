/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/** Writes one synthetic patch per body layout the loader handles: valid headers and body geometry, no real microcode. */
public final class SyntheticPatches {

	private SyntheticPatches() {
	}

	public static void main(String[] args) throws IOException {
		Path out = Paths.get(args[0]);
		Files.createDirectories(out);
		write(out, "synthetic_fam0f_k8_plaintext.bin", preZen(0x00000046, 0x0048, 4));
		write(out, "synthetic_fam10_k10_plaintext.bin", preZen(0x01000020, 0x1020, 9));
		write(out, "synthetic_fam0f_k8_malformed.bin", malformedPreZen());
		write(out, "synthetic_fam15_bulldozer_plaintext.bin", bulldozer());
		write(out, "synthetic_fam16_jaguar_plaintext.bin", jaguar());
		write(out, "synthetic_fam17_zen1_plaintext.bin", zen(0x17, 0x0800100b, 0x8004, 0x8010, 22, 64, 0, false));
		write(out, "synthetic_fam19_zen3_encrypted.bin", zen(0x19, 0x0a201025, 0x8005, 0xa210, 38, 128, 0, true));
		write(out, "synthetic_fam1a_zen5_plaintext.bin", zen(0x1a, 0x0b10104e, 0x8015, 0xb110, 62, 369, 28, false));
	}

	private static void write(Path dir, String name, byte[] data) throws IOException {
		Files.write(dir.resolve(name), data);
	}

	/** Deterministic filler bytes, so the files are identical on every run. */
	private static byte[] pseudoRandom(int length, int seed) {
		byte[] out = new byte[length];
		int x = seed;
		for (int i = 0; i < length; i++) {
			x = x * 1103515245 + 12345;
			out[i] = (byte) (x >>> 16);
		}
		return out;
	}

	/** The fixed 10-byte header prologue: date, patch level, loader id. */
	private static TestBytes prologue(int patchLevel, int loaderId) {
		return new TestBytes().u32(0x06142007).u32(patchLevel).u16(loaderId);
	}

	/** K8/K10: header, eight match registers (one in use), {@code triads} triads. */
	private static byte[] preZen(int patchLevel, int cpuid, int triads) {
		byte[] body = pseudoRandom(triads * 28, patchLevel);
		long checksum = 0;
		for (int i = 0; i < body.length; i += 4) {
			checksum += (body[i] & 0xFFL) | (body[i + 1] & 0xFFL) << 8 | (body[i + 2] & 0xFFL) << 16
					| (body[i + 3] & 0xFFL) << 24;
		}
		return prologue(patchLevel, 0x8000).u8(triads).u8(0).u32(checksum & 0xFFFFFFFFL).u32(0).fill(4, 0)
				.u16(cpuid).fill(6, 0xaa)
				.u32(0x070d).fill(7 * 4, 0xff)
				.bytes(body).toArray();
	}

	/** A K8 header followed by too few bytes for its eight match registers. */
	private static byte[] malformedPreZen() {
		return prologue(0x00000046, 0x8000).u8(0).u8(0).u32(0).u32(0).fill(4, 0).u16(0x0048).fill(6, 0xaa)
				.fill(20, 0x11).toArray();
	}

	/** Bulldozer: plaintext (equivalence-id bit 11 set), frame mirroring the patch level, microcode. */
	private static byte[] bulldozer() {
		int patchLevel = 0x06000017;
		return prologue(patchLevel, 0x8002).fill(14, 0).u16(0x6012 | 0x0800).fill(6, 0)
				.bytes(pseudoRandom(8, 7)).u32(0).u32(patchLevel).bytes(pseudoRandom(200, 8)).toArray();
	}

	/** Jaguar: the opaque 576-byte signature slot, a body header, an unmodeled plaintext body. */
	private static byte[] jaguar() {
		int patchLevel = 0x0700010f;
		return prologue(patchLevel, 0x8003).fill(14, 0).u16(0x7000).fill(6, 0).fill(576, 0x5a)
				.u8(0).u8(0).u16(0).u32(patchLevel).bytes(pseudoRandom(100, 9)).toArray();
	}

	/**
	 * A Zen patch: header and RSA signature block, body header, then an encrypted blob or match
	 * registers (the first hooks micro-address 0x0123), NOP-filled quads and zero padding.
	 */
	private static byte[] zen(int family, int patchLevel, int loaderId, int cpuid, int registers, int quads,
			int padding, boolean encrypted) {
		TestBytes out = prologue(patchLevel, loaderId);
		if (family == 0x17) {
			out.fill(14, 0).u16(cpuid).fill(6, 0);
		} else {
			out.u16(0).u32(0).fill(8, 0).u16(cpuid).fill(6, 0);
		}
		out.fill(768, 0x5a).u8(0).u8(encrypted ? 1 : 0).u16(family == 0x1a ? loaderId : 0).u32(patchLevel);
		if (encrypted) {
			return out.bytes(pseudoRandom(2000, family)).toArray();
		}
		out.u32(0x0123 | 1 << 13).fill((registers - 1) * 4, 0);
		for (int q = 0; q < quads; q++) {
			for (int op = 0; op < 4; op++) {
				out.u64(0x007f9c0000000000L);
			}
			out.u32(0x00010000 | q);
		}
		return out.fill(padding, 0).toArray();
	}
}
