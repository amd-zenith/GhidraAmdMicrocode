/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.disasm;

/**
 * De-obfuscates the micro-op triads of a pre-Zen (K8/K10) patch into plain,
 * disassemblable bytes. The transform uses per-word bit rotations, which a SLEIGH
 * token cannot express, so it is undone here in the loader.
 *
 * <p>
 * A 28-byte triad is seven 32-bit words. For triad index {@code t}, each word
 * {@code k} is read little-endian, rotated right by {@code (t*7 + k) mod 32},
 * then the word pairs {@code (0,1) (2,3) (4,5)} are swapped (the seventh word,
 * the sequence word, is left in place). The three 64-bit micro-ops are the
 * big-endian joins {@code w0:w1}, {@code w2:w3}, {@code w4:w5} and the sequence
 * word is {@code w6}; every bit is then inverted to yield the logical values.
 * </p>
 *
 * <p>
 * The logical micro-ops and sequence word are emitted little-endian so a
 * little-endian SLEIGH token reads each field contiguously.
 * </p>
 */
public final class PreZenTriadCodec {

	/** Three 64-bit ops plus a 32-bit sequence word. */
	public static final int TRIAD_SIZE = 28;

	private static final int WORDS_PER_TRIAD = 7;

	private PreZenTriadCodec() {
	}

	/** Returns a new array of {@code body.length}; bytes past the whole triads are copied through unchanged. */
	public static byte[] deobfuscate(byte[] body, int triadCount) {
		byte[] out = new byte[body.length];
		for (int t = 0; t < triadCount; t++) {
			int base = t * TRIAD_SIZE;
			long[] w = new long[WORDS_PER_TRIAD];
			for (int k = 0; k < WORDS_PER_TRIAD; k++) {
				int off = base + k * 4;
				long v = (body[off] & 0xFFL) | ((body[off + 1] & 0xFFL) << 8)
						| ((body[off + 2] & 0xFFL) << 16) | ((body[off + 3] & 0xFFL) << 24);
				w[k] = rotateRight32(v, t * WORDS_PER_TRIAD + k);
			}
			swap(w, 0, 1);
			swap(w, 2, 3);
			swap(w, 4, 5);
			// Ops are the big-endian joins of the word pairs; invert to logical values.
			writeOpLE(out, base, ~((w[0] << 32) | w[1]));
			writeOpLE(out, base + 8, ~((w[2] << 32) | w[3]));
			writeOpLE(out, base + 16, ~((w[4] << 32) | w[5]));
			writeWordLE(out, base + 24, (int) ~w[6]);
		}
		int consumed = triadCount * TRIAD_SIZE;
		if (consumed < body.length) {
			System.arraycopy(body, consumed, out, consumed, body.length - consumed);
		}
		return out;
	}

	private static long rotateRight32(long value, int n) {
		n &= 31;
		return ((value >>> n) | (value << (32 - n))) & 0xFFFFFFFFL;
	}

	private static void swap(long[] w, int i, int j) {
		long t = w[i];
		w[i] = w[j];
		w[j] = t;
	}

	private static void writeOpLE(byte[] out, int off, long value) {
		for (int i = 0; i < 8; i++) {
			out[off + i] = (byte) (value >>> (8 * i));
		}
	}

	private static void writeWordLE(byte[] out, int off, int value) {
		for (int i = 0; i < 4; i++) {
			out[off + i] = (byte) (value >>> (8 * i));
		}
	}
}
