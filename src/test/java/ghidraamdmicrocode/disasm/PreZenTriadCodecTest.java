/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.disasm;

import static ghidraamdmicrocode.TestBytes.hex;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;

import java.util.Arrays;

import org.junit.Test;

public class PreZenTriadCodecTest {

	// Raw triad, its index, and the decoded triad (three micro-ops and the sequence word, little-endian).
	private static final String[][] REFERENCE_VECTORS = {
		{ "000102030405060708090a0b0c0d0e0f101112131415161718191a1b", "0",
			"fffefdfc7dfd7cfcbd7d3dfd5e3e1e7eeedecefe574f475f9b97939f" },
		{ "000102030405060708090a0b0c0d0e0f101112131415161718191a1b", "1",
			"fdfbf9fffaf9f8fbfb7afa7b7c3cfcbcbd9dfddd9e8ebeae2f273f37" },
		{ "0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2", "5",
			"fe59b590b663110f3e15ec624cb827e3ffb46a48ebc6a1102b9906be" },
		{ "fff6ede4dbd2c9c0b7aea59c938a81786f665d544b423930271e150c", "31",
			"0d8004890f498bcd0c294a6bc856e77785cc145dd3f61a3fb1c3d5e7" },
	};

	@Test
	public void matchesTheReferenceParser() {
		for (String[] vector : REFERENCE_VECTORS) {
			int index = Integer.parseInt(vector[1]);
			// Place the triad at its index so the codec keys it the same way.
			byte[] body = new byte[(index + 1) * PreZenTriadCodec.TRIAD_SIZE];
			System.arraycopy(hex(vector[0]), 0, body, index * PreZenTriadCodec.TRIAD_SIZE,
					PreZenTriadCodec.TRIAD_SIZE);
			byte[] decoded = PreZenTriadCodec.deobfuscate(body, index + 1);
			assertArrayEquals("triad at index " + index, hex(vector[2]), Arrays.copyOfRange(decoded,
					index * PreZenTriadCodec.TRIAD_SIZE, (index + 1) * PreZenTriadCodec.TRIAD_SIZE));
		}
	}

	@Test
	public void storedTriadsAreBitInverted() {
		// Rotation and the pair swap leave an all-zero triad unchanged, so the
		// inversion alone decides it: zero bytes on disk are logical all ones.
		byte[] ones = new byte[PreZenTriadCodec.TRIAD_SIZE];
		Arrays.fill(ones, (byte) 0xFF);
		assertArrayEquals(ones, PreZenTriadCodec.deobfuscate(new byte[PreZenTriadCodec.TRIAD_SIZE], 1));
	}

	@Test
	public void theIndexKeysTheTransform() {
		byte[] triad = hex(REFERENCE_VECTORS[0][0]);
		byte[] twice = new byte[2 * PreZenTriadCodec.TRIAD_SIZE];
		System.arraycopy(triad, 0, twice, 0, triad.length);
		System.arraycopy(triad, 0, twice, triad.length, triad.length);
		byte[] decoded = PreZenTriadCodec.deobfuscate(twice, 2);
		assertFalse(Arrays.equals(Arrays.copyOfRange(decoded, 0, 28), Arrays.copyOfRange(decoded, 28, 56)));
	}

	@Test
	public void bytesPastTheLastWholeTriadAreCopiedVerbatim() {
		byte[] body = new byte[PreZenTriadCodec.TRIAD_SIZE + 3];
		body[28] = 1;
		body[29] = 2;
		body[30] = 3;
		byte[] decoded = PreZenTriadCodec.deobfuscate(body, 1);
		assertArrayEquals(new byte[] { 1, 2, 3 }, Arrays.copyOfRange(decoded, 28, 31));
	}
}
