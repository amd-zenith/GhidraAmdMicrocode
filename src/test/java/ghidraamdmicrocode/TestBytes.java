/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode;

import java.io.ByteArrayOutputStream;
import java.util.HexFormat;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteArrayProvider;

public final class TestBytes {

	private final ByteArrayOutputStream out = new ByteArrayOutputStream();

	public TestBytes u8(int value) {
		out.write(value);
		return this;
	}

	public TestBytes u16(int value) {
		return u8(value).u8(value >>> 8);
	}

	public TestBytes u32(long value) {
		return u16((int) value).u16((int) (value >>> 16));
	}

	public TestBytes u64(long value) {
		return u32(value).u32(value >>> 32);
	}

	public TestBytes fill(int count, int value) {
		for (int i = 0; i < count; i++) {
			u8(value);
		}
		return this;
	}

	public TestBytes bytes(byte[] value) {
		out.writeBytes(value);
		return this;
	}

	public byte[] toArray() {
		return out.toByteArray();
	}

	public static BinaryReader reader(byte[] data) {
		return new BinaryReader(new ByteArrayProvider(data), /* isLittleEndian= */ true);
	}

	public BinaryReader reader() {
		return reader(toArray());
	}

	public static byte[] hex(String hex) {
		return HexFormat.of().parseHex(hex);
	}
}
