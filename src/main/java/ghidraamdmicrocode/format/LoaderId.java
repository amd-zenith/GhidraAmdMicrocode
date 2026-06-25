/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.StructConverter;
import ghidra.program.model.data.DataType;

/** The u16 at header offset 8. The parser dispatches on the CPU family from the {@link PatchLevel}, not on this value. */
public final class LoaderId implements StructConverter {

	public static final int SIZE = 2;

	private final int value;

	private LoaderId(int value) {
		this.value = value;
	}

	public static LoaderId fromValue(int value) {
		return new LoaderId(value & 0xFFFF);
	}

	public static LoaderId read(BinaryReader reader, long offset) throws IOException {
		return fromValue(reader.readUnsignedShort(offset));
	}

	public int getValue() {
		return value;
	}

	@Override
	public DataType toDataType() {
		return WORD;
	}

	@Override
	public String toString() {
		return String.format("%04x", value);
	}
}
