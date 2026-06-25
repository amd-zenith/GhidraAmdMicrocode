/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;
import ghidraamdmicrocode.utils.AmdCpuid;

/** Families without a specific model (0x16, Zen): decodes {@code cpuid} and keeps the rest of the region as raw bytes. */
public final class HeaderDataDefault extends HeaderData {

	public static final String DATA_TYPE_NAME = "ucode_header_data";

	private static final CategoryPath CATEGORY_PATH = new CategoryPath("/AMD");

	private final byte[] unknown0;
	private final AmdCpuid cpuid;
	private final byte[] unknown1;

	private HeaderDataDefault(byte[] unknown0, AmdCpuid cpuid, byte[] unknown1) {
		this.unknown0 = unknown0;
		this.cpuid = cpuid;
		this.unknown1 = unknown1;
	}

	public static HeaderDataDefault read(BinaryReader reader, long offset) throws IOException {
		byte[] unknown0 = reader.readByteArray(offset, CPUID_OFFSET);
		int cpuid = reader.readUnsignedShort(offset + CPUID_OFFSET);
		byte[] unknown1 = reader.readByteArray(offset + CPUID_OFFSET + 2, SIZE - CPUID_OFFSET - 2);
		return new HeaderDataDefault(unknown0, AmdCpuid.fromUcodeSignature(cpuid), unknown1);
	}

	@Override
	public AmdCpuid getCpuid() {
		return cpuid;
	}

	@Override
	public DataType toDataType() {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.add(new ArrayDataType(BYTE, unknown0.length, 1), "unknown0", "Unmodeled header tail");
		struct.add(WORD, "cpuid", "Target processor (packed family/model/stepping)");
		struct.add(new ArrayDataType(BYTE, unknown1.length, 1), "unknown1", "Unmodeled header tail");
		return struct;
	}
}
