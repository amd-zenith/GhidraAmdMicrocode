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

/**
 * Bobcat (0x14) and Bulldozer (0x15). Bit 11 of the equivalence id at offset 24 is
 * not part of the CPUID: it marks the unencrypted variant of patches shipped under
 * two ids. With no body header, this is the only place the encrypted flag lives.
 */
public final class HeaderDataFam14to15 extends HeaderData {

	public static final String DATA_TYPE_NAME = "ucode_header_data_fam14";

	private static final CategoryPath CATEGORY_PATH = new CategoryPath("/AMD");

	/** The body is encrypted exactly when this bit is clear. */
	private static final int UNENCRYPTED_BIT = 1 << 11;

	private final byte[] unknown0;
	private final boolean encrypted;
	private final AmdCpuid cpuid;
	private final byte[] unknown1;

	private HeaderDataFam14to15(byte[] unknown0, boolean encrypted, AmdCpuid cpuid, byte[] unknown1) {
		this.unknown0 = unknown0;
		this.encrypted = encrypted;
		this.cpuid = cpuid;
		this.unknown1 = unknown1;
	}

	public static HeaderDataFam14to15 read(BinaryReader reader, long offset) throws IOException {
		byte[] unknown0 = reader.readByteArray(offset, CPUID_OFFSET);
		int equivalenceId = reader.readUnsignedShort(offset + CPUID_OFFSET);
		byte[] unknown1 = reader.readByteArray(offset + CPUID_OFFSET + 2, SIZE - CPUID_OFFSET - 2);
		boolean encrypted = (equivalenceId & UNENCRYPTED_BIT) == 0;
		AmdCpuid cpuid = AmdCpuid.fromUcodeSignature(equivalenceId & ~UNENCRYPTED_BIT);
		return new HeaderDataFam14to15(unknown0, encrypted, cpuid, unknown1);
	}

	@Override
	public AmdCpuid getCpuid() {
		return cpuid;
	}

	@Override
	public Boolean getEncrypted() {
		return encrypted;
	}

	/** The id as stored, with the unencrypted-variant bit folded back in (the equivalence-table key). */
	public int getEquivalenceId() {
		return cpuid.ucodeSignature() | (encrypted ? 0 : UNENCRYPTED_BIT);
	}

	@Override
	public String describe() {
		return encrypted ? "encrypted" : "plaintext";
	}

	@Override
	public DataType toDataType() {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.add(new ArrayDataType(BYTE, unknown0.length, 1), "unknown0", "Unmodeled");
		struct.add(WORD, "equivalence_id", "Target processor; bit 11 clear = encrypted body");
		struct.add(new ArrayDataType(BYTE, unknown1.length, 1), "unknown1", "Unmodeled");
		return struct;
	}
}
