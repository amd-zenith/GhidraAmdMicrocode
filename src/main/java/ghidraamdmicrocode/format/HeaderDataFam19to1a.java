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
 * Families 0x19 and 0x1a. Both leading fields are optional: zero means "not
 * declared", not a zero-sized patch or patch level 0.
 *
 * <pre>
 * off  0  patch_size_units      u16  patch size, in 16-byte units
 * off  2  required_patch_level  u32  patch level this one expects to supersede
 * off  6  unknown0              8    unmodeled
 * off 14  cpuid                 u16  target processor (packed family/model/stepping)
 * off 16  unknown1              6    unmodeled
 * </pre>
 */
public final class HeaderDataFam19to1a extends HeaderData {

	public static final String DATA_TYPE_NAME = "ucode_header_data_fam19";

	private static final CategoryPath CATEGORY_PATH = new CategoryPath("/AMD");

	public static final int SIZE_UNIT = 16;

	private static final int UNKNOWN0_OFFSET = 6;

	private static final int UNKNOWN0_LENGTH = CPUID_OFFSET - UNKNOWN0_OFFSET;

	private final int patchSizeUnits;
	private final PatchLevel requiredPatchLevel;
	private final byte[] unknown0;
	private final AmdCpuid cpuid;
	private final byte[] unknown1;

	private HeaderDataFam19to1a(int patchSizeUnits, PatchLevel requiredPatchLevel, byte[] unknown0, AmdCpuid cpuid,
			byte[] unknown1) {
		this.patchSizeUnits = patchSizeUnits;
		this.requiredPatchLevel = requiredPatchLevel;
		this.unknown0 = unknown0;
		this.cpuid = cpuid;
		this.unknown1 = unknown1;
	}

	public static HeaderDataFam19to1a read(BinaryReader reader, long offset) throws IOException {
		int patchSizeUnits = reader.readUnsignedShort(offset);
		int required = reader.readInt(offset + 2);
		byte[] unknown0 = reader.readByteArray(offset + UNKNOWN0_OFFSET, UNKNOWN0_LENGTH);
		int cpuid = reader.readUnsignedShort(offset + CPUID_OFFSET);
		byte[] unknown1 = reader.readByteArray(offset + CPUID_OFFSET + 2, SIZE - CPUID_OFFSET - 2);
		return new HeaderDataFam19to1a(patchSizeUnits, required != 0 ? PatchLevel.fromValue(required) : null, unknown0,
				AmdCpuid.fromUcodeSignature(cpuid), unknown1);
	}

	/** 0 where the patch declares no size. */
	public int getPatchSizeUnits() {
		return patchSizeUnits;
	}

	public long getPatchSize() {
		return (long) patchSizeUnits * SIZE_UNIT;
	}

	/** {@code null} where the patch declares none. */
	public PatchLevel getRequiredPatchLevel() {
		return requiredPatchLevel;
	}

	@Override
	public AmdCpuid getCpuid() {
		return cpuid;
	}

	@Override
	public String describe() {
		StringBuilder detail = new StringBuilder();
		if (patchSizeUnits != 0) {
			detail.append(String.format("%d bytes", getPatchSize()));
		}
		if (requiredPatchLevel != null) {
			if (detail.length() > 0) {
				detail.append(", ");
			}
			detail.append("requires 0x").append(requiredPatchLevel);
		}
		return detail.toString();
	}

	@Override
	public DataType toDataType() throws IOException {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.add(WORD, "patch_size_units", "Patch size, in 16-byte units (0 if not declared)");
		// Decoded like the header's own patch level, but only when declared.
		DataType requiredType = requiredPatchLevel != null ? requiredPatchLevel.toDataType() : DWORD;
		struct.add(requiredType, "required_patch_level", "Patch level this patch expects to supersede");
		struct.add(new ArrayDataType(BYTE, unknown0.length, 1), "unknown0", "Unmodeled");
		struct.add(WORD, "cpuid", "Target processor (packed family/model/stepping)");
		struct.add(new ArrayDataType(BYTE, unknown1.length, 1), "unknown1", "Unmodeled");
		return struct;
	}
}
