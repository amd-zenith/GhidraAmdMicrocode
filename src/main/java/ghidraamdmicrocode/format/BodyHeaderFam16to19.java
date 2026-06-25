/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;

/** Families 0x16, 0x17 and 0x19, which leave offset 2-3 unmodeled (0x1a uses {@link BodyHeaderFam1a}). */
public final class BodyHeaderFam16to19 extends BodyHeader {

	public static final String DATA_TYPE_NAME = "ucode_body_header";

	private final int unknown1;
	private final int unknown2;

	private BodyHeaderFam16to19(int initFlag, int encrypted, int unknown1, int unknown2, int rev) {
		super(initFlag, encrypted, rev);
		this.unknown1 = unknown1;
		this.unknown2 = unknown2;
	}

	public static BodyHeaderFam16to19 read(BinaryReader reader, long offset) throws IOException {
		int initFlag = reader.readUnsignedByte(offset);
		int encrypted = reader.readUnsignedByte(offset + 1);
		int unknown1 = reader.readUnsignedByte(offset + 2);
		int unknown2 = reader.readUnsignedByte(offset + 3);
		int rev = reader.readInt(offset + REV_OFFSET);
		return new BodyHeaderFam16to19(initFlag, encrypted, unknown1, unknown2, rev);
	}

	public int getUnknown1() {
		return unknown1;
	}

	public int getUnknown2() {
		return unknown2;
	}

	@Override
	public DataType toDataType() {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.add(BYTE, "init_flag", "Run the patch immediately after loading");
		struct.add(BYTE, "encrypted", "Set when the instruction body is encrypted");
		struct.add(BYTE, "unknown1", "Unknown (zero across the 0x16/0x17/0x19 corpus)");
		struct.add(BYTE, "unknown2", "Unknown (zero across the 0x16/0x17/0x19 corpus)");
		struct.add(DWORD, "rev", "Patch level (mirrors header patch_id)");
		return struct;
	}
}
