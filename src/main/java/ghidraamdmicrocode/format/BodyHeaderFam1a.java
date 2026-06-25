/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;

/** Family 0x1a: like {@link BodyHeaderFam16to19}, but offset 2-3 holds a copy of the header's loader id. */
public final class BodyHeaderFam1a extends BodyHeader {

	public static final String DATA_TYPE_NAME = "ucode_body_header_fam1a";

	private static final int LOADER_ID_OFFSET = 2;

	private final LoaderId loaderId;

	private BodyHeaderFam1a(int initFlag, int encrypted, LoaderId loaderId, int rev) {
		super(initFlag, encrypted, rev);
		this.loaderId = loaderId;
	}

	public static BodyHeaderFam1a read(BinaryReader reader, long offset) throws IOException {
		int initFlag = reader.readUnsignedByte(offset);
		int encrypted = reader.readUnsignedByte(offset + 1);
		LoaderId loaderId = LoaderId.read(reader, offset + LOADER_ID_OFFSET);
		int rev = reader.readInt(offset + REV_OFFSET);
		return new BodyHeaderFam1a(initFlag, encrypted, loaderId, rev);
	}

	public LoaderId getLoaderId() {
		return loaderId;
	}

	@Override
	public DataType toDataType() {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.add(BYTE, "init_flag", "Run the patch immediately after loading");
		struct.add(BYTE, "encrypted", "Set when the instruction body is encrypted");
		struct.add(loaderId.toDataType(), "loader_id", "Copy of the header loader id (Zen 5)");
		struct.add(DWORD, "rev", "Patch level (mirrors header patch_id)");
		return struct;
	}

	@Override
	public String toString() {
		return String.format("init_flag=0x%02x, encrypted=0x%02x, loader_id=0x%s, rev=0x%08x", getInitFlag(),
				getEncrypted(), loaderId, getRev());
	}
}
