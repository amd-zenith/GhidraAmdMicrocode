/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import ghidra.app.util.bin.StructConverter;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;

public final class BodyDataEncrypted extends BodyData implements StructConverter {

	public static final String DATA_TYPE_NAME = "ucode_body_data_encrypted";

	private final long size;

	public BodyDataEncrypted(long size) {
		this.size = size;
	}

	@Override
	public boolean isEncrypted() {
		return true;
	}

	@Override
	public long getSize() {
		return size;
	}

	@Override
	public DataType toDataType() {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.add(new ArrayDataType(BYTE, (int) size, 1), "data", "Encrypted contents, opaque");
		return struct;
	}
}
