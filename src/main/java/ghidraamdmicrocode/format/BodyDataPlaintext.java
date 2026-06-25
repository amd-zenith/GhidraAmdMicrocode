/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import ghidra.app.util.bin.StructConverter;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;

/** Plaintext body of a family with no body model (e.g. {@code 0x16}), kept as raw bytes. */
public final class BodyDataPlaintext extends BodyData implements StructConverter {

	public static final String DATA_TYPE_NAME = "ucode_body_data_plaintext";

	private final long size;

	public BodyDataPlaintext(long size) {
		this.size = size;
	}

	@Override
	public boolean isEncrypted() {
		return false;
	}

	@Override
	public long getSize() {
		return size;
	}

	@Override
	public DataType toDataType() {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.add(new ArrayDataType(BYTE, (int) size, 1), "unknown0", "Contents, unmodeled");
		return struct;
	}
}
