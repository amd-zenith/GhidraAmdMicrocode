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

/** Jaguar (0x16): 576 bytes of unknown structure, kept verbatim. Not the RSA block Zen carries. */
public final class SignatureFam16 extends Signature {

	public static final int SIZE = 576;

	public static final String DATA_TYPE_NAME = "signature_jaguar";

	private static final CategoryPath CATEGORY_PATH = new CategoryPath("/AMD");

	private final byte[] data;

	private SignatureFam16(byte[] data) {
		this.data = data;
	}

	public static SignatureFam16 read(BinaryReader reader, long offset) throws IOException {
		return new SignatureFam16(reader.readByteArray(offset, SIZE));
	}

	@Override
	public int getSize() {
		return SIZE;
	}

	public byte[] getData() {
		return data;
	}

	/** Valid unless the block is entirely zero (an absent slot). */
	@Override
	public boolean isValid() {
		for (byte b : data) {
			if (b != 0) {
				return true;
			}
		}
		return false;
	}

	@Override
	public DataType toDataType() {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.add(new ArrayDataType(BYTE, SIZE, 1), "signature", "Family 0x16 signature block (opaque)");
		return struct;
	}
}
