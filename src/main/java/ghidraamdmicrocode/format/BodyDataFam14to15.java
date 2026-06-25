/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.StructConverter;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;

/**
 * Bobcat (0x14) and Bulldozer (0x15): the body opens with a 16-byte frame that
 * ends in a copy of the header's patch level. The frame lies inside the encrypted
 * region, so it only reads back on a plaintext body.
 *
 * <pre>
 * off  0  unknown0     12   word at offset 8 is zero
 * off 12  patch_level  u32  copy of the header's patch level
 * off 16  unknown1     n    microcode, unmodeled
 * </pre>
 */
public final class BodyDataFam14to15 extends BodyData implements StructConverter {

	public static final String DATA_TYPE_NAME = "ucode_body_data_fam14";

	public static final int FRAME_SIZE = 16;

	public static final int PATCH_LEVEL_OFFSET = 12;

	private static final int RESERVED_OFFSET = 8;

	private final byte[] unknown0;
	private final PatchLevel patchLevel;
	private final long unknown1Size;

	private BodyDataFam14to15(byte[] unknown0, PatchLevel patchLevel, long unknown1Size) {
		this.unknown0 = unknown0;
		this.patchLevel = patchLevel;
		this.unknown1Size = unknown1Size;
	}

	public static BodyDataFam14to15 read(BinaryReader reader, long offset, long length, int family)
			throws IOException {
		if (length < FRAME_SIZE) {
			throw new IOException(String.format("not enough bytes for the family 0x%02x body frame: got %d, need %d",
					family, length, FRAME_SIZE));
		}
		byte[] unknown0 = reader.readByteArray(offset, PATCH_LEVEL_OFFSET);
		PatchLevel patchLevel = PatchLevel.read(reader, offset + PATCH_LEVEL_OFFSET);
		return new BodyDataFam14to15(unknown0, patchLevel, length - FRAME_SIZE);
	}

	@Override
	public boolean isEncrypted() {
		return false;
	}

	@Override
	public long getSize() {
		return FRAME_SIZE + unknown1Size;
	}

	public PatchLevel getPatchLevel() {
		return patchLevel;
	}

	public long getUnknown1Size() {
		return unknown1Size;
	}

	/**
	 * Checks the word at offset 8 is zero and the patch level mirrors the header's.
	 * An encrypted body reads as ciphertext here, so this cross-checks the header's
	 * encrypted flag.
	 */
	public static boolean frameIsReadable(BinaryReader reader, long offset, long length, PatchLevel patchLevel)
			throws IOException {
		if (length < FRAME_SIZE) {
			return false;
		}
		long reserved = reader.readUnsignedInt(offset + RESERVED_OFFSET);
		int mirror = reader.readInt(offset + PATCH_LEVEL_OFFSET);
		return reserved == 0 && mirror == patchLevel.getValue();
	}

	@Override
	public DataType toDataType() throws IOException {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.add(new ArrayDataType(BYTE, unknown0.length, 1), "unknown0", "Unmodeled (word at offset 8 is zero)");
		struct.add(patchLevel.toDataType(), "patch_level", "Copy of the header patch level");
		if (unknown1Size > 0) {
			struct.add(new ArrayDataType(BYTE, (int) unknown1Size, 1), "unknown1", "Microcode, unmodeled");
		}
		return struct;
	}
}
