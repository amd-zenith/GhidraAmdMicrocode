/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.StructConverter;

/**
 * The block right after the 32-byte header core: opaque on Jaguar (0x16, see
 * {@link SignatureFam16}), an RSA block on Zen ({@link SignatureFam17Plus}). Other
 * families have no slot.
 */
public abstract class Signature implements StructConverter {

	public static boolean hasSlot(int family) {
		return sizeForFamily(family) > 0;
	}

	/** 0 if the family has no slot. */
	public static int sizeForFamily(int family) {
		switch (family) {
		case 0x16:
			return SignatureFam16.SIZE;
		case 0x17:
		case 0x19:
		case 0x1A:
			return SignatureFam17Plus.SIZE;
		default:
			return 0;
		}
	}

	/** Returns {@code null} when the family has no signature slot. */
	public static Signature read(BinaryReader reader, long offset, int family) throws IOException {
		switch (family) {
		case 0x16:
			return SignatureFam16.read(reader, offset);
		case 0x17:
		case 0x19:
		case 0x1A:
			return SignatureFam17Plus.read(reader, offset);
		default:
			return null;
		}
	}

	/** A family with no slot is vacuously valid. */
	public static boolean isValidEncoding(BinaryReader reader, long offset, int family) throws IOException {
		if (!hasSlot(family)) {
			return true;
		}
		if (offset + sizeForFamily(family) > reader.length()) {
			return false;
		}
		return read(reader, offset, family).isValid();
	}

	public abstract int getSize();

	/** Whether the block is plausible rather than padding or absent. */
	public abstract boolean isValid();
}
