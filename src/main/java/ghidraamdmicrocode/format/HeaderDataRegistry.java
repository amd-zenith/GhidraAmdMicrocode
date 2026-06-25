/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;

/** Families without their own model (e.g. 0x16, 0x17) fall back to {@link HeaderDataDefault}. */
public final class HeaderDataRegistry {

	private HeaderDataRegistry() {
	}

	public static boolean isModeled(int family) {
		switch (family) {
		case 0x0F:
		case 0x10:
		case 0x11:
		case 0x12:
		case 0x14:
		case 0x15:
		case 0x19:
		case 0x1A:
			return true;
		default:
			return false;
		}
	}

	public static HeaderData read(BinaryReader reader, long offset, int family) throws IOException {
		switch (family) {
		case 0x0F:
		case 0x10:
		case 0x11:
		case 0x12:
			return HeaderDataFam0fto12.read(reader, offset);
		case 0x14:
		case 0x15:
			return HeaderDataFam14to15.read(reader, offset);
		case 0x19:
		case 0x1A:
			return HeaderDataFam19to1a.read(reader, offset);
		default:
			return HeaderDataDefault.read(reader, offset);
		}
	}
}
