/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;

/**
 * Families 0x0f-0x12 open the body with the match registers then triads; Zen
 * (0x17, 0x19, 0x1a) does the same with quads; 0x14/0x15 open with a frame.
 * Other families, and any encrypted body, are kept as raw bytes.
 */
public final class BodyDataRegistry {

	private BodyDataRegistry() {
	}

	public static boolean isModeled(int family) {
		switch (family) {
		case 0x0F:
		case 0x10:
		case 0x11:
		case 0x12:
		case 0x14:
		case 0x15:
		case 0x17:
		case 0x19:
		case 0x1A:
			return true;
		default:
			return false;
		}
	}

	public static BodyData read(BinaryReader reader, long offset, long length, int family, boolean encrypted)
			throws IOException {
		if (encrypted) {
			return new BodyDataEncrypted(length);
		}
		switch (family) {
		case 0x0F:
		case 0x10:
		case 0x11:
		case 0x12:
			return BodyDataFam0fto12.read(reader, offset, length, family);
		case 0x14:
		case 0x15:
			return BodyDataFam14to15.read(reader, offset, length, family);
		case 0x17:
		case 0x19:
		case 0x1A:
			return BodyDataFam17Plus.read(reader, offset, length, family);
		default:
			return new BodyDataPlaintext(length);
		}
	}
}
