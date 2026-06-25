/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.utils;

/** Packed binary-coded-decimal helpers: each nibble holds one decimal digit. */
public final class Bcd {
	private Bcd() {
	}

	public static boolean isBcd(int value, int numNibbles) {
		for (int i = 0; i < numNibbles; i++) {
			if (((value >> (i * 4)) & 0xF) > 9) {
				return false;
			}
		}
		return true;
	}

	/** Decodes packed BCD (e.g. {@code 0x2018 -> 2018}); callers must check {@link #isBcd(int, int)} first. */
	public static int decodeBcd(int value, int numNibbles) {
		int result = 0;
		int multiplier = 1;
		for (int i = 0; i < numNibbles; i++) {
			result += ((value >> (i * 4)) & 0xF) * multiplier;
			multiplier *= 10;
		}
		return result;
	}
}
