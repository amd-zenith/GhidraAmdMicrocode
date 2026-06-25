/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;
import java.util.List;
import java.util.Set;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.StructConverter;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;
import ghidraamdmicrocode.utils.Bcd;

/** Little-endian packed-BCD date {@code 0xMMDDYYYY} (e.g. {@code 0x12282021} is 2021-12-28). */
public final class PatchDate implements StructConverter {

	public static final int SIZE = 4;

	public static final String DATA_TYPE_NAME = "ucode_date";

	private static final CategoryPath CATEGORY_PATH = new CategoryPath("/AMD");

	public static final int NIBBLE_COUNT = 8;

	private static final int MONTH_SHIFT = 24;
	private static final int DAY_SHIFT = 16;
	private static final int YEAR_SHIFT = 0;

	private static final int MONTH_NIBBLES = 2;
	private static final int DAY_NIBBLES = 2;
	private static final int YEAR_NIBBLES = 4;

	// Loose bounds, only to reject obviously bogus values when probing a file.
	private static final int MIN_YEAR = 1990;
	private static final int MAX_YEAR = 2099;

	// Legitimate patches that ship an out-of-range date (month 13).
	private static final Set<List<Integer>> KNOWN_EXCEPTIONS = Set.of(List.of(2011, 13, 9));

	private final int year;
	private final int month;
	private final int day;

	private PatchDate(int year, int month, int day) {
		this.year = year;
		this.month = month;
		this.day = day;
	}

	/** Does not validate; check {@link #isValidEncoding(int)} first when the source is untrusted. */
	public static PatchDate decode(int raw) {
		int month = Bcd.decodeBcd(raw >>> MONTH_SHIFT, MONTH_NIBBLES);
		int day = Bcd.decodeBcd(raw >>> DAY_SHIFT, DAY_NIBBLES);
		int year = Bcd.decodeBcd(raw >>> YEAR_SHIFT, YEAR_NIBBLES);
		return new PatchDate(year, month, day);
	}

	public static PatchDate read(BinaryReader reader, long offset) throws IOException {
		return PatchDate.decode(reader.readInt(offset));
	}

	@Override
	public DataType toDataType() {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.add(WORD, "year", "BCD encoded year");
		struct.add(BYTE, "day", "BCD encoded day");
		struct.add(BYTE, "month", "BCD encoded month");
		return struct;
	}

	public static boolean isValidEncoding(int raw) {
		return Bcd.isBcd(raw, NIBBLE_COUNT) && decode(raw).isPlausible();
	}

	public static boolean isValidEncoding(BinaryReader reader, long offset) throws IOException {
		return PatchDate.isValidEncoding(reader.readInt(offset));
	}

	public boolean isPlausible() {
		if (KNOWN_EXCEPTIONS.contains(List.of(year, month, day))) {
			return true;
		}
		return month >= 1 && month <= 12 && day >= 1 && day <= 31 && year >= MIN_YEAR && year <= MAX_YEAR;
	}

	public int getYear() {
		return year;
	}

	public int getMonth() {
		return month;
	}

	public int getDay() {
		return day;
	}

	@Override
	public String toString() {
		return String.format("%04d-%02d-%02d", year, month, day);
	}
}
