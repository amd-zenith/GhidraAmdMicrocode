/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;
import java.util.Set;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.StructConverter;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;

/**
 * 8-byte header opening the body of the signed families (those with a
 * {@link Signature} slot). Layouts differ only in offset 2-3.
 *
 * <pre>
 * offset 0  init_flag  u8   run the patch immediately after loading (0 / 1)
 * offset 1  encrypted  u8   instruction body is encrypted (0 / 1)
 * offset 2  &lt;family&gt;        0x16/0x17/0x19: two unknown bytes (zero); 0x1a: copy of the header loader id
 * offset 4  rev        u32  patch level; mirrors the header patch_id
 * </pre>
 */
public abstract class BodyHeader implements StructConverter {

	public static final int SIZE = 8;

	protected static final CategoryPath CATEGORY_PATH = new CategoryPath("/AMD");

	protected static final int REV_OFFSET = 4;

	private static final Set<Integer> FAMILIES = Set.of(0x16, 0x17, 0x19, 0x1A);

	private final int initFlag;
	private final int encrypted;
	private final int rev;

	protected BodyHeader(int initFlag, int encrypted, int rev) {
		this.initFlag = initFlag;
		this.encrypted = encrypted;
		this.rev = rev;
	}

	public static boolean hasBodyHeader(int family) {
		return FAMILIES.contains(family);
	}

	/** Returns {@code null} when the family has no body header or the file is too short for one. */
	public static BodyHeader read(BinaryReader reader, long offset, int family) throws IOException {
		if (!hasBodyHeader(family) || offset + SIZE > reader.length()) {
			return null;
		}
		if (family == 0x1A) {
			return BodyHeaderFam1a.read(reader, offset);
		}
		return BodyHeaderFam16to19.read(reader, offset);
	}

	public boolean isValid() {
		return (initFlag == 0 || initFlag == 1) && (encrypted == 0 || encrypted == 1);
	}

	public boolean matchesPatchLevel(int patchLevel) {
		return rev == patchLevel;
	}

	public boolean isEncrypted() {
		return encrypted != 0;
	}

	public int getInitFlag() {
		return initFlag;
	}

	public int getEncrypted() {
		return encrypted;
	}

	public int getRev() {
		return rev;
	}

	@Override
	public abstract DataType toDataType();

	@Override
	public String toString() {
		return String.format("init_flag=0x%02x, encrypted=0x%02x, rev=0x%08x", initFlag, encrypted, rev);
	}
}
