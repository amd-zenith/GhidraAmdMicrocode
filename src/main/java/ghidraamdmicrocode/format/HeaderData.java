/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.StructConverter;
import ghidraamdmicrocode.utils.AmdCpuid;

/**
 * The 22-byte region at header offsets 10-31. Every layout carries the target
 * {@code cpuid} at offset 24; offsets 10-23 vary by family (0x0f-0x12 pack a triad
 * count, init flag and checksum there, the rest leave them unmodeled).
 */
public abstract class HeaderData implements StructConverter {

	public static final int SIZE = 22;

	/** Offset of the region within the patch header. */
	public static final int OFFSET = 10;

	/** Offset of the {@code cpuid} field within the region (file offset 24). */
	static final int CPUID_OFFSET = 14;

	public static HeaderData read(BinaryReader reader, long offset, int family) throws IOException {
		return HeaderDataRegistry.read(reader, offset, family);
	}

	/** On the pre-Zen families this is the equivalence-table key: usually a packed CPUID, occasionally an equivalence id. */
	public abstract AmdCpuid getCpuid();

	/** {@code null} means the header carries no flag (not {@code false}); the body header decides instead. */
	public Boolean getEncrypted() {
		return null;
	}

	public String describe() {
		return "";
	}
}
