/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;

/**
 * Families 0x0f-0x12: match registers followed by micro-op triads, kept as stored.
 *
 * <pre>
 * off  0    match_registers  u32[8]
 * off 32    op_triads        28 * n   obfuscated on disk
 * </pre>
 */
public final class BodyDataFam0fto12 extends BodyData {

	public static final OpGroupGeometry GEOMETRY = OpGroupGeometry.TRIAD;

	public static final String OP_TRIAD_DATA_TYPE_NAME = "ucode_op_triad_obfuscated";

	private final MatchRegisters matchRegisters;
	private final byte[] opTriads;

	private BodyDataFam0fto12(MatchRegisters matchRegisters, byte[] opTriads) {
		this.matchRegisters = matchRegisters;
		this.opTriads = opTriads;
	}

	public static BodyDataFam0fto12 read(BinaryReader reader, long offset, long length, int family)
			throws IOException {
		MatchRegisters registers = MatchRegisters.forFamily(reader, offset, length, family);
		if (registers == null) {
			throw new IOException(String.format("family 0x%02x does not open its body with match registers,"
					+ " so it has no family-0x12-or-older body data", family));
		}
		byte[] opTriads = reader.readByteArray(offset + registers.getSize(), (int) (length - registers.getSize()));
		return new BodyDataFam0fto12(registers, opTriads);
	}

	@Override
	public boolean isEncrypted() {
		return false;
	}

	@Override
	public long getSize() {
		return matchRegisters.getSize() + opTriads.length;
	}

	public MatchRegisters getMatchRegisters() {
		return matchRegisters;
	}

	public int getOpTriadsOffset() {
		return matchRegisters.getSize();
	}

	/** Includes any trailing partial triad. */
	public int getOpTriadsSize() {
		return opTriads.length;
	}

	public int getOpTriadCount() {
		return GEOMETRY.groupCount(opTriads.length);
	}

	public boolean holdsWholeTriads() {
		return GEOMETRY.holdsWholeGroups(opTriads.length);
	}

	/** u32 sum of the array, or {@code null} if its length is not a multiple of 4. */
	public Long getOpTriadChecksum() {
		if (opTriads.length % 4 != 0) {
			return null;
		}
		long sum = 0;
		for (int i = 0; i < opTriads.length; i += 4) {
			sum += (opTriads[i] & 0xFFL) | ((opTriads[i + 1] & 0xFFL) << 8) | ((opTriads[i + 2] & 0xFFL) << 16)
					| ((opTriads[i + 3] & 0xFFL) << 24);
		}
		return sum & 0xFFFFFFFFL;
	}

	/**
	 * De-obfuscation only rotates each word and swaps it within its pair, so word
	 * pairs (0,1) (2,3) (4,5) still carry micro-ops 0-2 and word 6 the sequence word.
	 */
	public static DataType opTriadDataType() {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, OP_TRIAD_DATA_TYPE_NAME, 0);
		DataType opWords = new ArrayDataType(DWordDataType.dataType, 2, 4);
		for (int i = 0; i < GEOMETRY.getOpsPerGroup(); i++) {
			struct.add(opWords, "op" + i, "Micro-op " + i + " (obfuscated u32 word pair)");
		}
		struct.add(DWordDataType.dataType, "sequence_word", "Sequence control word (obfuscated)");
		return struct;
	}
}
