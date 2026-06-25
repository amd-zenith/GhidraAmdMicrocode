/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.StructureDataType;

/**
 * Zen families (0x17, 0x19, 0x1a): match registers followed by micro-op quads.
 *
 * <pre>
 * off 0          match_registers  u32[n]   packed pairs of ROM addresses
 * off 4*n        op_quads         36 * m   stored in the clear
 * off 4*n+36*m   padding          zeros    family 0x1a only
 * </pre>
 *
 * The quad region ends at the first all-zero quad: a real quad never is, since an
 * idle quad is filled with the NOP micro-op.
 */
public final class BodyDataFam17Plus extends BodyData {

	public static final OpGroupGeometry GEOMETRY = OpGroupGeometry.QUAD;

	public static final String OP_QUAD_DATA_TYPE_NAME = "ucode_op_quad";

	private final MatchRegisters matchRegisters;
	private final byte[] opQuads;
	private final int quadRegionSize;

	private BodyDataFam17Plus(MatchRegisters matchRegisters, byte[] opQuads) {
		this.matchRegisters = matchRegisters;
		this.opQuads = opQuads;
		this.quadRegionSize = quadRegionSize(opQuads);
	}

	public static BodyDataFam17Plus read(BinaryReader reader, long offset, long length, int family)
			throws IOException {
		MatchRegisters registers = MatchRegisters.forFamily(reader, offset, length, family);
		if (registers == null) {
			throw new IOException(String.format(
					"family 0x%02x does not open its body with match registers, so it has no Zen body data", family));
		}
		byte[] opQuads = reader.readByteArray(offset + registers.getSize(), (int) (length - registers.getSize()));
		return new BodyDataFam17Plus(registers, opQuads);
	}

	private static int quadRegionSize(byte[] opQuads) {
		int step = GEOMETRY.getGroupSize();
		int size = 0;
		while (size + step <= opQuads.length && !isZero(opQuads, size, step)) {
			size += step;
		}
		return size;
	}

	private static boolean isZero(byte[] bytes, int offset, int length) {
		for (int i = offset; i < offset + length; i++) {
			if (bytes[i] != 0) {
				return false;
			}
		}
		return true;
	}

	@Override
	public boolean isEncrypted() {
		return false;
	}

	@Override
	public long getSize() {
		return matchRegisters.getSize() + opQuads.length;
	}

	public MatchRegisters getMatchRegisters() {
		return matchRegisters;
	}

	public int getOpQuadsOffset() {
		return matchRegisters.getSize();
	}

	/** Includes any trailing padding. */
	public int getOpQuadsSize() {
		return opQuads.length;
	}

	public int getOpQuadCount() {
		return quadRegionSize / GEOMETRY.getGroupSize();
	}

	public int getOpQuadPaddingSize() {
		return opQuads.length - quadRegionSize;
	}

	/** True when the array is whole quads followed only by zero padding. */
	public boolean holdsWholeQuads() {
		return isZero(opQuads, quadRegionSize, opQuads.length - quadRegionSize);
	}

	public static DataType opQuadDataType() {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, OP_QUAD_DATA_TYPE_NAME, 0);
		for (int i = 0; i < GEOMETRY.getOpsPerGroup(); i++) {
			struct.add(QWordDataType.dataType, "op" + i, "Micro-op " + i);
		}
		struct.add(DWordDataType.dataType, "sequence_word", "Sequence control word");
		return struct;
	}
}
