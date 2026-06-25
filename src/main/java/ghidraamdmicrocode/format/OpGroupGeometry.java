/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

/** A repeating group of 64-bit micro-ops followed by a 32-bit sequence control word. */
public final class OpGroupGeometry {

	/** Pre-Zen families 0x0f-0x12: three ops, 28 bytes. */
	public static final OpGroupGeometry TRIAD = new OpGroupGeometry(8, 3, 4);

	/** Zen families: four ops, 36 bytes. */
	public static final OpGroupGeometry QUAD = new OpGroupGeometry(8, 4, 4);

	private final int opSize;
	private final int opsPerGroup;
	private final int sequenceWordSize;

	private OpGroupGeometry(int opSize, int opsPerGroup, int sequenceWordSize) {
		this.opSize = opSize;
		this.opsPerGroup = opsPerGroup;
		this.sequenceWordSize = sequenceWordSize;
	}

	public static OpGroupGeometry forFamily(int family) {
		switch (family) {
		case 0x0F:
		case 0x10:
		case 0x11:
		case 0x12:
			return TRIAD;
		case 0x17:
		case 0x19:
		case 0x1A:
			return QUAD;
		default:
			return null;
		}
	}

	public int getOpSize() {
		return opSize;
	}

	public int getOpsPerGroup() {
		return opsPerGroup;
	}

	public int getSequenceWordSize() {
		return sequenceWordSize;
	}

	public int getGroupSize() {
		return opsPerGroup * opSize + sequenceWordSize;
	}

	public int groupCount(long length) {
		return (int) (length / getGroupSize());
	}

	public boolean holdsWholeGroups(long length) {
		return length % getGroupSize() == 0;
	}
}
