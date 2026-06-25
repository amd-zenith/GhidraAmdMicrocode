/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode;

import ghidra.program.model.data.DataType;
import ghidraamdmicrocode.format.Body;
import ghidraamdmicrocode.format.BodyData;
import ghidraamdmicrocode.format.BodyDataFam0fto12;
import ghidraamdmicrocode.format.BodyDataFam17Plus;
import ghidraamdmicrocode.format.MatchRegisters;

/**
 * A body that opens with match registers and continues with an op-group array
 * (the pre-Zen triads or the Zen quads). Offsets are file offsets;
 * {@code groupsSize} includes any bytes past the last whole group, which
 * {@code groupCount} does not count.
 */
record OpGroupBody(BodyData data, MatchRegisters matchRegisters, long matchOffset, long groupsOffset, int groupsSize,
		int groupCount, DataType groupType) {

	/** Returns {@code null} for an encrypted, frame-only or unmodeled body. */
	static OpGroupBody of(Body body) {
		long offset = body.getBodyDataOffset();
		BodyData data = body.getBodyData();
		if (data instanceof BodyDataFam0fto12 triads) {
			return new OpGroupBody(data, triads.getMatchRegisters(), offset, offset + triads.getOpTriadsOffset(),
					triads.getOpTriadsSize(), triads.getOpTriadCount(), BodyDataFam0fto12.opTriadDataType());
		}
		if (data instanceof BodyDataFam17Plus quads) {
			return new OpGroupBody(data, quads.getMatchRegisters(), offset, offset + quads.getOpQuadsOffset(),
					quads.getOpQuadsSize(), quads.getOpQuadCount(), BodyDataFam17Plus.opQuadDataType());
		}
		return null;
	}

	boolean isTriads() {
		return data instanceof BodyDataFam0fto12;
	}

	int groupSize() {
		return groupType.getLength();
	}

	long trailingSize() {
		return groupsSize - (long) groupCount * groupSize();
	}
}
