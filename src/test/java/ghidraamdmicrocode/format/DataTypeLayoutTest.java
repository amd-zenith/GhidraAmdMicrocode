/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

import ghidraamdmicrocode.TestBytes;

public class DataTypeLayoutTest {

	@Test
	public void headerStructuresSpanTheHeader() throws Exception {
		PatchHeader k8 = PatchHeader.read(PatchHeaderTest.k8Header().reader());
		assertEquals(k8.getSize(), k8.toDataType().getLength());
		PatchHeader zen = PatchHeader.read(PatchHeaderTest.zenHeader(0xa210, 0x5a).reader());
		assertEquals(zen.getSize(), zen.toDataType().getLength());
	}

	@Test
	public void bodyHeaderStructuresAreEightBytes() throws Exception {
		TestBytes bytes = new TestBytes().u8(1).u8(0).u16(0x8015).u32(0x0b10104e);
		assertEquals(BodyHeader.SIZE, BodyHeader.read(bytes.reader(), 0, 0x17).toDataType().getLength());
		assertEquals(BodyHeader.SIZE, BodyHeader.read(bytes.reader(), 0, 0x1a).toDataType().getLength());
	}

	@Test
	public void opGroupStructuresSpanOneGroup() {
		assertEquals(BodyDataFam0fto12.GEOMETRY.getGroupSize(), BodyDataFam0fto12.opTriadDataType().getLength());
		assertEquals(BodyDataFam17Plus.GEOMETRY.getGroupSize(), BodyDataFam17Plus.opQuadDataType().getLength());
		assertEquals(28, OpGroupGeometry.TRIAD.getGroupSize());
		assertEquals(36, OpGroupGeometry.QUAD.getGroupSize());
	}

	@Test
	public void opaqueBodyDataStructuresSpanTheBodyData() throws Exception {
		TestBytes frame = new TestBytes().fill(8, 0).u32(0).u32(0x05000029).fill(77, 3);
		BodyDataFam14to15 fam14 = BodyDataFam14to15.read(frame.reader(), 0, 93, 0x14);
		assertEquals(fam14.getSize(), fam14.toDataType().getLength());
		assertEquals(500, new BodyDataEncrypted(500).toDataType().getLength());
		assertEquals(64, new BodyDataPlaintext(64).toDataType().getLength());
	}
}
