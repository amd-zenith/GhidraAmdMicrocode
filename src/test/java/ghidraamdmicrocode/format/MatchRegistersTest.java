/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;

import java.io.IOException;
import java.util.List;

import org.junit.Test;

import ghidraamdmicrocode.TestBytes;

public class MatchRegistersTest {

	@Test
	public void eachFamilyDeclaresItsCountAndLayout() {
		assertEquals(8, MatchRegisters.countForFamily(0x0f));
		assertEquals(8, MatchRegisters.countForFamily(0x12));
		assertEquals(22, MatchRegisters.countForFamily(0x17));
		assertEquals(38, MatchRegisters.countForFamily(0x19));
		assertEquals(62, MatchRegisters.countForFamily(0x1a));
		assertEquals(0, MatchRegisters.countForFamily(0x15));
		assertSame(MatchRegisterLayout.SINGLE_ADDRESS, MatchRegisters.layoutForFamily(0x10));
		assertSame(MatchRegisterLayout.PACKED_ADDRESS_PAIR, MatchRegisters.layoutForFamily(0x19));
		assertNull(MatchRegisters.layoutForFamily(0x16));
	}

	@Test
	public void preZenRegistersNameOneAddressAndMarkFreeSlotsWithASentinel() throws Exception {
		TestBytes body = new TestBytes().u32(0x0000070d).u32(0xffffffffL).u32(0x0000042a);
		body.fill(5 * 4, 0xff);
		MatchRegisters registers = MatchRegisters.forFamily(body.reader(), 0, 32, 0x0f);
		assertEquals(8, registers.getCount());
		assertEquals(32, registers.getSize());
		assertEquals(8, registers.getAddresses().size());
		assertEquals(List.of(0x070d, 0x042a), registers.getUsed());
	}

	@Test
	public void zenRegistersPackTwoAddressesWithInUseFlags() throws Exception {
		// [12:0] address, [13] in use, [26:14] address, [27] in use.
		long word = 0x1fc0 | (1L << 13) | (0x0123L << 14);
		TestBytes body = new TestBytes().u32(word).fill(21 * 4, 0);
		MatchRegisters registers = MatchRegisters.forFamily(body.reader(), 0, 22 * 4, 0x17);
		assertEquals(44, registers.getAddresses().size());
		assertEquals(List.of(new MatchRegisters.Slot(0x1fc0, true), new MatchRegisters.Slot(0x0123, false)),
				registers.slots(0));
		assertEquals(List.of(0x1fc0), registers.getUsed());
	}

	@Test
	public void aRegionTooShortForTheRegistersIsRefused() {
		try {
			MatchRegisters.forFamily(TestBytes.reader(new byte[31]), 0, 31, 0x10);
		} catch (IOException expected) {
			return;
		}
		throw new AssertionError("expected an IOException");
	}

	@Test
	public void familiesWithoutRegistersReadNone() throws Exception {
		assertNull(MatchRegisters.forFamily(TestBytes.reader(new byte[64]), 0, 64, 0x16));
	}
}
