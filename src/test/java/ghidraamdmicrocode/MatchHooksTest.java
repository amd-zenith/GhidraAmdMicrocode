/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

import ghidraamdmicrocode.disasm.ArchSpec;
import ghidraamdmicrocode.format.MatchRegisters;

public class MatchHooksTest {

	private static MatchRegisters preZenRegisters() throws Exception {
		TestBytes body = new TestBytes().u32(0x0000070d).u32(0xffffffffL).u32(0x0000042a);
		body.fill(5 * 4, 0xff);
		return MatchRegisters.forFamily(body.reader(), 0, 32, 0x0f);
	}

	@Test
	public void preZenRegistersNameTheHandlerTheyRedirectTo() throws Exception {
		MatchRegisters registers = preZenRegisters();
		// The handler for match register i is the triad at patch-RAM offset i*2.
		assertEquals(".match_reg 0 0x070d -> uc_0c00", MatchHooks.describe(registers, 0, ArchSpec.TRIAD));
		assertEquals(".match_reg 1 unused", MatchHooks.describe(registers, 1, ArchSpec.TRIAD));
		assertEquals(".match_reg 2 0x042a -> uc_0c04", MatchHooks.describe(registers, 2, ArchSpec.TRIAD));
	}

	@Test
	public void withoutAModeledArchitectureOnlyTheAddressIsShown() throws Exception {
		assertEquals(".match_reg 0 0x070d", MatchHooks.describe(preZenRegisters(), 0, null));
	}

	@Test
	public void zenRegistersDescribeBothPackedEntries() throws Exception {
		// [12:0] address, [13] in use, [26:14] address, [27] in use.
		long word = 0x1fc0 | (1L << 13) | (0x0123L << 14);
		TestBytes body = new TestBytes().u32(word).fill(21 * 4, 0);
		MatchRegisters registers = MatchRegisters.forFamily(body.reader(), 0, 22 * 4, 0x17);
		// Entries are numbered across the array, two per register; Zen has no handler convention, so no redirect.
		assertEquals(".match_reg 0 0x1fc0   .match_reg 1 unused", MatchHooks.describe(registers, 0, ArchSpec.ZEN));
		assertEquals(".match_reg 2 unused   .match_reg 3 unused", MatchHooks.describe(registers, 1, ArchSpec.ZEN));
	}
}
