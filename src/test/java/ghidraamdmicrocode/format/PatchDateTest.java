/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class PatchDateTest {

	@Test
	public void decodesThePackedBcdWord() {
		// On disk 07 20 14 06: year 0x2007, day 0x14, month 0x06.
		PatchDate date = PatchDate.decode(0x06142007);
		assertEquals(2007, date.getYear());
		assertEquals(6, date.getMonth());
		assertEquals(14, date.getDay());
		assertEquals("2007-06-14", date.toString());
	}

	@Test
	public void acceptsOnlyWellFormedPlausibleDates() {
		assertTrue(PatchDate.isValidEncoding(0x06142007));
		assertFalse("not BCD", PatchDate.isValidEncoding(0x061420A7));
		assertFalse("month 0", PatchDate.isValidEncoding(0x00142007));
		assertFalse("day 32", PatchDate.isValidEncoding(0x06322007));
		assertFalse("year 1989", PatchDate.isValidEncoding(0x06141989));
	}

	@Test
	public void acceptsTheKnownShippedMonth13() {
		assertTrue(PatchDate.isValidEncoding(0x13092011));
		assertFalse(PatchDate.isValidEncoding(0x13102011));
	}
}
