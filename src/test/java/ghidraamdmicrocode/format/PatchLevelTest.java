/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import ghidraamdmicrocode.utils.AmdCpuid;

public class PatchLevelTest {

	@Test
	public void theTopByteIsTheExtendedFamily() {
		PatchLevel level = PatchLevel.fromValue(0x0a201025);
		assertEquals(0x0a, level.getExtendedFamily());
		assertEquals(0x19, level.getFamily());
		assertTrue(level.isKnownFamily());
		assertTrue(level.isZenLayout());
		assertEquals("0a201025", level.toString());
	}

	@Test
	public void preZenLevelsAreACounter() {
		PatchLevel level = PatchLevel.fromValue(0x00000046);
		assertEquals(0x0f, level.getFamily());
		assertFalse(level.isZenLayout());
		assertNull(level.getCpuid());
	}

	@Test
	public void zenLevelsPackTheCpuid() {
		AmdCpuid cpuid = PatchLevel.fromValue(0x0a201025).getCpuid();
		assertEquals(0x19, cpuid.getFamily());
		assertEquals(0x21, cpuid.getModel());
		assertEquals(0, cpuid.getStepping());
	}

	@Test
	public void theKnownMalformedK8LevelsAreCorrected() {
		for (int value : new int[] { 0x02000008, 0xC0012102 }) {
			PatchLevel level = PatchLevel.fromValue(value);
			assertTrue(level.isAnomalous());
			assertEquals(0x0f, level.getFamily());
		}
		assertEquals(0x02, PatchLevel.fromValue(0x02000008).getRawExtendedFamily());
	}

	@Test
	public void anUnknownFamilyIsReportedAsDecoded() {
		PatchLevel level = PatchLevel.fromValue(0x40000001);
		assertFalse(level.isAnomalous());
		assertEquals(0x4f, level.getFamily());
		assertFalse(level.isKnownFamily());
	}
}
