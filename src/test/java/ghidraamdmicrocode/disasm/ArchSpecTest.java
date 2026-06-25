/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.disasm;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.util.List;

import org.junit.Test;

import ghidraamdmicrocode.utils.Microarchitecture;

public class ArchSpecTest {

	@Test
	public void packagesAreTheirOpsPlusASequenceWord() {
		// Three (pre-Zen) or four (Zen) 64-bit ops plus a 32-bit sequence word.
		assertEquals(28, ArchSpec.TRIAD.getPackageSizeBytes());
		for (ArchSpec zen : List.of(ArchSpec.ZEN, ArchSpec.ZEN3, ArchSpec.ZEN5)) {
			assertEquals(36, zen.getPackageSizeBytes());
		}
	}

	@Test
	public void onlyThePreZenTriadsAreObfuscatedAndRedirectByAddress() {
		assertTrue(ArchSpec.TRIAD.isObfuscated());
		assertSame(ArchSpec.MatchFormat.PREZEN_ADDR, ArchSpec.TRIAD.getMatchFormat());
		for (ArchSpec zen : List.of(ArchSpec.ZEN, ArchSpec.ZEN3, ArchSpec.ZEN5)) {
			assertFalse(zen.isObfuscated());
			assertSame(ArchSpec.MatchFormat.ZEN_PAIRS, zen.getMatchFormat());
		}
	}

	@Test
	public void theZenPatchRamEndsAtTheTopOfTheAddressSpace() {
		for (ArchSpec zen : List.of(ArchSpec.ZEN, ArchSpec.ZEN3, ArchSpec.ZEN5)) {
			assertEquals(zen.getAddressablePackages(), zen.getPackageStartAddress() + zen.getPackageCount());
		}
	}

	@Test
	public void eachModeledMicroarchitectureMapsToItsGeometry() {
		assertSame(ArchSpec.TRIAD, ArchSpec.forMicroarchitecture(Microarchitecture.K8));
		assertSame(ArchSpec.TRIAD, ArchSpec.forMicroarchitecture(Microarchitecture.K10));
		assertSame(ArchSpec.ZEN, ArchSpec.forMicroarchitecture(Microarchitecture.ZEN));
		assertSame(ArchSpec.ZEN, ArchSpec.forMicroarchitecture(Microarchitecture.ZEN2));
		assertSame(ArchSpec.ZEN3, ArchSpec.forMicroarchitecture(Microarchitecture.ZEN3));
		assertSame(ArchSpec.ZEN3, ArchSpec.forMicroarchitecture(Microarchitecture.ZEN4));
		assertSame(ArchSpec.ZEN5, ArchSpec.forMicroarchitecture(Microarchitecture.ZEN5));
		assertSame(ArchSpec.ZEN5, ArchSpec.forMicroarchitecture(Microarchitecture.ZEN6));
	}

	@Test
	public void unmodeledMicroarchitecturesHaveNoGeometry() {
		for (Microarchitecture m : List.of(Microarchitecture.BOBCAT, Microarchitecture.BULLDOZER,
				Microarchitecture.PILEDRIVER, Microarchitecture.STEAMROLLER, Microarchitecture.EXCAVATOR,
				Microarchitecture.JAGUAR, Microarchitecture.PUMA, Microarchitecture.UNKNOWN)) {
			assertNull(m.name(), ArchSpec.forMicroarchitecture(m));
		}
	}
}
