/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.utils;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class AmdCpuidTest {

	@Test
	public void decodesThePatchHeaderEncoding() {
		AmdCpuid cpuid = AmdCpuid.fromUcodeSignature(0xa210);
		assertEquals(0x19, cpuid.getFamily());
		assertEquals(0x21, cpuid.getModel());
		assertEquals(0, cpuid.getStepping());
		assertEquals(0xa210, cpuid.ucodeSignature());
	}

	@Test
	public void convertsBetweenTheCpuidAndPatchEncodings() {
		AmdCpuid cpuid = AmdCpuid.fromCpuidSignature(0x00A20F10);
		assertEquals(0xa210, cpuid.ucodeSignature());
		assertEquals(0x00A20F10, cpuid.cpuidSignature());
		assertEquals(cpuid, AmdCpuid.fromFms(0x19, 0x21, 0));
	}

	@Test
	public void resolvesTheMicroarchitectureFromFamilyAndModel() {
		assertEquals(Microarchitecture.K8, AmdCpuid.lookupMicroarchitecture(0x0f, 0x04));
		assertEquals(Microarchitecture.K10, AmdCpuid.lookupMicroarchitecture(0x12, 0x01));
		assertEquals(Microarchitecture.PILEDRIVER, AmdCpuid.lookupMicroarchitecture(0x15, 0x02));
		assertEquals(Microarchitecture.ZEN2, AmdCpuid.lookupMicroarchitecture(0x17, 0x71));
		assertEquals(Microarchitecture.ZEN2, AmdCpuid.lookupMicroarchitecture(0x17, 0x80));
		assertEquals(Microarchitecture.ZEN3, AmdCpuid.lookupMicroarchitecture(0x19, 0x21));
		assertEquals(Microarchitecture.ZEN4, AmdCpuid.lookupMicroarchitecture(0x19, 0x61));
		assertEquals(Microarchitecture.ZEN5, AmdCpuid.lookupMicroarchitecture(0x1a, 0x11));
		assertEquals(Microarchitecture.UNKNOWN, AmdCpuid.lookupMicroarchitecture(0x19, 0xff));
		assertEquals(Microarchitecture.UNKNOWN, AmdCpuid.lookupMicroarchitecture(0x13, 0x00));
	}
}
