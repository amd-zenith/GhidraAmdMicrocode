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

import ghidraamdmicrocode.TestBytes;

public class PatchHeaderTest {

	/** A K8 header: 2004-07-19, level 0x46, 16 triads, checksum 0x1234, cpuid 0x0048. */
	static TestBytes k8Header() {
		return new TestBytes().u32(0x07192004).u32(0x00000046).u16(0x8000)
				.u8(16).u8(1).u32(0x1234).u32(0x74501022).fill(4, 0).u16(0x0048).fill(6, 0xaa);
	}

	/** A Zen 3 header (family 0x19, cpuid 0xa210) with a {@code sigFill}-filled signature block. */
	static TestBytes zenHeader(int cpuid, int sigFill) {
		return new TestBytes().u32(0x04132020).u32(0x0a201025).u16(0x8005)
				.u16(0x0039).u32(0x0a201016).fill(8, 0).u16(cpuid).fill(6, 0)
				.fill(SignatureFam17Plus.SIZE, sigFill);
	}

	@Test
	public void readsAPreZenHeader() throws Exception {
		PatchHeader header = PatchHeader.read(k8Header().reader());
		assertEquals("2004-07-19", header.getDate().toString());
		assertEquals(0x0f, header.getFamily());
		assertEquals("8000", header.getLoaderId().toString());
		assertFalse(header.isSigned());
		assertNull(header.getEncrypted());
		assertEquals(PatchHeader.SIZE_CORE, header.getSize());
		HeaderDataFam0fto12 data = (HeaderDataFam0fto12) header.getHeaderData();
		assertEquals(16, data.getOpTriadCount());
		assertEquals(1, data.getInitFlag());
		assertEquals(0x1234, data.getOpTriadChecksum());
		assertEquals(0x74501022L, data.getNbDevId());
		assertEquals(0x0f, data.getCpuid().getFamily());
		assertEquals(0x04, data.getCpuid().getModel());
		assertEquals(8, data.getCpuid().getStepping());
	}

	@Test
	public void readsASignedZenHeader() throws Exception {
		PatchHeader header = PatchHeader.read(zenHeader(0xa210, 0x5a).reader());
		assertEquals(0x19, header.getFamily());
		assertTrue(header.isSigned());
		assertTrue(header.getSignature() instanceof SignatureFam17Plus);
		assertEquals(PatchHeader.SIZE_CORE + SignatureFam17Plus.SIZE, header.getSize());
		HeaderDataFam19to1a data = (HeaderDataFam19to1a) header.getHeaderData();
		assertEquals(0x39 * 16, data.getPatchSize());
		assertEquals(0x0a201016, data.getRequiredPatchLevel().getValue());
	}

	@Test
	public void theFamilySelectsTheHeaderDataModel() throws Exception {
		assertTrue(HeaderData.read(TestBytes.reader(new byte[22]), 0, 0x14) instanceof HeaderDataFam14to15);
		assertTrue(HeaderData.read(TestBytes.reader(new byte[22]), 0, 0x16) instanceof HeaderDataDefault);
		assertTrue(HeaderData.read(TestBytes.reader(new byte[22]), 0, 0x17) instanceof HeaderDataDefault);
		assertTrue(HeaderData.read(TestBytes.reader(new byte[22]), 0, 0x1a) instanceof HeaderDataFam19to1a);
	}

	@Test
	public void bobcatAndBulldozerCarryTheEncryptedFlagInTheEquivalenceId() throws Exception {
		// Bit 11 of the id marks the unencrypted variant and is not part of the CPUID.
		for (int id : new int[] { 0x6012 | 0x0800, 0x6012 }) {
			byte[] region = new TestBytes().fill(14, 0).u16(id).fill(6, 0).toArray();
			HeaderDataFam14to15 data = (HeaderDataFam14to15) HeaderData.read(TestBytes.reader(region), 0, 0x15);
			assertEquals(id == 0x6012, data.getEncrypted());
			assertEquals(0x6012, data.getCpuid().ucodeSignature());
			assertEquals(0x15, data.getCpuid().getFamily());
			assertEquals(id, data.getEquivalenceId());
		}
	}

	@Test
	public void probingAcceptsRealLookingHeaders() throws Exception {
		assertTrue(PatchHeader.isProbablePatch(k8Header().reader()));
		assertTrue(PatchHeader.isProbablePatch(zenHeader(0xa210, 0x5a).reader()));
	}

	@Test
	public void probingRejectsWhatIsNotAPatch() throws Exception {
		assertFalse("too short", PatchHeader.isProbablePatch(TestBytes.reader(new byte[31])));
		byte[] badDate = k8Header().toArray();
		badDate[0] = (byte) 0xAA;
		assertFalse("date not BCD", PatchHeader.isProbablePatch(TestBytes.reader(badDate)));
		byte[] badFamily = k8Header().toArray();
		badFamily[7] = 0x40;
		assertFalse("unknown family", PatchHeader.isProbablePatch(TestBytes.reader(badFamily)));
		assertFalse("absent signature", PatchHeader.isProbablePatch(zenHeader(0xa210, 0).reader()));
		assertFalse("cpuid names another family",
				PatchHeader.isProbablePatch(zenHeader(0x8012, 0x5a).reader()));
	}
}
