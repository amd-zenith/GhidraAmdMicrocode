/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.IOException;

import org.junit.Test;

import ghidraamdmicrocode.TestBytes;

public class BodyTest {

	/** Eight pre-Zen match registers: one in use, seven free. */
	private static TestBytes preZenRegisters() {
		return new TestBytes().u32(0x0000070d).fill(7 * 4, 0xff);
	}

	/** A Zen body header: init flag, encrypted flag, two zero bytes, the patch level copy. */
	private static TestBytes zenBodyHeader(int encrypted) {
		return new TestBytes().u8(1).u8(encrypted).u16(0).u32(0x0800100b);
	}

	/** {@code count} non-zero 36-byte quads. */
	private static TestBytes withQuads(TestBytes body, int count) {
		for (int q = 0; q < count; q++) {
			for (int op = 0; op < 4; op++) {
				body.u64(0x007f9c0000000000L);
			}
			body.u32(0x00010000 + q);
		}
		return body;
	}

	private static Body read(TestBytes body, int family, Boolean headerEncrypted) throws IOException {
		return Body.read(body.reader(), 0, family, headerEncrypted);
	}

	@Test
	public void preZenBodyIsRegistersThenTriads() throws Exception {
		TestBytes body = preZenRegisters();
		for (int i = 0; i < 14; i++) { // two triads of seven words
			body.u32(i + 1);
		}
		Body parsed = read(body, 0x10, null);
		assertNull(parsed.getBodyHeader());
		assertEquals(0, parsed.getBodyDataOffset());
		BodyDataFam0fto12 data = (BodyDataFam0fto12) parsed.getBodyData();
		assertEquals(32, data.getOpTriadsOffset());
		assertEquals(2, data.getOpTriadCount());
		assertTrue(data.holdsWholeTriads());
		assertEquals(Long.valueOf(105), data.getOpTriadChecksum()); // 1 + 2 + ... + 14
		assertEquals(32 + 56, data.getSize());
	}

	@Test
	public void theTriadChecksumWrapsAt32Bits() throws Exception {
		TestBytes body = preZenRegisters().u32(0xffffffffL).u32(2).fill(20, 0);
		BodyDataFam0fto12 data = (BodyDataFam0fto12) read(body, 0x0f, null).getBodyData();
		assertEquals(Long.valueOf(1), data.getOpTriadChecksum());
	}

	@Test
	public void aPartialTriadIsNotWhole() throws Exception {
		BodyDataFam0fto12 data = (BodyDataFam0fto12) read(preZenRegisters().fill(30, 1), 0x0f, null)
				.getBodyData();
		assertEquals(1, data.getOpTriadCount());
		assertFalse(data.holdsWholeTriads());
		assertNull("not a whole number of u32 words", data.getOpTriadChecksum());
	}

	@Test
	public void zenBodyIsRegistersThenQuadsThenZeroPadding() throws Exception {
		TestBytes body = withQuads(zenBodyHeader(0).fill(22 * 4, 0), 3).fill(100, 0);
		Body parsed = read(body, 0x17, null);
		assertNotNull(parsed.getBodyHeader());
		assertEquals(BodyHeader.SIZE, parsed.getBodyDataOffset());
		BodyDataFam17Plus data = (BodyDataFam17Plus) parsed.getBodyData();
		assertEquals(22 * 4, data.getOpQuadsOffset());
		assertEquals(3, data.getOpQuadCount());
		assertEquals(100, data.getOpQuadPaddingSize());
		assertTrue(data.holdsWholeQuads());
		assertEquals(body.toArray().length, parsed.getSize());
	}

	@Test
	public void nonZeroBytesAfterTheQuadsAreNotWhole() throws Exception {
		TestBytes body = withQuads(zenBodyHeader(0).fill(22 * 4, 0), 2).fill(36, 0).u8(7);
		BodyDataFam17Plus data = (BodyDataFam17Plus) read(body, 0x17, null).getBodyData();
		assertEquals(2, data.getOpQuadCount());
		assertFalse(data.holdsWholeQuads());
	}

	@Test
	public void theBodyHeaderFlagMarksAZenBodyEncrypted() throws Exception {
		Body parsed = read(zenBodyHeader(1).fill(500, 0x3c), 0x19, null);
		assertTrue(parsed.isEncrypted());
		assertTrue(parsed.getBodyData() instanceof BodyDataEncrypted);
		assertEquals(500, parsed.getBodyData().getSize());
	}

	@Test
	public void anExplicitHeaderVerdictWinsOverTheBodyHeader() throws Exception {
		TestBytes body = withQuads(zenBodyHeader(1).fill(22 * 4, 0), 1);
		assertTrue(read(body, 0x17, Boolean.FALSE).getBodyData() instanceof BodyDataFam17Plus);
	}

	@Test
	public void bulldozerBodyOpensWithAFrameMirroringThePatchLevel() throws Exception {
		PatchLevel level = PatchLevel.fromValue(0x06000017);
		TestBytes body = new TestBytes().u32(0x11111111).u32(0x22222222).u32(0).u32(level.getValue()).fill(40, 9);
		BodyDataFam14to15 data = (BodyDataFam14to15) read(body, 0x15, Boolean.FALSE).getBodyData();
		assertEquals(level.getValue(), data.getPatchLevel().getValue());
		assertEquals(40, data.getUnknown1Size());
		assertTrue(BodyDataFam14to15.frameIsReadable(body.reader(), 0, 56, level));
		assertFalse(BodyDataFam14to15.frameIsReadable(body.reader(), 0, 56, PatchLevel.fromValue(0x06000018)));
		assertTrue(read(body, 0x15, Boolean.TRUE).getBodyData() instanceof BodyDataEncrypted);
	}

	@Test
	public void aFamilyWithoutABodyModelKeepsItsBodyVerbatim() throws Exception {
		Body parsed = read(zenBodyHeader(0).fill(64, 1), 0x16, null);
		assertNotNull(parsed.getBodyHeader());
		assertTrue(parsed.getBodyData() instanceof BodyDataPlaintext);
		assertEquals(64, parsed.getBodyData().getSize());
	}

	@Test
	public void aBodyTooShortForItsModelIsRefused() {
		assertRefused(zenBodyHeader(0).fill(10, 0), 0x17);
		assertRefused(new TestBytes().fill(8, 0), 0x15);
		assertRefused(new TestBytes().fill(31, 0), 0x0f);
	}

	private static void assertRefused(TestBytes body, int family) {
		try {
			read(body, family, null);
		} catch (IOException expected) {
			return;
		}
		throw new AssertionError("expected family 0x" + Integer.toHexString(family) + " body to be refused");
	}
}
