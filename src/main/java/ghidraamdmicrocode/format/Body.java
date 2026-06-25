/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;

/**
 * Everything after the {@link PatchHeader}: an optional {@link BodyHeader} then the
 * {@link BodyData}. The encrypted flag lives in the patch header on Bobcat and
 * Bulldozer and in the body header on the signed families; absent means plaintext.
 */
public final class Body {

	private final long offset;
	private final BodyHeader bodyHeader;
	private final BodyData bodyData;

	private Body(long offset, BodyHeader bodyHeader, BodyData bodyData) {
		this.offset = offset;
		this.bodyHeader = bodyHeader;
		this.bodyData = bodyData;
	}

	/** {@code headerEncrypted == null} means the patch header has no flag, so the body header's decides. */
	public static Body read(BinaryReader reader, long offset, int family, Boolean headerEncrypted)
			throws IOException {
		BodyHeader bodyHeader = BodyHeader.read(reader, offset, family);
		long dataOffset = offset + (bodyHeader != null ? BodyHeader.SIZE : 0);
		boolean encrypted = headerEncrypted != null ? headerEncrypted
				: bodyHeader != null && bodyHeader.isEncrypted();
		long length = Math.max(0, reader.length() - dataOffset);
		BodyData bodyData = BodyDataRegistry.read(reader, dataOffset, length, family, encrypted);
		return new Body(offset, bodyHeader, bodyData);
	}

	public long getOffset() {
		return offset;
	}

	/** {@code null} on formats without a body header. */
	public BodyHeader getBodyHeader() {
		return bodyHeader;
	}

	public BodyData getBodyData() {
		return bodyData;
	}

	public long getBodyDataOffset() {
		return offset + (bodyHeader != null ? BodyHeader.SIZE : 0);
	}

	public long getSize() {
		return getBodyDataOffset() - offset + bodyData.getSize();
	}

	public boolean isEncrypted() {
		return bodyData.isEncrypted();
	}
}
