/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.StructConverter;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.util.exception.DuplicateNameException;
import ghidraamdmicrocode.utils.AmdCpuid;

/**
 * The fixed 32-byte core (date, patch level, loader id, {@link HeaderData}) plus
 * the {@link Signature} block on the families that have a signature slot. Layouts
 * are selected by the CPU family taken from the patch level.
 */
public final class PatchHeader implements StructConverter {

	public static final String STRUCTURE_NAME = "ucode_header";

	private static final CategoryPath CATEGORY_PATH = new CategoryPath("/AMD");

	public static final int OFFSET_DATE = 0x00;
	public static final int OFFSET_PATCH_LEVEL = OFFSET_DATE + PatchDate.SIZE;
	public static final int OFFSET_LOADER_ID = OFFSET_PATCH_LEVEL + PatchLevel.SIZE;
	public static final int OFFSET_HEADER_DATA = OFFSET_LOADER_ID + LoaderId.SIZE;

	public static final int SIZE_CORE = OFFSET_HEADER_DATA + HeaderData.SIZE;

	/** Only present on families with a signature slot. */
	public static final int OFFSET_SIGNATURE = SIZE_CORE;

	private final PatchDate date;
	private final PatchLevel patchLevel;
	private final LoaderId loaderId;
	private final HeaderData headerData;
	private final Signature signature;

	private PatchHeader(PatchDate date, PatchLevel patchLevel, LoaderId loaderId, HeaderData headerData,
			Signature signature) {
		this.date = date;
		this.patchLevel = patchLevel;
		this.loaderId = loaderId;
		this.headerData = headerData;
		this.signature = signature;
	}

	/** The reader must be little-endian. */
	public static PatchHeader read(BinaryReader reader) throws IOException {
		PatchDate date = PatchDate.read(reader, OFFSET_DATE);
		PatchLevel patchLevel = PatchLevel.read(reader, OFFSET_PATCH_LEVEL);
		LoaderId loaderId = LoaderId.read(reader, OFFSET_LOADER_ID);
		int family = patchLevel.getFamily();
		HeaderData headerData = HeaderData.read(reader, OFFSET_HEADER_DATA, family);
		Signature signature = Signature.read(reader, OFFSET_SIGNATURE, family);
		return new PatchHeader(date, patchLevel, loaderId, headerData, signature);
	}

	/**
	 * The build date alone is a weak signature, so the patch level and the cpuid
	 * must both decode to a known family. On families with a signature slot the two
	 * must agree and the signature block must be present and plausible.
	 */
	public static boolean isProbablePatch(BinaryReader reader) throws IOException {
		if (reader.length() < SIZE_CORE)
			return false;
		if (!PatchDate.isValidEncoding(reader, OFFSET_DATE))
			return false;
		PatchLevel patchLevel = PatchLevel.read(reader, OFFSET_PATCH_LEVEL);
		if (!patchLevel.isKnownFamily())
			return false;
		int family = patchLevel.getFamily();
		HeaderData headerData = HeaderData.read(reader, OFFSET_HEADER_DATA, family);
		if (!headerData.getCpuid().isKnownFamily())
			return false;
		if (Signature.hasSlot(family)) {
			if (headerData.getCpuid().getFamily() != family)
				return false;
			if (!Signature.isValidEncoding(reader, OFFSET_SIGNATURE, family))
				return false;
		}
		return true;
	}

	public PatchDate getDate() {
		return date;
	}

	public PatchLevel getPatchLevel() {
		return patchLevel;
	}

	public LoaderId getLoaderId() {
		return loaderId;
	}

	public HeaderData getHeaderData() {
		return headerData;
	}

	public AmdCpuid getCpuid() {
		return headerData.getCpuid();
	}

	/** Taken from the patch level, the authoritative family signal. */
	public int getFamily() {
		return patchLevel.getFamily();
	}

	/** {@code null} on families with no signature slot. */
	public Signature getSignature() {
		return signature;
	}

	public boolean isSigned() {
		return signature != null;
	}

	/** {@code null} when the header carries no such flag and the body header decides. */
	public Boolean getEncrypted() {
		return headerData.getEncrypted();
	}

	public long getSize() {
		return SIZE_CORE + (isSigned() ? signature.getSize() : 0);
	}

	@Override
	public DataType toDataType() throws DuplicateNameException, IOException {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, STRUCTURE_NAME, 0);
		struct.add(date.toDataType(), "date", "Build date");
		struct.add(patchLevel.toDataType(), "patch_id",
				String.format("Patch level (family 0x%02x)", patchLevel.getFamily()));
		struct.add(loaderId.toDataType(), "loader_id", "Loader / patch-format id");
		struct.add(headerData.toDataType(), "header_data", "Format-specific header tail");
		if (isSigned())
			struct.add(signature.toDataType(), "signature", "Cryptographic signature block");
		return struct;
	}
}
