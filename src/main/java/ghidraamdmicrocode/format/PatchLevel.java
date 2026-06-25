/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;
import java.util.Map;
import java.util.Set;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.StructConverter;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.InvalidDataTypeException;
import ghidra.program.model.data.StructureDataType;
import ghidraamdmicrocode.utils.AmdCpuid;

/**
 * The patch level at header offset 4; the value {@code rdmsr 0x8B} reports for the
 * loaded microcode.
 *
 * <p>
 * Only the top byte (extended family) is meaningful in every version. Before Zen
 * the rest is an opaque counter; from Zen (family {@code 0x17}) on it packs the
 * CPUID:
 * </p>
 *
 * <pre>
 * bits [ 7: 0]  rev         patch sequence number
 * bits [11: 8]  stepping    CPU stepping
 * bits [15:12]  model       model, low nibble
 * bits [19:16]  (reserved)  always 0
 * bits [23:20]  ext_model   model, high nibble
 * bits [31:24]  ext_fam     extended family (effective family - 0xF)
 * </pre>
 *
 * Do not decode model/stepping from a pre-Zen patch level: its low 24 bits are
 * just a counter and bits [19:16] are not reserved there.
 */
public final class PatchLevel implements StructConverter {

	public static final int SIZE = 4;

	public static final String DATA_TYPE_NAME = "ucode_patch_level";

	private static final CategoryPath CATEGORY_PATH = new CategoryPath("/AMD");

	/** First family using the Zen layout. */
	public static final int ZEN_MIN_FAMILY = 0x17;

	/** Families whose patch level packs the CPUID; Jaguar swaps the model nibbles (see {@link #getCpuid()}). */
	private static final Set<Integer> CPUID_FAMILIES = Set.of(0x16, 0x17, 0x19, 0x1A);

	/**
	 * Two one-off K8 patch levels whose family byte does not match their part,
	 * mapped to the real extended family (0x00, i.e. family 0x0F).
	 */
	private static final Map<Integer, Integer> ANOMALIES = Map.of(
			// top byte 0x02 would read as family 0x11
			0x02000008, 0x00,
			// top byte 0xC0 would read as family 0xCF (not real)
			0xC0012102, 0x00);

	private final int value;

	private PatchLevel(int value) {
		this.value = value;
	}

	public static PatchLevel fromValue(int value) {
		return new PatchLevel(value);
	}

	public static PatchLevel read(BinaryReader reader, long offset) throws IOException {
		return fromValue(reader.readInt(offset));
	}

	public int getValue() {
		return value;
	}

	/** The top byte as stored, without the {@link #ANOMALIES} correction. */
	public int getRawExtendedFamily() {
		return (value >>> 24) & 0xFF;
	}

	public boolean isAnomalous() {
		return ANOMALIES.containsKey(value);
	}

	public int getExtendedFamily() {
		Integer corrected = ANOMALIES.get(value);
		return corrected != null ? corrected : getRawExtendedFamily();
	}

	/** Base family 0xF plus the extended family (top byte 0x08 is family 0x17). */
	public int getFamily() {
		return 0xF + getExtendedFamily();
	}

	public boolean isKnownFamily() {
		return AmdCpuid.isKnownFamily(getFamily());
	}

	public boolean isZenLayout() {
		return getFamily() >= ZEN_MIN_FAMILY;
	}

	/**
	 * {@code null} below family 0x16, where the patch level is an opaque counter.
	 * Jaguar takes the extended model from the low nibble of byte 2, Zen from the
	 * high nibble.
	 */
	public AmdCpuid getCpuid() {
		int family = getFamily();
		if (!CPUID_FAMILIES.contains(family)) {
			return null;
		}
		int byte2 = (value >>> 16) & 0xFF;
		int byte1 = (value >>> 8) & 0xFF;
		int modelExt = family == 0x16 ? byte2 & 0xF : byte2 >>> 4;
		return AmdCpuid.fromUcodeSignature((getExtendedFamily() << 12) | (modelExt << 8) | byte1);
	}

	/**
	 * Zen: a packed bit-field structure, fields added least-significant first to
	 * match the little-endian packing. Pre-Zen stays an opaque double word.
	 */
	@Override
	public DataType toDataType() throws IOException {
		if (!isZenLayout()) {
			return DWORD;
		}
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.setPackingEnabled(true);
		try {
			struct.addBitField(DWORD, 8, "rev", "Patch sequence number");
			struct.addBitField(DWORD, 4, "stepping", "CPU stepping");
			struct.addBitField(DWORD, 4, "model", "Model, low nibble");
			struct.addBitField(DWORD, 4, "reserved", "Reserved (expected 0)");
			struct.addBitField(DWORD, 4, "ext_model", "Model, high nibble");
			struct.addBitField(DWORD, 8, "ext_fam", "Extended family (effective family - 0xF)");
		} catch (InvalidDataTypeException e) {
			throw new IOException("failed to build patch level bit-field structure", e);
		}
		return struct;
	}

	@Override
	public String toString() {
		return String.format("%08x", value);
	}
}
