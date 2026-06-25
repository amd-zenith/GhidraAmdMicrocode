/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;
import ghidraamdmicrocode.utils.AmdCpuid;

/**
 * Families 0x0f-0x12. Layout of the 22-byte region (offsets relative to the
 * region; file offsets are 10 higher):
 *
 * <pre>
 * off  0  op_triad_count     u8   length of the body, in micro-op triads
 * off  1  init_flag          u8   run the patch immediately after loading
 * off  2  op_triad_checksum  u32  u32 sum of the triad array
 * off  6  nb_dev_id          u32  PCI device id of the northbridge the patch is restricted to (0 = none)
 * off 10  unknown0           4    unmodeled
 * off 14  cpuid              u16  target processor (equivalence-table key)
 * off 16  unknown1           6    unmodeled
 * </pre>
 *
 * The file size is {@code 64 + 28 * op_triad_count}: a 64-byte header (32-byte
 * core plus eight match registers) followed by 28-byte triads.
 */
public final class HeaderDataFam0fto12 extends HeaderData {

	public static final String DATA_TYPE_NAME = "ucode_header_data_fam0f";

	private static final CategoryPath CATEGORY_PATH = new CategoryPath("/AMD");

	private final int opTriadCount;
	private final int initFlag;
	private final long opTriadChecksum;
	private final long nbDevId;
	private final byte[] unknown0;
	private final AmdCpuid cpuid;
	private final byte[] unknown1;

	private HeaderDataFam0fto12(int opTriadCount, int initFlag, long opTriadChecksum, long nbDevId, byte[] unknown0,
			AmdCpuid cpuid, byte[] unknown1) {
		this.opTriadCount = opTriadCount;
		this.initFlag = initFlag;
		this.opTriadChecksum = opTriadChecksum;
		this.nbDevId = nbDevId;
		this.unknown0 = unknown0;
		this.cpuid = cpuid;
		this.unknown1 = unknown1;
	}

	public static HeaderDataFam0fto12 read(BinaryReader reader, long offset) throws IOException {
		int opTriadCount = reader.readUnsignedByte(offset);
		int initFlag = reader.readUnsignedByte(offset + 1);
		long opTriadChecksum = reader.readUnsignedInt(offset + 2);
		long nbDevId = reader.readUnsignedInt(offset + 6);
		byte[] unknown0 = reader.readByteArray(offset + 10, 4);
		int cpuid = reader.readUnsignedShort(offset + CPUID_OFFSET);
		byte[] unknown1 = reader.readByteArray(offset + CPUID_OFFSET + 2, SIZE - CPUID_OFFSET - 2);
		return new HeaderDataFam0fto12(opTriadCount, initFlag, opTriadChecksum, nbDevId, unknown0,
				AmdCpuid.fromUcodeSignature(cpuid), unknown1);
	}

	public int getOpTriadCount() {
		return opTriadCount;
	}

	public int getInitFlag() {
		return initFlag;
	}

	public long getOpTriadChecksum() {
		return opTriadChecksum;
	}

	public long getNbDevId() {
		return nbDevId;
	}

	@Override
	public AmdCpuid getCpuid() {
		return cpuid;
	}

	@Override
	public String describe() {
		return String.format("%d triads, init=%d", opTriadCount, initFlag);
	}

	@Override
	public DataType toDataType() {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.add(BYTE, "op_triad_count", "Body length, in micro-op triads");
		struct.add(BYTE, "init_flag", "Run the patch immediately after loading");
		struct.add(DWORD, "op_triad_checksum", "u32 sum of the triad array");
		struct.add(DWORD, "nb_dev_id", "Northbridge this patch is restricted to (0 = none)");
		struct.add(new ArrayDataType(BYTE, unknown0.length, 1), "unknown0", "Unmodeled");
		struct.add(WORD, "cpuid", "Target processor (equivalence-table key)");
		struct.add(new ArrayDataType(BYTE, unknown1.length, 1), "unknown1", "Unmodeled");
		return struct;
	}
}
