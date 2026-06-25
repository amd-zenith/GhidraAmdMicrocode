/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode;

import java.io.IOException;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.StructConverter;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.DuplicateNameException;
import ghidraamdmicrocode.disasm.ArchSpec;
import ghidraamdmicrocode.format.Body;
import ghidraamdmicrocode.format.BodyData;
import ghidraamdmicrocode.format.BodyDataEncrypted;
import ghidraamdmicrocode.format.BodyDataFam0fto12;
import ghidraamdmicrocode.format.BodyDataFam14to15;
import ghidraamdmicrocode.format.BodyDataFam17Plus;
import ghidraamdmicrocode.format.BodyHeader;
import ghidraamdmicrocode.format.HeaderDataFam0fto12;
import ghidraamdmicrocode.format.HeaderDataFam14to15;
import ghidraamdmicrocode.format.MatchRegisters;
import ghidraamdmicrocode.format.PatchHeader;

/**
 * Lays the patch file out in the {@code file} space: every part sits in its own
 * section at its file offset ({@code file:<addr>} == file offset), backed by the
 * imported file bytes.
 */
final class FileSpaceLayout {

	static final String SPACE = "file";

	static final String HEADER_BLOCK = "ucode_patch_header";
	static final String BODY_HEADER_BLOCK = "ucode_patch_body_header";
	static final String MATCH_BLOCK = "ucode_patch_match_registers";
	static final String TRIADS_BLOCK = "ucode_patch_op_triads";
	static final String QUADS_BLOCK = "ucode_patch_op_quads";
	static final String BODY_DATA_BLOCK = "ucode_patch_body_data";

	private final Program program;
	private final FileBytes fileBytes;
	private final AddressSpace space;
	private final MessageLog log;

	FileSpaceLayout(Program program, FileBytes fileBytes, MessageLog log) {
		this.program = program;
		this.fileBytes = fileBytes;
		this.space = program.getAddressFactory().getAddressSpace(SPACE);
		this.log = log;
	}

	AddressSpace getSpace() {
		return space;
	}

	void layoutHeader(PatchHeader header) {
		Address base = createBlock(HEADER_BLOCK, 0, header.getSize(), "AMD microcode patch header");
		if (base != null) {
			HeaderMarkup.markPatchHeader(program, base, header, log);
		}
	}

	void layoutMalformedBody(long offset, long length, String reason) {
		Address base = createBlock(BODY_DATA_BLOCK, offset, length, "Microcode patch body (malformed, raw)");
		if (base != null) {
			program.getListing().setComment(base, CommentType.PLATE, "Malformed patch body: " + reason);
		}
	}

	void layoutBodyHeader(PatchHeader header, Body body) {
		BodyHeader bodyHeader = body.getBodyHeader();
		if (bodyHeader == null) {
			return;
		}
		Address base = createBlock(BODY_HEADER_BLOCK, body.getOffset(), BodyHeader.SIZE, "Microcode body header");
		if (base != null) {
			HeaderMarkup.markBodyHeader(program, base, header, bodyHeader, log);
		}
	}

	/**
	 * Returns the match-register + op-group view the microcode space is built from,
	 * or {@code null} for a body that has none. {@code spec} may be {@code null}.
	 */
	OpGroupBody layoutBodyData(PatchHeader header, Body body, BinaryReader reader, ArchSpec spec) throws IOException {
		OpGroupBody groups = OpGroupBody.of(body);
		if (groups != null) {
			layoutOpGroupBody(header, groups, spec);
		} else {
			layoutOpaqueBodyData(reader, header, body);
		}
		return groups;
	}

	/** Returns the section start, or {@code null} when it is empty or could not be created. */
	private Address createBlock(String name, long offset, long length, String comment) {
		if (length <= 0) {
			return null;
		}
		Address start = space.getAddress(offset);
		try {
			MemoryBlockUtils.createInitializedBlock(program, false, name, start, fileBytes, offset, length, comment,
					AmdUcodePatchLoader.NAME, /* read= */ true, /* write= */ false, /* execute= */ false, log);
		} catch (AddressOverflowException e) {
			log.appendException(e);
			return null;
		}
		return start;
	}

	private void layoutOpGroupBody(PatchHeader header, OpGroupBody groups, ArchSpec spec) {
		MatchRegisters registers = groups.matchRegisters();
		Address matchBase = createBlock(MATCH_BLOCK, groups.matchOffset(), registers.getSize(), "Match registers");
		if (matchBase != null) {
			markMatchRegisters(matchBase, registers, spec);
		}

		String plate = describeOpGroups(header, groups);
		Address groupsBase = createBlock(groups.isTriads() ? TRIADS_BLOCK : QUADS_BLOCK, groups.groupsOffset(),
				groups.groupsSize(), plate.lines().findFirst().orElse(plate));
		if (groupsBase == null) {
			return;
		}
		Listing listing = program.getListing();
		DataType groupType = program.getDataTypeManager().resolve(groups.groupType(),
				DataTypeConflictHandler.DEFAULT_HANDLER);
		for (int i = 0; i < groups.groupCount(); i++) {
			putData(groupsBase.add((long) i * groups.groupSize()), groupType);
		}
		long trailing = groups.trailingSize();
		if (trailing > 0) {
			Address trailingAddr = groupsBase.add(groups.groupsSize() - trailing);
			putData(trailingAddr, new ArrayDataType(ByteDataType.dataType, (int) trailing, 1));
			String note;
			if (groups.data() instanceof BodyDataFam17Plus quads) {
				note = quads.holdsWholeQuads() ? "Zero padding after the quads"
						: "Padding after the quads (not all zero: truncated or corrupt quad array)";
			} else {
				note = String.format("%d bytes past the last whole triad", trailing);
			}
			listing.setComment(trailingAddr, CommentType.PLATE, note);
		}
		listing.setComment(groupsBase, CommentType.PLATE, plate);
	}

	/** The pre-Zen header records the triad count and the u32 sum of the array; mismatches are logged. */
	private String describeOpGroups(PatchHeader header, OpGroupBody groups) {
		long trailing = groups.trailingSize();
		StringBuilder text = new StringBuilder();
		if (groups.data() instanceof BodyDataFam17Plus quads) {
			text.append("Micro-op quads, as stored in the file");
			text.append(String.format("\n%d quads", groups.groupCount()));
			if (trailing > 0) {
				text.append(String.format(", then %d bytes of padding", trailing));
			}
			if (!quads.holdsWholeQuads()) {
				log.appendMsg(AmdUcodePatchLoader.NAME, "Quad array is not whole quads followed by zero padding");
			}
			return text.toString();
		}
		text.append("Micro-op triads, obfuscated as stored in the file");
		text.append(String.format("\n%d triads", groups.groupCount()));
		if (groups.data() instanceof BodyDataFam0fto12 triads
				&& header.getHeaderData() instanceof HeaderDataFam0fto12 data) {
			text.append(String.format(" (header declares %d)", data.getOpTriadCount()));
			if (groups.groupCount() != data.getOpTriadCount() || !triads.holdsWholeTriads()) {
				log.appendMsg(AmdUcodePatchLoader.NAME, String.format(
						"Body holds %d whole triads (+%d bytes); header declares %d", groups.groupCount(), trailing,
						data.getOpTriadCount()));
			}
			Long checksum = triads.getOpTriadChecksum();
			if (checksum != null) {
				boolean ok = checksum == data.getOpTriadChecksum();
				text.append(String.format("\nChecksum 0x%08x %s", checksum,
						ok ? "matches the header" : String.format("!= header 0x%08x", data.getOpTriadChecksum())));
				if (!ok) {
					log.appendMsg(AmdUcodePatchLoader.NAME, String.format(
							"Triad checksum 0x%08x does not match the header 0x%08x", checksum,
							data.getOpTriadChecksum()));
				}
			}
		}
		return text.toString();
	}

	private void layoutOpaqueBodyData(BinaryReader reader, PatchHeader header, Body body) throws IOException {
		BodyData data = body.getBodyData();
		long offset = body.getBodyDataOffset();
		String description;
		if (data instanceof BodyDataEncrypted) {
			description = "Encrypted body data (opaque)";
		} else if (data instanceof BodyDataFam14to15) {
			description = "Body data: frame (patch-level copy) + unmodeled microcode";
		} else {
			description = "Body data (plaintext, unmodeled for this family)";
		}

		// Bobcat and Bulldozer carry the encrypted flag in the header, and the frame the
		// body opens with reads back only when it is plaintext: two independent signals.
		if (header.getHeaderData() instanceof HeaderDataFam14to15) {
			boolean readable = BodyDataFam14to15.frameIsReadable(reader, offset, data.getSize(),
					header.getPatchLevel());
			if (readable == data.isEncrypted()) {
				String note = String.format("Header says the body is %s, but its frame %s",
						data.isEncrypted() ? "encrypted" : "plaintext", readable ? "reads back" : "does not decode");
				description += "\n" + note;
				log.appendMsg(AmdUcodePatchLoader.NAME, note);
			}
		}

		Address base = createBlock(BODY_DATA_BLOCK, offset, data.getSize(),
				description.lines().findFirst().orElse(description));
		if (base == null) {
			return;
		}
		if (data instanceof StructConverter converter) {
			try {
				putData(base, converter.toDataType());
			} catch (DuplicateNameException e) {
				log.appendException(e);
			}
		}
		program.getListing().setComment(base, CommentType.PLATE, description);
	}

	private void markMatchRegisters(Address matchBase, MatchRegisters registers, ArchSpec spec) {
		Listing listing = program.getListing();
		listing.setComment(matchBase, CommentType.PLATE, String.format("Match registers: %d of %d slots in use",
				registers.getUsed().size(), registers.getAddresses().size()));
		for (int i = 0; i < registers.getCount(); i++) {
			Address a = matchBase.add((long) i * MatchRegisters.REGISTER_SIZE);
			putData(a, new DWordDataType());
			listing.setComment(a, CommentType.EOL, MatchHooks.describe(registers, i, spec));
		}
	}

	private void putData(Address address, DataType dataType) {
		Listing listing = program.getListing();
		try {
			listing.clearCodeUnits(address, address.add(dataType.getLength() - 1), false);
			listing.createData(address, dataType);
		} catch (CodeUnitInsertionException e) {
			log.appendException(e);
		}
	}
}
