/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode;

import java.io.IOException;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.DuplicateNameException;
import ghidraamdmicrocode.format.BodyHeader;
import ghidraamdmicrocode.format.PatchHeader;
import ghidraamdmicrocode.format.PatchLevel;
import ghidraamdmicrocode.utils.AmdCpuid;

final class HeaderMarkup {

	private HeaderMarkup() {
	}

	static void markPatchHeader(Program program, Address base, PatchHeader header, MessageLog log) {
		Listing listing = program.getListing();
		try {
			listing.createData(base, header.toDataType());
			// A PLATE comment renders as a boxed banner above the structure.
			listing.setComment(base, CommentType.PLATE, summary(header));
			listing.setComment(base.add(PatchHeader.OFFSET_DATE), CommentType.EOL, header.getDate().toString());
			listing.setComment(base.add(PatchHeader.OFFSET_PATCH_LEVEL), CommentType.EOL,
					describePatchLevel(header.getPatchLevel()));
			listing.setComment(base.add(PatchHeader.OFFSET_LOADER_ID), CommentType.EOL,
					"Loader id 0x" + header.getLoaderId());
			listing.setComment(base.add(PatchHeader.OFFSET_HEADER_DATA), CommentType.EOL, describeHeaderData(header));
			if (header.isSigned()) {
				listing.setComment(base.add(PatchHeader.OFFSET_SIGNATURE), CommentType.EOL,
						"Cryptographic signature block");
			}
		} catch (CodeUnitInsertionException | DuplicateNameException | IOException e) {
			log.appendException(e);
		}
	}

	static void markBodyHeader(Program program, Address base, PatchHeader header, BodyHeader bodyHeader,
			MessageLog log) {
		Listing listing = program.getListing();
		try {
			listing.createData(base, bodyHeader.toDataType());
		} catch (CodeUnitInsertionException e) {
			log.appendException(e);
		}
		listing.setComment(base, CommentType.PLATE, "Microcode body header (" + bodyHeader + ")");
		if (!bodyHeader.isValid()) {
			log.appendMsg(AmdUcodePatchLoader.NAME,
					String.format("Body header: unexpected flag values (init_flag=0x%02x, encrypted=0x%02x)",
							bodyHeader.getInitFlag(), bodyHeader.getEncrypted()));
		}
		if (!bodyHeader.matchesPatchLevel(header.getPatchLevel().getValue())) {
			log.appendMsg(AmdUcodePatchLoader.NAME, String.format(
					"Body header: rev 0x%08x does not match patch level 0x%08x", bodyHeader.getRev(),
					header.getPatchLevel().getValue()));
		}
	}

	static String describePatchLevel(PatchLevel patchLevel) {
		return String.format("0x%s, family 0x%02x", patchLevel, patchLevel.getFamily());
	}

	/**
	 * Lines are separated by {@code \n} rather than the platform separator, so the
	 * program holds the same comment whichever OS imported it.
	 */
	private static String summary(PatchHeader header) {
		AmdCpuid cpuid = header.getCpuid();
		return String.format(
				"AMD Microcode Patch\n" + "Build date: %s\n" + "Patch level: %s\n" + "Target:     %s\n"
						+ "            %s\n" + "Signed:     %s",
				header.getDate(), describePatchLevel(header.getPatchLevel()), cpuid.fms(), cpuid.description(),
				header.isSigned() ? "yes" : "no");
	}

	private static String describeHeaderData(PatchHeader header) {
		AmdCpuid cpuid = header.getCpuid();
		String detail = header.getHeaderData().describe();
		if (detail.isEmpty()) {
			return cpuid.toString();
		}
		return String.format("%s [%s]", cpuid, detail);
	}
}
