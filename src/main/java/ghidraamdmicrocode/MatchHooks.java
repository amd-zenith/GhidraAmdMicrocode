/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode;

import java.util.List;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidraamdmicrocode.disasm.ArchSpec;
import ghidraamdmicrocode.format.MatchRegisters;

final class MatchHooks {

	private MatchHooks() {
	}

	/**
	 * Must run after the code-space blocks and the {@code uc_} labels exist, so the
	 * references resolve to labeled addresses.
	 */
	static void model(Program program, Address matchBase, MatchRegisters registers, ArchSpec spec, MessageLog log) {
		AddressSpace codeSpace = program.getAddressFactory().getDefaultAddressSpace();
		switch (spec.getMatchFormat()) {
			case PREZEN_ADDR:
				modelPreZenRedirects(program, codeSpace, matchBase, registers, spec, log);
				break;
			case ZEN_PAIRS:
				modelZenHooks(program, codeSpace, matchBase, registers, spec);
				break;
		}
	}

	/**
	 * Each ROM address slot the register packs (one pre-Zen, two Zen) is numbered
	 * across the whole array. {@code spec} may be {@code null} (microcode not
	 * modeled).
	 */
	static String describe(MatchRegisters registers, int index, ArchSpec spec) {
		List<MatchRegisters.Slot> slots = registers.slots(index);
		StringBuilder text = new StringBuilder();
		for (int s = 0; s < slots.size(); s++) {
			MatchRegisters.Slot slot = slots.get(s);
			int entry = index * slots.size() + s;
			if (s > 0) {
				text.append("   ");
			}
			if (!slot.inUse()) {
				text.append(String.format(".match_reg %d unused", entry));
				continue;
			}
			text.append(String.format(".match_reg %d 0x%04x", entry, slot.address()));
			if (spec != null && spec.getMatchFormat() == ArchSpec.MatchFormat.PREZEN_ADDR) {
				text.append(String.format(" -> uc_%04x", spec.getPackageStartAddress() + 2 * index));
			}
		}
		return text.toString();
	}

	/**
	 * Each in-use match register holds a microcode ROM address; when the sequencer
	 * decodes the triad at that address, control is redirected to the handler triad
	 * in patch RAM at offset {@code index*2} from the patch-RAM base.
	 */
	private static void modelPreZenRedirects(Program program, AddressSpace codeSpace, Address matchBase,
			MatchRegisters registers, ArchSpec spec, MessageLog log) {
		int stride = spec.getPackageSizeBytes();
		int base = spec.getPackageStartAddress();
		long addressableBytes = (long) spec.getAddressablePackages() * stride;
		Listing listing = program.getListing();
		ReferenceManager refs = program.getReferenceManager();
		for (int i = 0; i < registers.getCount(); i++) {
			MatchRegisters.Slot slot = registers.slots(i).get(0);
			if (!slot.inUse()) {
				continue;
			}
			int romTriad = slot.address();
			int handlerTriad = base + 2 * i;
			Address handler = codeSpace.getAddress((long) handlerTriad * stride);
			Address matchRegAddr = matchBase.add((long) i * MatchRegisters.REGISTER_SIZE);
			refs.addMemoryReference(matchRegAddr, handler, RefType.DATA, SourceType.IMPORTED, 0);
			long romByte = (long) romTriad * stride;
			if (romByte < addressableBytes) {
				Address romAddr = codeSpace.getAddress(romByte);
				listing.setComment(romAddr, CommentType.EOL,
						String.format("Patch match reg %d: patch mechanism redirects to uc_%04x", i, handlerTriad));
				refs.addMemoryReference(romAddr, handler, RefType.UNCONDITIONAL_JUMP, SourceType.IMPORTED,
						Reference.MNEMONIC);
			} else {
				log.appendMsg(AmdUcodePatchLoader.NAME, String.format(
						"Match reg %d hooks ROM 0x%04x, beyond the modeled 0x%x-triad space; redirect note skipped", i,
						romTriad, spec.getAddressablePackages()));
			}
		}
	}

	/**
	 * Each 32-bit match register packs two entries: a 13-bit micro-address with an
	 * enable bit just above it, twice. An enabled entry names the microcode address
	 * the patch intercepts. The redirect target (which patch quad handles the hook)
	 * has no known convention on Zen, unlike the pre-Zen {@code index*2} handler, so
	 * it is left unmodeled.
	 */
	private static void modelZenHooks(Program program, AddressSpace codeSpace, Address matchBase,
			MatchRegisters registers, ArchSpec spec) {
		int stride = spec.getPackageSizeBytes();
		long addressableBytes = (long) spec.getAddressablePackages() * stride;
		Listing listing = program.getListing();
		ReferenceManager refs = program.getReferenceManager();
		for (int i = 0; i < registers.getCount(); i++) {
			Address matchRegAddr = matchBase.add((long) i * MatchRegisters.REGISTER_SIZE);
			List<MatchRegisters.Slot> slots = registers.slots(i);
			for (int s = 0; s < slots.size(); s++) {
				MatchRegisters.Slot slot = slots.get(s);
				long hookedByte = (long) slot.address() * stride;
				if (!slot.inUse() || hookedByte >= addressableBytes) {
					continue;
				}
				Address hooked = codeSpace.getAddress(hookedByte);
				// The first enabled entry becomes the operand's primary reference.
				refs.addMemoryReference(matchRegAddr, hooked, RefType.DATA, SourceType.IMPORTED, 0);
				String note = String.format("Hooked by patch match entry %d", i * slots.size() + s);
				String existing = listing.getComment(CommentType.EOL, hooked);
				listing.setComment(hooked, CommentType.EOL, existing == null ? note : existing + "; " + note);
			}
		}
	}
}
