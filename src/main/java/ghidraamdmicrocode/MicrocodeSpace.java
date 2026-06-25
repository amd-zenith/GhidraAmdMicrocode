/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import ghidraamdmicrocode.disasm.ArchSpec;
import ghidraamdmicrocode.disasm.PreZenTriadCodec;
import ghidraamdmicrocode.format.Body;

final class MicrocodeSpace {

	static final String ROM_BLOCK = "ucode_rom";
	static final String RAM_BLOCK = "ucode_ram";
	static final String RAM_UNINIT_BLOCK = "ucode_ram_uninit";

	private final Program program;
	private final ArchSpec spec;
	private final AddressSpace space;
	private final MessageLog log;
	private final TaskMonitor monitor;

	MicrocodeSpace(Program program, ArchSpec spec, MessageLog log, TaskMonitor monitor) {
		this.program = program;
		this.spec = spec;
		this.space = program.getAddressFactory().getDefaultAddressSpace();
		this.log = log;
		this.monitor = monitor;
	}

	/**
	 * {@code groups} is {@code null} for an encrypted body, which copies nothing and
	 * leaves the whole patch RAM uninitialized (unknown values), like the ROM.
	 */
	void load(ByteProvider provider, Body body, OpGroupBody groups, AddressSpace fileSpace)
			throws IOException, CancelledException {
		// ROM and patch RAM share one address space. The ROM is not in the patch, so it
		// is an uninitialized block from 0 up to the patch-RAM base (absent when that
		// base is 0).
		int stride = spec.getPackageSizeBytes();
		long ramByteBase = (long) spec.getPackageStartAddress() * stride;
		if (ramByteBase > 0) {
			MemoryBlockUtils.createUninitializedBlock(program, false, ROM_BLOCK, space.getAddress(0), ramByteBase,
					"Microcode ROM (not contained in the patch; unknown byte values)", AmdUcodePatchLoader.NAME,
					/* read= */ true, /* write= */ false, /* execute= */ true, log);
		}

		Address ramStart = space.getAddress(ramByteBase);
		long ramLength = 0;
		if (groups != null) {
			ramLength = groups.groupsSize();
			// Zen5 carries trailing zero padding after the last package; cap the RAM to
			// the geometry's package count so it does not run past the top of the
			// address space.
			if (spec.getPackageCount() != ArchSpec.PACKAGE_COUNT_ALL) {
				ramLength = Math.min(ramLength, (long) spec.getPackageCount() * stride);
			}
		}
		if (ramLength > 0) {
			long packagesOffset = groups.groupsOffset();
			InputStream ramData;
			if (spec.isObfuscated()) {
				byte[] raw = provider.readBytes(packagesOffset, ramLength);
				int triadCount = (int) (ramLength / stride);
				ramData = new ByteArrayInputStream(PreZenTriadCodec.deobfuscate(raw, triadCount));
			} else {
				ramData = provider.getInputStream(packagesOffset);
			}
			try {
				MemoryBlockUtils.createInitializedBlock(program, false, RAM_BLOCK, ramStart, ramData, ramLength,
						"Patch microcode RAM", AmdUcodePatchLoader.NAME, /* read= */ true, /* write= */ true,
						/* execute= */ true, log, monitor);
			} catch (AddressOverflowException e) {
				log.appendException(e);
			}
		} else if (body.isEncrypted()) {
			log.appendMsg(AmdUcodePatchLoader.NAME, "Body is encrypted; patch RAM left uninitialized (unknown values)");
		} else {
			log.appendMsg(AmdUcodePatchLoader.NAME,
					"Patch body carries no instruction packages; patch RAM left uninitialized");
		}

		// Branch targets can name any package in the address space, so map the rest of
		// the RAM as uninitialized to keep such branches from dangling.
		long fullBytes = (long) spec.getAddressablePackages() * stride;
		long uninitStart = ramByteBase + ramLength;
		if (fullBytes > uninitStart) {
			MemoryBlockUtils.createUninitializedBlock(program, false, RAM_UNINIT_BLOCK, space.getAddress(uninitStart),
					fullBytes - uninitStart, "Patch microcode RAM (not loaded from the patch; unknown values)",
					AmdUcodePatchLoader.NAME, /* read= */ true, /* write= */ true, /* execute= */ true, log);
		}

		labelAddresses(ramLength);

		// Match hooks and op-group links need the uc_ labels created above.
		if (groups != null) {
			MatchHooks.model(program, fileSpace.getAddress(groups.matchOffset()), groups.matchRegisters(), spec, log);
			linkOpGroups(fileSpace, groups, ramStart, ramLength);
		}

		if (ramLength == 0) {
			if (body.isEncrypted()) {
				program.getListing().setComment(ramStart, CommentType.PLATE,
						"Patch RAM: the patch body is encrypted, so what it loads here is unknown");
			}
			return;
		}
		disassemble(ramStart, ramLength);
	}

	private void linkOpGroups(AddressSpace fileSpace, OpGroupBody groups, Address ramStart, long ramLength) {
		int stride = spec.getPackageSizeBytes();
		if (groups.groupSize() != stride) {
			log.appendMsg(AmdUcodePatchLoader.NAME, String.format(
					"Op-group size %d does not match the %d-byte package; not linked", groups.groupSize(), stride));
			return;
		}
		int count = (int) Math.min(groups.groupCount(), ramLength / stride);
		Listing listing = program.getListing();
		ReferenceManager refs = program.getReferenceManager();
		Address groupsBase = fileSpace.getAddress(groups.groupsOffset());
		String action = spec.isObfuscated() ? "De-obfuscated into" : "Copied to";
		for (int i = 0; i < count; i++) {
			Address from = groupsBase.add((long) i * stride);
			refs.addMemoryReference(from, ramStart.add((long) i * stride), RefType.DATA, SourceType.IMPORTED, 0);
			listing.setComment(from, CommentType.EOL, String.format("%s patch RAM {@symbol uc_%04x}", action,
					spec.getPackageStartAddress() + i));
		}
	}

	/**
	 * Labels every package (triad/quad) address across the entire mapped space,
	 * ROM included, as {@code uc_<addr>}.
	 */
	private void labelAddresses(long ramLength) throws CancelledException {
		int stride = spec.getPackageSizeBytes();
		int patchPackages = (int) (ramLength / stride);
		// Cover the whole addressable space, and any patch packages that run past it.
		int count = Math.max(spec.getAddressablePackages(), spec.getPackageStartAddress() + patchPackages);
		SymbolTable symbolTable = program.getSymbolTable();
		monitor.setMessage("Labeling microcode addresses");
		for (int addr = 0; addr < count; addr++) {
			monitor.checkCancelled();
			try {
				symbolTable.createLabel(space.getAddress((long) addr * stride), String.format("uc_%04x", addr),
						SourceType.IMPORTED);
			} catch (InvalidInputException e) {
				log.appendException(e);
			}
		}
	}

	/**
	 * The {@code slotpos} context -- which slot of its package an address is, and so
	 * whether it decodes as a micro-op or as the sequence word -- is pinned at every
	 * slot address. The package region is then disassembled in one pass, seeded at
	 * every slot, without following flow and restricted to whole packages, so a
	 * branch can neither pull other bytes in nor desync a slot.
	 */
	private void disassemble(Address ramStart, long ramLength) throws CancelledException {
		int stride = spec.getPackageSizeBytes();
		int perPackage = spec.getInstructionsPerPackage();
		int instructionSize = spec.getInstructionSizeBytes();
		int sequenceWordSize = spec.getSequenceWordSizeBytes();
		int count = (int) Math.min(spec.getPackageCount(), ramLength / stride);
		if (count == 0) {
			return;
		}

		ProgramContext context = program.getProgramContext();
		Register slotpos = context.getRegister("slotpos");
		AddressSet seeds = new AddressSet();
		monitor.setMessage("Disassembling microcode packages");
		try {
			for (int slot = 0; slot < count; slot++) {
				monitor.checkCancelled();
				Address slotAddr = ramStart.add((long) slot * stride);
				for (int i = 0; i < perPackage; i++) {
					Address a = slotAddr.add((long) i * instructionSize);
					context.setValue(slotpos, a, a.add(instructionSize - 1), BigInteger.valueOf(i));
					seeds.add(a);
				}
				Address seqAddr = slotAddr.add((long) perPackage * instructionSize);
				context.setValue(slotpos, seqAddr, seqAddr.add(sequenceWordSize - 1), BigInteger.valueOf(perPackage));
				seeds.add(seqAddr);
			}
		} catch (ContextChangeException e) {
			log.appendException(e);
			return;
		}

		program.getListing().setComment(ramStart, CommentType.PLATE, "Instruction packages");
		AddressSet packages = new AddressSet(ramStart, ramStart.add((long) count * stride - 1));
		new DisassembleCommand(seeds, packages, /* followFlow= */ false).applyTo(program, monitor);
		log.appendMsg(AmdUcodePatchLoader.NAME, "Disassembled " + count + " microcode packages");
	}
}
