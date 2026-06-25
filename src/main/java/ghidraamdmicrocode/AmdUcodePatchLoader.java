/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramFragment;
import ghidra.program.model.listing.ProgramModule;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.NotFoundException;
import ghidra.util.task.TaskMonitor;
import ghidraamdmicrocode.disasm.ArchSpec;
import ghidraamdmicrocode.format.Body;
import ghidraamdmicrocode.format.PatchDate;
import ghidraamdmicrocode.format.PatchHeader;
import ghidraamdmicrocode.format.PatchLevel;
import ghidraamdmicrocode.utils.AmdCpuid;
import ghidraamdmicrocode.utils.Microarchitecture;

/**
 * The {@code file} space mirrors the whole patch file ({@link FileSpaceLayout}).
 * For the architectures whose microcode is modeled ({@link ArchSpec}), the
 * instruction packages of a plaintext body are also copied into the
 * {@code microcode} code space after the uninitialized microcode ROM and
 * disassembled ({@link MicrocodeSpace}); an encrypted body leaves the patch RAM
 * uninitialized.
 */
public class AmdUcodePatchLoader extends AbstractProgramWrapperLoader {

	static final String NAME = "AMD uCode Patch";

	@Override
	public String getName() {
		return NAME;
	}

	/**
	 * The family comes from the patch level rather than the identity field, which on
	 * the pre-Zen families is an equivalence-table id that can decode to the wrong
	 * family.
	 */
	private static Microarchitecture headerMicroarch(PatchHeader header) {
		return AmdCpuid.lookupMicroarchitecture(header.getFamily(), header.getCpuid().getModel());
	}

	private static LanguageCompilerSpecPair microcodeLanguage(PatchHeader header) {
		return new LanguageCompilerSpecPair("AMDuCode:LE:32:" + headerMicroarch(header).getLanguageVariant(),
				"default");
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> loadSpecs = new ArrayList<>();
		BinaryReader reader = new BinaryReader(provider, /* isLittleEndian= */ true);
		if (PatchHeader.isProbablePatch(reader)) {
			PatchHeader header = PatchHeader.read(reader);
			LanguageCompilerSpecPair language = microcodeLanguage(header);
			loadSpecs.add(new LoadSpec(this, 0, language, true));
		}
		return loadSpecs;
	}

	@Override
	protected void load(Program program, ImporterSettings settings) throws CancelledException, IOException {
		ByteProvider provider = settings.provider();
		MessageLog log = settings.log();
		TaskMonitor monitor = settings.monitor();

		BinaryReader reader = new BinaryReader(provider, /* isLittleEndian= */ true);
		PatchHeader header = PatchHeader.read(reader);

		FileBytes fileBytes = MemoryBlockUtils.createFileBytes(program, provider, monitor);
		FileSpaceLayout file = new FileSpaceLayout(program, fileBytes, log);
		file.layoutHeader(header);

		Body body;
		try {
			body = Body.read(reader, header.getSize(), header.getFamily(), header.getEncrypted());
		} catch (IOException e) {
			// Body too short for its family's model: keep its bytes raw and model nothing
			// past the header.
			log.appendMsg(NAME, "Malformed patch body: " + e.getMessage());
			file.layoutMalformedBody(header.getSize(), provider.length() - header.getSize(), e.getMessage());
			organizeProgramTree(program, file.getSpace(), log);
			recordLoadInfo(program, header, log);
			return;
		}
		file.layoutBodyHeader(header, body);

		ArchSpec spec = ArchSpec.forMicroarchitecture(headerMicroarch(header));
		OpGroupBody groups = file.layoutBodyData(header, body, reader, spec);
		if (spec != null) {
			new MicrocodeSpace(program, spec, log, monitor).load(provider, body, groups, file.getSpace());
		}
		organizeProgramTree(program, file.getSpace(), log);
		recordLoadInfo(program, header, log);
	}

	/**
	 * Groups Ghidra's flat per-block Program Tree into a {@code file} folder (the
	 * header, then a {@code body} folder) and a folder named after the code space.
	 * Folders are only created when they get a block.
	 */
	private static void organizeProgramTree(Program program, AddressSpace fileSpace, MessageLog log) {
		Listing listing = program.getListing();
		ProgramModule root = listing.getDefaultRootModule();
		String codeSpaceName = program.getAddressFactory().getDefaultAddressSpace().getName();
		ProgramModule fileModule = null;
		ProgramModule bodyModule = null;
		ProgramModule codeModule = null;
		try {
			for (MemoryBlock block : program.getMemory().getBlocks()) {
				ProgramFragment fragment = listing.getFragment(Listing.DEFAULT_TREE_NAME, block.getStart());
				if (fragment == null) {
					continue;
				}
				ProgramModule target;
				if (block.getStart().getAddressSpace() == fileSpace) {
					if (fileModule == null) {
						fileModule = root.createModule(fileSpace.getName());
					}
					if (block.getName().equals(FileSpaceLayout.HEADER_BLOCK)) {
						target = fileModule;
					} else {
						if (bodyModule == null) {
							bodyModule = fileModule.createModule("body");
						}
						target = bodyModule;
					}
				} else {
					if (codeModule == null) {
						codeModule = root.createModule(codeSpaceName);
					}
					target = codeModule;
				}
				target.reparent(fragment.getName(), root);
			}
		} catch (DuplicateNameException | NotFoundException e) {
			log.appendException(e);
		}
	}

	/** Logs a known malformed K8 patch-level word, or a family that is not real AMD silicon. */
	private static void warnAboutPatchLevel(PatchLevel patchLevel, MessageLog log) {
		if (patchLevel.isAnomalous()) {
			log.appendMsg(NAME,
					String.format("Patch level 0x%s: top byte 0x%02x is malformed; using the family 0x%02x verified"
							+ " for this patch", patchLevel, patchLevel.getRawExtendedFamily(),
							patchLevel.getFamily()));
		} else if (!patchLevel.isKnownFamily()) {
			log.appendMsg(NAME, String.format("Patch level 0x%s: decoded family 0x%02x is not a known AMD family",
					patchLevel, patchLevel.getFamily()));
		}
	}

	private static void recordLoadInfo(Program program, PatchHeader header, MessageLog log) {
		PatchDate date = header.getDate();
		String patchLevel = HeaderMarkup.describePatchLevel(header.getPatchLevel());
		warnAboutPatchLevel(header.getPatchLevel(), log);
		String target = header.getCpuid().toString();
		String signed = header.isSigned() ? "yes" : "no";
		program.getOptions(Program.PROGRAM_INFO).setString("AMD Microcode Patch Date", date.toString());
		program.getOptions(Program.PROGRAM_INFO).setString("Patch level", patchLevel);
		program.getOptions(Program.PROGRAM_INFO).setString("Loader id", "0x" + header.getLoaderId());
		program.getOptions(Program.PROGRAM_INFO).setString("Target Processor", target);
		program.getOptions(Program.PROGRAM_INFO).setString("Signed", signed);
		log.appendMsg(NAME, "Patch build date: " + date);
		log.appendMsg(NAME, "Patch level: " + patchLevel);
		log.appendMsg(NAME, "Loader id: 0x" + header.getLoaderId());
		log.appendMsg(NAME, "Target processor: " + target);
		log.appendMsg(NAME, "Signed: " + signed);
	}
}
