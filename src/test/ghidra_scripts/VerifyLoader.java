// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
//
// Prints "@@VERIFY OK <program> ..." or "@@VERIFY FAIL <program>: <every failed check>" per imported patch.
// Expectations are derived by the plugin's own parser and ArchSpec from the original file bytes.
//@category AMD
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Group;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.ProgramModule;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidraamdmicrocode.disasm.ArchSpec;
import ghidraamdmicrocode.disasm.PreZenTriadCodec;
import ghidraamdmicrocode.format.Body;
import ghidraamdmicrocode.format.BodyData;
import ghidraamdmicrocode.format.BodyDataFam0fto12;
import ghidraamdmicrocode.format.BodyDataFam17Plus;
import ghidraamdmicrocode.format.MatchRegisters;
import ghidraamdmicrocode.format.PatchHeader;
import ghidraamdmicrocode.utils.AmdCpuid;

public class VerifyLoader extends GhidraScript {

	private final List<String> failures = new ArrayList<>();
	private String summary = "";

	private void check(boolean ok, String what) {
		if (!ok) {
			failures.add(what);
		}
	}

	@Override
	protected void run() throws Exception {
		try {
			verify();
		} catch (Exception e) {
			failures.add("exception: " + e);
		}
		String name = currentProgram.getName();
		println(failures.isEmpty() ? "@@VERIFY OK " + name + " " + summary
				: "@@VERIFY FAIL " + name + ": " + String.join("; ", failures));
	}

	private void verify() throws Exception {
		List<FileBytes> fileBytes = currentProgram.getMemory().getAllFileBytes();
		check(fileBytes.size() == 1, "expected one imported file, found " + fileBytes.size());
		byte[] file = new byte[(int) fileBytes.get(0).getSize()];
		fileBytes.get(0).getOriginalBytes(0, file);
		BinaryReader reader = new BinaryReader(new ByteArrayProvider(file), true);
		PatchHeader header = PatchHeader.read(reader);
		Body body;
		try {
			body = Body.read(reader, header.getSize(), header.getFamily(), header.getEncrypted());
		} catch (IOException e) {
			body = null; // malformed: the loader keeps it raw and models nothing past the header
		}
		AddressSpace fileSpace = currentProgram.getAddressFactory().getAddressSpace("file");
		AddressSpace codeSpace = currentProgram.getAddressFactory().getDefaultAddressSpace();
		ArchSpec spec = body == null ? null
				: ArchSpec.forMicroarchitecture(
						AmdCpuid.lookupMicroarchitecture(header.getFamily(), header.getCpuid().getModel()));

		List<String> fileSections = verifyFileSpace(file, header, body, fileSpace);
		List<String> codeBlocks = spec == null ? List.of() : verifyMicrocode(file, body, spec, fileSpace, codeSpace);
		if (spec == null) {
			for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
				check(b.getStart().getAddressSpace() != codeSpace, "unexpected microcode block " + b.getName());
			}
		}
		verifyProgramTree(fileSections, codeBlocks, codeSpace.getName());
		check(currentProgram.getBookmarkManager().getBookmarkCount(BookmarkType.ERROR) == 0, "error bookmarks: "
				+ currentProgram.getBookmarkManager().getBookmarkCount(BookmarkType.ERROR));
		verifyCommentLineEndings();
	}

	private void verifyCommentLineEndings() {
		int withCr = 0;
		Listing listing = currentProgram.getListing();
		for (Address a : listing.getCommentAddressIterator(currentProgram.getMemory(), true)) {
			for (CommentType type : CommentType.values()) {
				String comment = listing.getComment(type, a);
				if (comment != null && comment.indexOf('\r') >= 0) {
					withCr++;
				}
			}
		}
		check(withCr == 0, withCr + " comments contain a carriage return");
	}

	private List<String> verifyFileSpace(byte[] file, PatchHeader header, Body body, AddressSpace fileSpace)
			throws Exception {
		List<String> expected = new ArrayList<>(List.of("ucode_patch_header"));
		if (body != null && body.getBodyHeader() != null) {
			expected.add("ucode_patch_body_header");
		}
		BodyData data = body == null ? null : body.getBodyData();
		if (data instanceof BodyDataFam0fto12) {
			expected.addAll(List.of("ucode_patch_match_registers", "ucode_patch_op_triads"));
		} else if (data instanceof BodyDataFam17Plus) {
			expected.addAll(List.of("ucode_patch_match_registers", "ucode_patch_op_quads"));
		} else {
			expected.add("ucode_patch_body_data");
		}

		List<String> actual = new ArrayList<>();
		long next = 0;
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			if (b.getStart().getAddressSpace() != fileSpace) {
				continue;
			}
			actual.add(b.getName());
			long start = b.getStart().getOffset();
			check(start == next, b.getName() + " starts at 0x" + Long.toHexString(start) + ", expected 0x"
					+ Long.toHexString(next));
			next = b.getEnd().getOffset() + 1;
			check(b.isRead() && !b.isWrite() && !b.isExecute(), b.getName() + " is not read-only");
			List<MemoryBlockSourceInfo> sources = b.getSourceInfos();
			check(sources.size() == 1 && sources.get(0).getFileBytes().isPresent()
					&& sources.get(0).getFileBytesOffset() == start, b.getName() + " is not backed by the file at its offset");
		}
		check(actual.equals(expected), "file sections " + actual + ", expected " + expected);
		check(next == file.length, "file space ends at 0x" + Long.toHexString(next) + ", file is 0x"
				+ Long.toHexString(file.length));

		long typed = 0;
		for (Data d : currentProgram.getListing().getDefinedData(fileSpace.getMinAddress(), true)) {
			if (d.getAddress().getAddressSpace() != fileSpace) {
				break;
			}
			typed += d.getLength();
		}
		long expectedTyped = body == null ? header.getSize() : file.length;
		check(typed == expectedTyped, "typed 0x" + Long.toHexString(typed) + " bytes, expected 0x"
				+ Long.toHexString(expectedTyped));
		summary = String.format("file=%d sections", actual.size());
		return actual;
	}

	private List<String> verifyMicrocode(byte[] file, Body body, ArchSpec spec, AddressSpace fileSpace,
			AddressSpace codeSpace) throws Exception {
		int stride = spec.getPackageSizeBytes();
		long ramBase = (long) spec.getPackageStartAddress() * stride;
		long full = (long) spec.getAddressablePackages() * stride;
		Address ramStart = codeSpace.getAddress(ramBase);

		// What the patch RAM should hold: the parsed body's op groups, unless encrypted.
		BodyData data = body.getBodyData();
		MatchRegisters registers = null;
		long groupsOffset = 0;
		int groupsSize = 0;
		int groupCount = 0;
		if (data instanceof BodyDataFam0fto12 t) {
			registers = t.getMatchRegisters();
			groupsOffset = body.getBodyDataOffset() + t.getOpTriadsOffset();
			groupsSize = t.getOpTriadsSize();
			groupCount = t.getOpTriadCount();
		} else if (data instanceof BodyDataFam17Plus q) {
			registers = q.getMatchRegisters();
			groupsOffset = body.getBodyDataOffset() + q.getOpQuadsOffset();
			groupsSize = q.getOpQuadsSize();
			groupCount = q.getOpQuadCount();
		}
		long ramLength = groupsSize;
		if (spec.getPackageCount() != ArchSpec.PACKAGE_COUNT_ALL) {
			ramLength = Math.min(ramLength, (long) spec.getPackageCount() * stride);
		}

		List<String> blocks = new ArrayList<>();
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			if (b.getStart().getAddressSpace() == codeSpace) {
				blocks.add(b.getName());
			}
		}
		List<String> expectedBlocks = new ArrayList<>(List.of("ucode_rom"));
		if (ramLength > 0) {
			expectedBlocks.add("ucode_ram");
		}
		if (full > ramBase + ramLength) {
			expectedBlocks.add("ucode_ram_uninit");
		}
		check(blocks.equals(expectedBlocks), "microcode blocks " + blocks + ", expected " + expectedBlocks);

		MemoryBlock rom = currentProgram.getMemory().getBlock("ucode_rom");
		check(rom != null && rom.getStart().getOffset() == 0 && rom.getSize() == ramBase && !rom.isInitialized()
				&& rom.isRead() && !rom.isWrite() && rom.isExecute(), "ucode_rom is not uninitialized R-X [0, RAM base)");
		MemoryBlock uninit = currentProgram.getMemory().getBlock("ucode_ram_uninit");
		if (uninit != null) {
			check(uninit.getStart().getOffset() == ramBase + ramLength && uninit.getEnd().getOffset() == full - 1
					&& !uninit.isInitialized() && uninit.isRead() && uninit.isWrite() && uninit.isExecute(),
					"ucode_ram_uninit does not cover the rest of the RAM uninitialized RWX");
		}

		int instructions = countInstructions(codeSpace);
		if (ramLength > 0) {
			MemoryBlock ram = currentProgram.getMemory().getBlock("ucode_ram");
			check(ram.getStart().equals(ramStart) && ram.getSize() == ramLength && ram.isInitialized()
					&& ram.isRead() && ram.isWrite() && ram.isExecute(), "ucode_ram is not initialized RWX at the RAM base");
			byte[] raw = Arrays.copyOfRange(file, (int) groupsOffset, (int) (groupsOffset + ramLength));
			byte[] expectedRam = spec.isObfuscated() ? PreZenTriadCodec.deobfuscate(raw, (int) (ramLength / stride))
					: raw;
			byte[] actualRam = new byte[(int) ramLength];
			ram.getBytes(ramStart, actualRam);
			check(Arrays.equals(expectedRam, actualRam), "patch RAM bytes differ from the decoded op groups");

			int packages = (int) Math.min(spec.getPackageCount(), ramLength / stride);
			int expectedInstructions = packages * (spec.getInstructionsPerPackage() + 1);
			check(instructions == expectedInstructions,
					instructions + " instructions, expected " + expectedInstructions);

			Address groupsBase = fileSpace.getAddress(groupsOffset);
			int linked = (int) Math.min(groupCount, ramLength / stride);
			int missing = 0;
			for (int i = 0; i < linked; i++) {
				if (!references(groupsBase.add((long) i * stride), ramStart.add((long) i * stride))) {
					missing++;
				}
			}
			check(missing == 0, missing + " of " + linked + " file op groups lack a reference to their package");
			verifyMatchRegisters(registers, spec, fileSpace.getAddress(body.getBodyDataOffset()), codeSpace);
			summary += String.format(", ram=%d packages, %d instructions", packages, instructions);
		} else {
			check(instructions == 0, instructions + " instructions with no patch RAM");
			summary += body.isEncrypted() ? ", encrypted (RAM unknown)" : ", no packages";
		}

		long labels = 0;
		for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(false)) {
			if (s.getName().startsWith("uc_") && s.getAddress().getAddressSpace() == codeSpace) {
				labels++;
			}
		}
		long expectedLabels = Math.max(spec.getAddressablePackages(),
				spec.getPackageStartAddress() + ramLength / stride);
		check(labels == expectedLabels, labels + " uc_ labels, expected " + expectedLabels);
		return blocks;
	}

	private int countInstructions(AddressSpace codeSpace) {
		int count = 0;
		for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
			if (ins.getAddress().getAddressSpace() == codeSpace) {
				count++;
			}
		}
		return count;
	}

	/** Each in-use match register references its handler (pre-Zen) or the address it hooks (Zen). */
	private void verifyMatchRegisters(MatchRegisters registers, ArchSpec spec, Address matchBase,
			AddressSpace codeSpace) {
		int stride = spec.getPackageSizeBytes();
		int missing = 0;
		int expected = 0;
		for (int i = 0; i < registers.getCount(); i++) {
			Address from = matchBase.add((long) i * MatchRegisters.REGISTER_SIZE);
			List<MatchRegisters.Slot> slots = registers.slots(i);
			for (MatchRegisters.Slot slot : slots) {
				if (!slot.inUse()) {
					continue;
				}
				long target = spec.getMatchFormat() == ArchSpec.MatchFormat.PREZEN_ADDR
						? (long) (spec.getPackageStartAddress() + 2 * i) * stride
						: (long) slot.address() * stride;
				if (spec.getMatchFormat() == ArchSpec.MatchFormat.ZEN_PAIRS
						&& slot.address() >= spec.getAddressablePackages()) {
					continue;
				}
				expected++;
				if (!references(from, codeSpace.getAddress(target))) {
					missing++;
				}
			}
		}
		check(missing == 0, missing + " of " + expected + " in-use match registers lack their reference");
	}

	private boolean references(Address from, Address to) {
		for (Reference r : currentProgram.getReferenceManager().getReferencesFrom(from)) {
			if (r.getToAddress().equals(to) && r.getReferenceType() == RefType.DATA) {
				return true;
			}
		}
		return false;
	}

	private void verifyProgramTree(List<String> fileSections, List<String> codeBlocks, String codeSpaceName) {
		Listing listing = currentProgram.getListing();
		ProgramModule root = listing.getDefaultRootModule();
		List<String> top = new ArrayList<>();
		for (Group g : root.getChildren()) {
			top.add(g instanceof ProgramModule ? g.getName() + "/" : g.getName());
		}
		List<String> expectedTop = new ArrayList<>(List.of("file/"));
		if (!codeBlocks.isEmpty()) {
			expectedTop.add(codeSpaceName + "/");
		}
		check(top.equals(expectedTop), "tree root " + top + ", expected " + expectedTop);

		ProgramModule fileModule = listing.getModule(listing.getDefaultRootModule().getTreeName(), "file");
		if (fileModule != null) {
			List<String> fileChildren = names(fileModule);
			check(fileChildren.equals(List.of("ucode_patch_header", "body/")),
					"file folder " + fileChildren + ", expected [ucode_patch_header, body/]");
			ProgramModule bodyModule = listing.getModule(root.getTreeName(), "body");
			if (bodyModule != null) {
				List<String> expectedBody = fileSections.subList(1, fileSections.size());
				check(names(bodyModule).equals(expectedBody), "body folder " + names(bodyModule) + ", expected "
						+ expectedBody);
			}
		}
		if (!codeBlocks.isEmpty()) {
			ProgramModule codeModule = listing.getModule(root.getTreeName(), codeSpaceName);
			check(codeModule != null && names(codeModule).equals(codeBlocks),
					codeSpaceName + " folder " + (codeModule == null ? null : names(codeModule)) + ", expected "
							+ codeBlocks);
		}
	}

	private static List<String> names(ProgramModule module) {
		List<String> names = new ArrayList<>();
		for (Group g : module.getChildren()) {
			names.add(g instanceof ProgramModule ? g.getName() + "/" : g.getName());
		}
		return names;
	}
}
