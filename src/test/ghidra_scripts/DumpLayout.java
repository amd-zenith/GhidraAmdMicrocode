// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
//
// Loader regression report, one "@@ <program> <TAG> ..." line per finding:
//   DBLOCK/COVER/DATA/DEFINED/PLATE/DREFS  the file space: sections, file coverage, how much is typed;
//   CODE                                   a digest of the microcode space, independent of the
//                                          address-space names, so two builds can be diffed line by line.
//@category AMD
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class DumpLayout extends GhidraScript {

	private String name;

	private void out(String tag, String text) {
		println("@@ " + name + " " + tag + " " + text);
	}

	private static String sha(List<String> lines) throws Exception {
		MessageDigest md = MessageDigest.getInstance("SHA-256");
		for (String raw : lines) {
			// Space-name neutral, so builds with renamed spaces compare equal.
			String l = raw.replaceAll("\\b(ram|microcode|data|file):", "");
			md.update(l.getBytes("UTF-8"));
			md.update((byte) '\n');
		}
		return HexFormat.of().formatHex(md.digest()).substring(0, 16);
	}

	@Override
	protected void run() throws Exception {
		name = currentProgram.getName().replace(' ', '_');
		AddressSpace data = currentProgram.getAddressFactory().getAddressSpace("file");
		AddressSpace code = currentProgram.getAddressFactory().getDefaultAddressSpace();
		List<FileBytes> fbs = currentProgram.getMemory().getAllFileBytes();
		long fileLen = fbs.isEmpty() ? -1 : fbs.get(0).getSize();

		long expect = 0;
		boolean contiguous = true, offsetsMatch = true;
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			if (b.getStart().getAddressSpace() != data) {
				continue;
			}
			String src = "stream";
			for (MemoryBlockSourceInfo si : b.getSourceInfos()) {
				if (si.getFileBytes().isPresent()) {
					src = String.format("file@0x%x", si.getFileBytesOffset());
					if (si.getFileBytesOffset() != b.getStart().getOffset()) {
						offsetsMatch = false;
					}
				} else {
					offsetsMatch = false;
				}
			}
			if (b.getStart().getOffset() != expect) {
				contiguous = false;
			}
			expect = b.getEnd().getOffset() + 1;
			out("DBLOCK", String.format("%-28s %s-%s size=0x%x %s%s%s %s", b.getName(), b.getStart(), b.getEnd(),
					b.getSize(), b.isRead() ? "r" : "-", b.isWrite() ? "w" : "-", b.isExecute() ? "x" : "-", src));
		}
		out("COVER", String.format("fileLen=0x%x covered=0x%x contiguous=%b fileOffsets=%b full=%b", fileLen, expect,
				contiguous, offsetsMatch, contiguous && offsetsMatch && expect == fileLen));

		String lastType = null;
		Address runStart = null;
		int run = 0;
		List<String> undefined = new ArrayList<>();
		long definedBytes = 0;
		for (Data d : currentProgram.getListing().getDefinedData(data.getMinAddress(), true)) {
			if (d.getAddress().getAddressSpace() != data) {
				break;
			}
			definedBytes += d.getLength();
			String t = d.getDataType().getName();
			if (t.equals(lastType) && d.getAddress().equals(runStart.add((long) run * d.getLength()))) {
				run++;
				continue;
			}
			if (lastType != null) {
				out("DATA", String.format("%s %s x%d", runStart, lastType, run));
			}
			lastType = t;
			runStart = d.getAddress();
			run = 1;
		}
		if (lastType != null) {
			out("DATA", String.format("%s %s x%d", runStart, lastType, run));
		}
		out("DEFINED", String.format("bytes=0x%x of 0x%x", definedBytes, fileLen));

		for (Address a : currentProgram.getListing().getCommentAddressIterator(CommentType.PLATE,
				currentProgram.getMemory().getLoadedAndInitializedAddressSet(), true)) {
			if (a.getAddressSpace() == data) {
				String c = currentProgram.getListing().getComment(CommentType.PLATE, a);
				out("PLATE", a + " " + c.replace("\n", " | "));
			}
		}
		int groupRefs = 0, matchRefs = 0;
		List<String> matchRefLines = new ArrayList<>();
		MemoryBlock match = currentProgram.getMemory().getBlock("ucode_patch_match_registers");
		ReferenceIterator ri = currentProgram.getReferenceManager().getReferenceIterator(data.getMinAddress());
		String firstGroupRef = null;
		while (ri.hasNext()) {
			Reference r = ri.next();
			if (r.getFromAddress().getAddressSpace() != data) {
				break;
			}
			if (match != null && match.contains(r.getFromAddress())) {
				matchRefs++;
				matchRefLines.add(r.getFromAddress() + "->" + r.getToAddress() + " " + r.getReferenceType());
			} else {
				groupRefs++;
				if (firstGroupRef == null) {
					CodeUnit cu = currentProgram.getListing().getCodeUnitAt(r.getFromAddress());
					firstGroupRef = r.getFromAddress() + "->" + r.getToAddress() + " eol="
							+ (cu == null ? null : cu.getComment(CommentType.EOL));
				}
			}
		}
		out("DREFS", String.format("groupRefs=%d matchRefs=%d first=%s", groupRefs, matchRefs, firstGroupRef));

		List<String> cblocks = new ArrayList<>();
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			if (b.getStart().getAddressSpace() == code) {
				cblocks.add(String.format("%s %s-%s %s%s%s init=%b", b.getName(), b.getStart(), b.getEnd(),
						b.isRead() ? "r" : "-", b.isWrite() ? "w" : "-", b.isExecute() ? "x" : "-", b.isInitialized()));
			}
		}
		MemoryBlock ram = currentProgram.getMemory().getBlock("ucode_ram");
		String ramHash = "none";
		if (ram != null) {
			byte[] bytes = new byte[(int) ram.getSize()];
			ram.getBytes(ram.getStart(), bytes);
			ramHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)).substring(0, 16);
		}
		List<String> insns = new ArrayList<>();
		InstructionIterator it = currentProgram.getListing().getInstructions(true);
		while (it.hasNext()) {
			Instruction ins = it.next();
			insns.add(ins.getAddress() + " " + ins);
		}
		List<String> crefs = new ArrayList<>();
		ReferenceIterator cri = currentProgram.getReferenceManager().getReferenceIterator(code.getMinAddress());
		while (cri.hasNext()) {
			Reference r = cri.next();
			if (r.getFromAddress().getAddressSpace() != code) {
				continue;
			}
			crefs.add(r.getFromAddress() + "->" + r.getToAddress() + " " + r.getReferenceType() + " "
					+ r.getOperandIndex());
		}
		List<String> ccomments = new ArrayList<>();
		for (Address a : currentProgram.getListing().getCommentAddressIterator(
				currentProgram.getMemory().getAllInitializedAddressSet().union(currentProgram.getMemory()), true)) {
			if (a.getAddressSpace() != code) {
				continue;
			}
			for (CommentType t : CommentType.values()) {
				String c = currentProgram.getListing().getComment(t, a);
				if (c != null) {
					ccomments.add(a + " " + t + " " + c);
				}
			}
		}
		out("CODE", String.format("blocks=%s ram=%s insns=%d/%s crefs=%d/%s ccomments=%d/%s matchrefs=%s",
				String.join(";", cblocks), ramHash, insns.size(), sha(insns), crefs.size(), sha(crefs),
				ccomments.size(), sha(ccomments), sha(matchRefLines)));
	}
}
