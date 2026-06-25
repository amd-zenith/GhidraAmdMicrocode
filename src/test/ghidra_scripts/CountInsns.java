// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
//
// Prints one "@@COUNT ..." line per imported patch: named vs unk_op micro-ops, jcc, sequence-word kinds,
// and whether flow references land in ROM, the patch's own RAM, or RAM the patch never loads.
//@category AMD
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

public class CountInsns extends GhidraScript {
	@Override
	protected void run() throws Exception {
		MemoryBlock ram = currentProgram.getMemory().getBlock("ucode_ram");
		if (ram == null) {
			return;
		}
		int ops = 0, named = 0, catchAll = 0, jcc = 0, swNext = 0, swBranch = 0, swComplete = 0, swRaw = 0;
		int toRom = 0, toPatch = 0, toUnloaded = 0;
		InstructionIterator it = currentProgram.getListing().getInstructions(ram.getStart(), true);
		while (it.hasNext()) {
			Instruction ins = it.next();
			if (!ram.contains(ins.getAddress())) {
				break;
			}
			String m = ins.getMnemonicString();
			if (m.startsWith("sw_")) {
				switch (m) {
					case "sw_next", "sw_continue": swNext++; break;
					case "sw_branch": swBranch++; break;
					case "sw_complete": swComplete++; break;
					default: swRaw++;
				}
			} else {
				ops++;
				if (m.startsWith("unk_op")) {
					catchAll++;
				} else {
					named++;
				}
				if (m.equals("jcc")) {
					jcc++;
				}
			}
			for (Reference r : ins.getReferencesFrom()) {
				if (!r.getReferenceType().isFlow()) {
					continue;
				}
				MemoryBlock b = currentProgram.getMemory().getBlock(r.getToAddress());
				String bn = b == null ? "" : b.getName();
				if (bn.equals("ucode_rom")) toRom++;
				else if (bn.equals("ucode_ram")) toPatch++;
				else toUnloaded++;
			}
		}
		println(String.format("@@COUNT ops=%d named=%d catchall=%d jcc=%d sw_next=%d sw_branch=%d sw_complete=%d sw_raw=%d"
				+ " flow_rom=%d flow_patch=%d flow_unloaded=%d", ops, named, catchAll, jcc, swNext, swBranch, swComplete,
				swRaw, toRom, toPatch, toUnloaded));
	}
}
