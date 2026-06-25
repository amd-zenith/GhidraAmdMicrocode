// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
//
// Prints the default Program Tree of each imported patch ("@@TREE <program>" then the folders).
//
// Headless Ghidra reads its settings from "<XDG_CONFIG_HOME>/ghidra" when that directory is inside the
// home directory, else from "<XDG_CONFIG_HOME>/<user>-ghidra".
//@category AMD
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Group;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.ProgramFragment;
import ghidra.program.model.listing.ProgramModule;

public class DumpTree extends GhidraScript {

	private void dump(Group g, String indent, StringBuilder out) {
		if (g instanceof ProgramModule m) {
			out.append(indent).append(m.getName()).append("/\n");
			for (Group child : m.getChildren()) {
				dump(child, indent + "  ", out);
			}
		} else {
			ProgramFragment f = (ProgramFragment) g;
			out.append(indent).append(f.getName()).append("  ").append(f.getMinAddress()).append("\n");
		}
	}

	@Override
	protected void run() throws Exception {
		StringBuilder out = new StringBuilder("@@TREE " + currentProgram.getName() + "\n");
		dump(currentProgram.getListing().getRootModule(Listing.DEFAULT_TREE_NAME), "", out);
		println(out.toString());
	}
}
