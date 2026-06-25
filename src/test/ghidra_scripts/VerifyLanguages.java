// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
//
// Compares Ghidra's "old language" description of every AMDuCode language (address spaces, registers,
// context fields, version) with its checked-in snapshot. Prints "@@LANGUAGES OK ..." or
// "@@LANGUAGES FAIL ..."; with the extra argument "update" it rewrites the snapshots instead.
// Indentation and blank lines are ignored: Ghidra versions lay the same XML out differently.
//
// A layout change breaks saved programs unless the language version says so:
//   - additions only: bump the minor version;
//   - anything renamed, removed, resized or moved: bump the major version and add a .trans translator
//     from the previous snapshot.
//
// The imported program is only there because headless Ghidra needs one.
//@category AMD
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageDescription;
import ghidra.program.model.lang.LanguageService;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.OldLanguageFactory;

public class VerifyLanguages extends GhidraScript {

	private static final String PROCESSOR = "AMDuCode";

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		File dir = new File(args[0]);
		boolean update = args.length > 1 && args[1].equals("update");
		dir.mkdirs();

		LanguageService service = DefaultLanguageService.getLanguageService();
		List<String> problems = new ArrayList<>();
		Set<String> expected = new TreeSet<>();
		for (LanguageDescription description : service.getLanguageDescriptions(false)) {
			if (!description.getProcessor().toString().equals(PROCESSOR)) {
				continue;
			}
			String name = description.getVariant() + OldLanguageFactory.OLD_LANGUAGE_FILE_EXT;
			expected.add(name);
			String actual;
			try {
				Language language = service.getLanguage(description.getLanguageID());
				actual = describe(language);
			} catch (Exception e) {
				problems.add(description.getLanguageID() + " does not load: " + e.getMessage());
				continue;
			}
			File snapshot = new File(dir, name);
			if (update) {
				Files.writeString(snapshot.toPath(), actual, StandardCharsets.UTF_8);
			} else if (!snapshot.isFile()) {
				problems.add(name + ": no snapshot");
			} else {
				List<String> recorded = content(Files.readString(snapshot.toPath(), StandardCharsets.UTF_8));
				List<String> current = content(actual);
				if (!recorded.equals(current)) {
					problems.add(description.getLanguageID() + " (version " + description.getVersion() + "."
							+ description.getMinorVersion() + ") changed: " + firstDifference(recorded, current));
				}
			}
		}
		for (File f : dir.listFiles()) {
			if (f.getName().endsWith(OldLanguageFactory.OLD_LANGUAGE_FILE_EXT) && !expected.contains(f.getName())) {
				if (update) {
					f.delete();
				} else {
					problems.add(f.getName() + ": snapshot of a language that no longer exists");
				}
			}
		}
		if (expected.isEmpty()) {
			problems.add("no " + PROCESSOR + " language found (is the extension installed?)");
		}
		if (update) {
			println("@@LANGUAGES UPDATED " + expected.size() + " snapshots in " + dir);
		} else if (problems.isEmpty()) {
			println("@@LANGUAGES OK " + expected.size() + " languages match their snapshots");
		} else {
			println("@@LANGUAGES FAIL " + String.join(" | ", problems));
		}
	}

	private static String describe(Language language) throws Exception {
		File tmp = File.createTempFile("amducode", OldLanguageFactory.OLD_LANGUAGE_FILE_EXT);
		try {
			OldLanguageFactory.createOldLanguageFile(language, tmp);
			return Files.readString(tmp.toPath(), StandardCharsets.UTF_8).replace("\r\n", "\n");
		} finally {
			tmp.delete();
		}
	}

	private static List<String> content(String description) {
		return description.lines().map(String::strip).filter(line -> !line.isEmpty()).toList();
	}

	/** The first line that differs; only called when the two differ. */
	private static String firstDifference(List<String> recorded, List<String> current) {
		for (int i = 0;; i++) {
			String was = i < recorded.size() ? recorded.get(i) : "(end)";
			String now = i < current.size() ? current.get(i) : "(end)";
			if (!was.equals(now)) {
				return "line " + (i + 1) + " was [" + was + "], now [" + now + "]";
			}
		}
	}
}
