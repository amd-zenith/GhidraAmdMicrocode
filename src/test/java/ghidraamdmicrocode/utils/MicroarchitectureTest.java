/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.utils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.junit.Test;

public class MicroarchitectureTest {

	private static final Path LANGUAGES = Path.of("data", "languages");

	@Test
	public void theLanguageVariantIsTheDisplayNameWithoutSpaces() {
		assertEquals("Zen 1", Microarchitecture.ZEN.getDisplayName());
		assertEquals("Zen1", Microarchitecture.ZEN.getLanguageVariant());
		assertEquals("Bulldozer", Microarchitecture.BULLDOZER.getLanguageVariant());
	}

	@Test
	public void everyMicroarchitectureHasALanguage() throws Exception {
		for (Microarchitecture m : Microarchitecture.values()) {
			Path slaspec = LANGUAGES.resolve("AMDuCode_" + m.getLanguageVariant() + ".slaspec");
			assertTrue(m.name() + ": missing " + slaspec, Files.isRegularFile(slaspec));
		}
	}

	@Test
	public void theLanguageDefinitionsAreExactlyTheMicroarchitectures() throws Exception {
		String ldefs = Files.readString(LANGUAGES.resolve("AMDuCode.ldefs"), StandardCharsets.UTF_8);
		Set<String> declared = new TreeSet<>();
		Matcher id = Pattern.compile("id=\"AMDuCode:LE:32:([^\"]+)\"").matcher(ldefs);
		while (id.find()) {
			declared.add(id.group(1));
		}
		Set<String> variants = Arrays.stream(Microarchitecture.values())
				.map(Microarchitecture::getLanguageVariant)
				.collect(Collectors.toCollection(TreeSet::new));
		assertEquals(variants, declared);
	}
}
