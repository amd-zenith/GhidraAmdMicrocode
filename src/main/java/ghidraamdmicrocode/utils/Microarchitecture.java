/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.utils;

/**
 * AMD CPU microarchitecture, which determines the microcode encoding. The display
 * name without spaces is the {@code AMDuCode} SLEIGH language variant
 * ({@code AMDuCode:LE:32:<variant>}); first-generation Zen is named "Zen 1" so
 * that its variant is {@code Zen1}.
 */
public enum Microarchitecture {

	K8("K8"),
	K10("K10"),
	BOBCAT("Bobcat"),
	BULLDOZER("Bulldozer"),
	PILEDRIVER("Piledriver"),
	STEAMROLLER("Steamroller"),
	EXCAVATOR("Excavator"),
	JAGUAR("Jaguar"),
	PUMA("Puma"),
	ZEN("Zen 1"),
	ZEN2("Zen 2"),
	ZEN3("Zen 3"),
	ZEN4("Zen 4"),
	ZEN5("Zen 5"),
	ZEN6("Zen 6"),
	UNKNOWN("Unknown");

	private final String displayName;

	Microarchitecture(String displayName) {
		this.displayName = displayName;
	}

	public String getDisplayName() {
		return displayName;
	}

	public String getLanguageVariant() {
		return displayName.replace(" ", "");
	}

	@Override
	public String toString() {
		return displayName;
	}
}
