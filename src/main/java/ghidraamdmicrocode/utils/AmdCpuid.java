/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.utils;

import java.util.Map;

/**
 * AMD processor identity (family, model, stepping), convertible between the
 * {@code CPUID} leaf 1 {@code EAX} signature and the packed {@code cpuid} field
 * of a microcode patch header. Immutable.
 */
public final class AmdCpuid {

	private static final int BASE_FAMILY = 0xF;

	public static final String UNKNOWN_FAMILY_NAME = "Unknown";

	private static final Map<Integer, String> FAMILY_NAMES = Map.ofEntries(Map.entry(0x0F, "K8"),
			Map.entry(0x10, "K10"), Map.entry(0x11, "Turion"), Map.entry(0x12, "Fusion"), Map.entry(0x14, "Bobcat"),
			Map.entry(0x15, "Bulldozer"), Map.entry(0x16, "Jaguar/Puma"), Map.entry(0x17, "Zen/Zen+/Zen2"),
			Map.entry(0x19, "Zen3/Zen3+/Zen4"), Map.entry(0x1A, "Zen5/Zen6"));

	/** Inclusive model range; a single family can span several microarchitectures. */
	private static final class ModelRange {
		private final int modelLo;
		private final int modelHi;
		private final Microarchitecture microarch;

		private ModelRange(int modelLo, int modelHi, Microarchitecture microarch) {
			this.modelLo = modelLo;
			this.modelHi = modelHi;
			this.microarch = microarch;
		}

		private boolean contains(int model) {
			return modelLo <= model && model <= modelHi;
		}
	}

	/**
	 * Zen+ is folded into Zen, and the area-optimised "c" cores (Zen 4c, Zen 5c)
	 * into their base generation. Family {@code 0x11} (Griffin) uses K8 cores and
	 * family {@code 0x12} (Llano) uses K10 cores.
	 */
	private static final Map<Integer, ModelRange[]> MICROARCH_RANGES = Map
			.ofEntries(Map.entry(0x0F, new ModelRange[] { new ModelRange(0x00, 0xFF, Microarchitecture.K8) }),
					Map.entry(0x10, new ModelRange[] { new ModelRange(0x00, 0xFF, Microarchitecture.K10) }),
					Map.entry(0x11, new ModelRange[] { new ModelRange(0x00, 0xFF, Microarchitecture.K8) }), // Griffin (K8-based cores)
					Map.entry(0x12, new ModelRange[] { new ModelRange(0x00, 0xFF, Microarchitecture.K10) }), // Llano (K10 "Husky" cores)
					Map.entry(0x14, new ModelRange[] { new ModelRange(0x00, 0xFF, Microarchitecture.BOBCAT) }),
					Map.entry(0x15, new ModelRange[] {
							new ModelRange(0x00, 0x01, Microarchitecture.BULLDOZER),
							new ModelRange(0x02, 0x02, Microarchitecture.PILEDRIVER),
							new ModelRange(0x10, 0x1F, Microarchitecture.PILEDRIVER),
							new ModelRange(0x30, 0x3F, Microarchitecture.STEAMROLLER),
							new ModelRange(0x60, 0x7F, Microarchitecture.EXCAVATOR) }),
					Map.entry(0x16, new ModelRange[] {
							new ModelRange(0x00, 0x0F, Microarchitecture.JAGUAR),
							new ModelRange(0x30, 0x3F, Microarchitecture.PUMA) }),
					Map.entry(0x17, new ModelRange[] {
							new ModelRange(0x00, 0x2F, Microarchitecture.ZEN),
							new ModelRange(0x50, 0x5F, Microarchitecture.ZEN),
							new ModelRange(0x30, 0x4F, Microarchitecture.ZEN2),
							new ModelRange(0x60, 0x7F, Microarchitecture.ZEN2),
							new ModelRange(0x90, 0x91, Microarchitecture.ZEN2),
							new ModelRange(0xA0, 0xAF, Microarchitecture.ZEN2),
							// Catch-all for the remaining models (e.g. 0x80-0x8F): the whole family
							// shares the Zen1/Zen2 microcode ISA.
							new ModelRange(0x00, 0xFF, Microarchitecture.ZEN2) }),
					Map.entry(0x19, new ModelRange[] {
							new ModelRange(0x00, 0x0F, Microarchitecture.ZEN3),
							new ModelRange(0x20, 0x5F, Microarchitecture.ZEN3),
							new ModelRange(0x10, 0x1F, Microarchitecture.ZEN4),
							new ModelRange(0x60, 0xAF, Microarchitecture.ZEN4) }),
					Map.entry(0x1A, new ModelRange[] {
							new ModelRange(0x00, 0x2F, Microarchitecture.ZEN5),
							new ModelRange(0x40, 0x4F, Microarchitecture.ZEN5),
							new ModelRange(0x60, 0x7F, Microarchitecture.ZEN5),
							new ModelRange(0x50, 0x5F, Microarchitecture.ZEN6),
							new ModelRange(0x80, 0xAF, Microarchitecture.ZEN6),
							new ModelRange(0xC0, 0xEF, Microarchitecture.ZEN6) }));

	private static final Map<Integer, String> CODENAMES = Map.ofEntries(
			Map.entry(codenameKey(0x10, 0x02), "Barcelona/Agena"), Map.entry(codenameKey(0x10, 0x04), "Shanghai"),
			Map.entry(codenameKey(0x10, 0x08), "Istanbul/Lisbon"), Map.entry(codenameKey(0x10, 0x0A), "Thuban/Zosma"),
			Map.entry(codenameKey(0x11, 0x03), "Griffin"),
			Map.entry(codenameKey(0x12, 0x00), "Llano"), Map.entry(codenameKey(0x12, 0x01), "Llano"),
			Map.entry(codenameKey(0x14, 0x00), "Ontario/Zacate"), Map.entry(codenameKey(0x14, 0x01), "Ontario/Zacate"),
			Map.entry(codenameKey(0x14, 0x02), "Ontario/Zacate"),
			Map.entry(codenameKey(0x15, 0x00), "Zambezi"), // Bulldozer (0x00-0x0F, except 0x02)
			Map.entry(codenameKey(0x15, 0x01), "Zambezi"), Map.entry(codenameKey(0x15, 0x02), "Vishera"), // Piledriver
			Map.entry(codenameKey(0x15, 0x10), "Trinity"), // Piledriver (0x10-0x1F)
			Map.entry(codenameKey(0x15, 0x30), "Kaveri"), // Steamroller (0x30-0x3F)
			Map.entry(codenameKey(0x15, 0x60), "Carrizo"), // Excavator (0x60-0x6F)
			Map.entry(codenameKey(0x15, 0x70), "Stoney Ridge"), // Excavator (0x70-0x7F)
			Map.entry(codenameKey(0x16, 0x00), "Kabini/Temash"), // Jaguar (0x00-0x0F)
			Map.entry(codenameKey(0x16, 0x30), "Beema/Mullins"), // Puma (0x30-0x3F)
			Map.entry(codenameKey(0x17, 0x00), "Naples/Summit Ridge"), // Zeppelin (0x0X)
			Map.entry(codenameKey(0x17, 0x01), "Naples/Summit Ridge"),
			Map.entry(codenameKey(0x17, 0x08), "Pinnacle Ridge"), Map.entry(codenameKey(0x17, 0x11), "Raven Ridge"),
			Map.entry(codenameKey(0x17, 0x18), "Picasso"), Map.entry(codenameKey(0x17, 0x20), "Dali"),
			Map.entry(codenameKey(0x17, 0x30), "Rome/Castle Peak"), // 0x30-0x3F
			Map.entry(codenameKey(0x17, 0x31), "Rome/Castle Peak"), Map.entry(codenameKey(0x17, 0x60), "Renoir"), // 0x60-0x67
			Map.entry(codenameKey(0x17, 0x68), "Lucienne"), // 0x68-0x6F
			Map.entry(codenameKey(0x17, 0x70), "Matisse"), // 0x70-0x7F
			Map.entry(codenameKey(0x17, 0x71), "Matisse"), Map.entry(codenameKey(0x17, 0x90), "Van Gogh"), // 0x90-0x97
			Map.entry(codenameKey(0x17, 0x91), "Van Gogh"), Map.entry(codenameKey(0x17, 0xA0), "Mendocino"), // 0xA0-0xAF
			Map.entry(codenameKey(0x19, 0x00), "Milan"), // 0x00-0x0F (Chagall at 0x08)
			Map.entry(codenameKey(0x19, 0x01), "Milan"), Map.entry(codenameKey(0x19, 0x08), "Chagall"),
			Map.entry(codenameKey(0x19, 0x10), "Genoa"), // 0x10-0x1F (Storm Peak at 0x18)
			Map.entry(codenameKey(0x19, 0x11), "Genoa"), Map.entry(codenameKey(0x19, 0x18), "Storm Peak"),
			Map.entry(codenameKey(0x19, 0x20), "Vermeer"), // 0x20-0x2F
			Map.entry(codenameKey(0x19, 0x21), "Vermeer"), Map.entry(codenameKey(0x19, 0x40), "Rembrandt"), // 0x40-0x4F
			Map.entry(codenameKey(0x19, 0x44), "Rembrandt"), Map.entry(codenameKey(0x19, 0x50), "Cezanne/Barcelo"), // 0x50-0x5F
			Map.entry(codenameKey(0x19, 0x60), "Raphael"), // 0x60-0x6F
			Map.entry(codenameKey(0x19, 0x61), "Raphael"),
			Map.entry(codenameKey(0x19, 0x70), "Phoenix"), // 0x70-0x77 (Hawk Point refresh)
			Map.entry(codenameKey(0x19, 0x74), "Phoenix"), Map.entry(codenameKey(0x19, 0x75), "Phoenix"),
			Map.entry(codenameKey(0x19, 0x78), "Phoenix 2"), // 0x78-0x7F
			Map.entry(codenameKey(0x19, 0x7C), "Phoenix 2"),
			Map.entry(codenameKey(0x19, 0xA0), "Bergamo/Siena"), // 0xA0-0xAF (Zen4c)
			Map.entry(codenameKey(0x1A, 0x00), "Turin"), // 0x00-0x02
			Map.entry(codenameKey(0x1A, 0x01), "Turin"), Map.entry(codenameKey(0x1A, 0x02), "Turin"),
			Map.entry(codenameKey(0x1A, 0x08), "Shimada Peak"), // 0x08-0x0F (Zen5 Threadripper)
			Map.entry(codenameKey(0x1A, 0x10), "Turin Dense"), // 0x10-0x1F (Zen5c)
			Map.entry(codenameKey(0x1A, 0x11), "Turin Dense"), Map.entry(codenameKey(0x1A, 0x24), "Strix Point"), // 0x20-0x2F
			Map.entry(codenameKey(0x1A, 0x44), "Granite Ridge"), // 0x44-0x4F
			Map.entry(codenameKey(0x1A, 0x60), "Krackan Point"), // 0x60-0x67
			Map.entry(codenameKey(0x1A, 0x68), "Krackan Point 2"), // 0x68-0x6F
			Map.entry(codenameKey(0x1A, 0x70), "Strix Halo")); // 0x70-0x7F

	private final int family;
	private final int model;
	private final int stepping;

	private AmdCpuid(int family, int model, int stepping) {
		this.family = family;
		this.model = model;
		this.stepping = stepping;
	}

	/**
	 * Layout (low to high): {@code stepping:4 model:4 extmodel:4 extfam:4 pad:16}.
	 * The base family is implicitly {@code 0xF}, so only the extended family is
	 * stored.
	 */
	public static AmdCpuid fromUcodeSignature(int value) {
		int stepping = value & 0xF;
		int modelBase = (value >> 4) & 0xF;
		int modelExt = (value >> 8) & 0xF;
		int familyExt = (value >> 12) & 0xF;
		return new AmdCpuid(BASE_FAMILY + familyExt, (modelExt << 4) | modelBase, stepping);
	}

	/**
	 * Layout (low to high):
	 * {@code stepping:4 model:4 family:4 type:2 _:2 extmodel:4 extfam:8}. The
	 * {@code type} field is ignored.
	 */
	public static AmdCpuid fromCpuidSignature(int value) {
		int stepping = value & 0xF;
		int modelBase = (value >> 4) & 0xF;
		int familyBase = (value >> 8) & 0xF;
		int modelExt = (value >> 16) & 0xF;
		int familyExt = (value >> 20) & 0xFF;
		return new AmdCpuid(familyBase + familyExt, (modelExt << 4) | modelBase, stepping);
	}

	public static AmdCpuid fromFms(int family, int model, int stepping) {
		return new AmdCpuid(family, model, stepping);
	}

	public int getFamily() {
		return family;
	}

	public int getModel() {
		return model;
	}

	public int getStepping() {
		return stepping;
	}

	public int getFamilyBase() {
		return Math.min(family, BASE_FAMILY);
	}

	public int getFamilyExt() {
		return Math.max(family - BASE_FAMILY, 0);
	}

	public int getModelBase() {
		return model & 0xF;
	}

	public int getModelExt() {
		return (model >> 4) & 0xF;
	}

	public String familyName() {
		return lookupFamilyName(family);
	}

	public Microarchitecture microarchitecture() {
		return lookupMicroarchitecture(family, model);
	}

	public String codename() {
		return lookupCodename(family, model);
	}

	public static String lookupFamilyName(int family) {
		return FAMILY_NAMES.getOrDefault(family, UNKNOWN_FAMILY_NAME);
	}

	public static boolean isKnownFamily(int family) {
		return FAMILY_NAMES.containsKey(family);
	}

	public boolean isKnownFamily() {
		return isKnownFamily(family);
	}

	public static Microarchitecture lookupMicroarchitecture(int family, int model) {
		for (ModelRange range : MICROARCH_RANGES.getOrDefault(family, new ModelRange[0])) {
			if (range.contains(model)) {
				return range.microarch;
			}
		}
		return Microarchitecture.UNKNOWN;
	}

	public static String lookupCodename(int family, int model) {
		return CODENAMES.getOrDefault(codenameKey(family, model), UNKNOWN_FAMILY_NAME);
	}

	private static int codenameKey(int family, int model) {
		return (family << 8) | (model & 0xFF);
	}

	public int ucodeSignature() {
		return (stepping & 0xF) | ((getModelBase() & 0xF) << 4) | ((getModelExt() & 0xF) << 8)
				| ((getFamilyExt() & 0xF) << 12);
	}

	/** The {@code type} field is left zero. */
	public int cpuidSignature() {
		return (stepping & 0xF) | ((getModelBase() & 0xF) << 4) | ((getFamilyBase() & 0xF) << 8)
				| ((getModelExt() & 0xF) << 16) | ((getFamilyExt() & 0xFF) << 20);
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj) {
			return true;
		}
		if (!(obj instanceof AmdCpuid)) {
			return false;
		}
		AmdCpuid other = (AmdCpuid) obj;
		return family == other.family && model == other.model && stepping == other.stepping;
	}

	@Override
	public int hashCode() {
		int result = family;
		result = 31 * result + model;
		result = 31 * result + stepping;
		return result;
	}

	public String fms() {
		return String.format("Family 0x%02X, Model 0x%02X, Stepping %d", family, model, stepping);
	}

	public String description() {
		Microarchitecture microarch = microarchitecture();
		String head = microarch == Microarchitecture.UNKNOWN ? familyName() : microarch.getDisplayName();
		String codename = codename();
		if (UNKNOWN_FAMILY_NAME.equals(codename)) {
			return head;
		}
		return head + ", " + codename;
	}

	@Override
	public String toString() {
		return String.format("%s (%s)", fms(), description());
	}
}
