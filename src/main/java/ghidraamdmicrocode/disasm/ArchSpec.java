/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.disasm;

import ghidraamdmicrocode.utils.Microarchitecture;

/**
 * The microcode address-space geometry of an architecture: the micro-op group
 * layout, where the patch RAM sits and how far the space reaches, and what the
 * match registers do. Two body geometries are modeled:
 * <ul>
 * <li>The pre-Zen <em>triad</em> (families {@code 0x0f}-{@code 0x12}, K8/K10):
 * match registers that each name a ROM address, followed by triads of three
 * 64-bit micro-ops and one 32-bit sequence word (28 bytes). The patch triads are
 * placed at micro-address {@link #PREZEN_PATCH_RAM_BASE}, with the read-only ROM
 * modeled below them: ROM and patch RAM share one address space.</li>
 * <li>The Zen <em>quad</em> (families {@code 0x17}, {@code 0x19} and {@code 0x1a},
 * Zen 1-6): match registers that each pack two 13-bit entries, followed by quads
 * of four 64-bit micro-ops and one 32-bit sequence word (36 bytes).</li>
 * </ul>
 */
public final class ArchSpec {

	public enum MatchFormat {
		/** Zen: each 32-bit word packs two 13-bit match entries naming hooked addresses. */
		ZEN_PAIRS,
		/** Pre-Zen: each 32-bit word redirects one ROM address to its patch-RAM handler. */
		PREZEN_ADDR
	}

	/** Sentinel package count meaning "as many packages as the body holds". */
	public static final int PACKAGE_COUNT_ALL = Integer.MAX_VALUE;

	/**
	 * Micro-address (triad index) at which the pre-Zen patch RAM begins, i.e. the
	 * size of the modeled microcode ROM in triads. The true ROM size varies between
	 * parts and microcode versions and cannot be derived from a patch alone, so this
	 * is a shared K8/K10 default.
	 */
	public static final int PREZEN_PATCH_RAM_BASE = 0xc00;

	private static final int INSTRUCTION_SIZE_BYTES = 8;

	private static final int SEQUENCE_WORD_SIZE_BYTES = 4;

	/** Pre-Zen triads: as many as the body holds, stored obfuscated; 12-bit branch targets. */
	public static final ArchSpec TRIAD =
		new ArchSpec(PREZEN_PATCH_RAM_BASE, PACKAGE_COUNT_ALL, 3, MatchFormat.PREZEN_ADDR, true, 0x1000);

	public static final ArchSpec ZEN = zen(0x1fc0, 64);

	public static final ArchSpec ZEN3 = zen(0x1f80, 128);

	/**
	 * 369 quads, after the body's 62 match registers. They top-align at
	 * {@code 0x2000}, so the base is {@code 0x1e8f}; the body carries 28 trailing
	 * zero bytes after them that the loader drops.
	 */
	public static final ArchSpec ZEN5 = zen(0x1e8f, 369);

	private final int packageStartAddress;
	private final int packageCount;
	private final int instructionsPerPackage;
	private final MatchFormat matchFormat;
	private final boolean obfuscated;
	private final int addressablePackages;

	private ArchSpec(int packageStartAddress, int packageCount, int instructionsPerPackage, MatchFormat matchFormat,
			boolean obfuscated, int addressablePackages) {
		this.packageStartAddress = packageStartAddress;
		this.packageCount = packageCount;
		this.instructionsPerPackage = instructionsPerPackage;
		this.matchFormat = matchFormat;
		this.obfuscated = obfuscated;
		this.addressablePackages = addressablePackages;
	}

	/**
	 * The patch RAM sits at the top of the 13-bit ({@code 0x2000}-package)
	 * micro-address space, so its base is {@code 0x2000 - packageCount}.
	 */
	private static ArchSpec zen(int packageStartAddress, int packageCount) {
		return new ArchSpec(packageStartAddress, packageCount, 4, MatchFormat.ZEN_PAIRS, false, 0x2000);
	}

	/**
	 * Returns {@code null} when the micro-instruction encoding is not modeled (Bobcat
	 * {@code 0x14}, Bulldozer {@code 0x15}, Jaguar {@code 0x16}).
	 */
	public static ArchSpec forMicroarchitecture(Microarchitecture microarch) {
		switch (microarch) {
			case K8:
			case K10:
				return TRIAD;
			case ZEN:
			case ZEN2:
				return ZEN;
			case ZEN3:
			case ZEN4:
				return ZEN3;
			case ZEN5:
			case ZEN6:
				return ZEN5;
			default:
				return null;
		}
	}

	/** The patch-RAM base; the microcode ROM occupies the micro-addresses below it. */
	public int getPackageStartAddress() {
		return packageStartAddress;
	}

	public int getPackageCount() {
		return packageCount;
	}

	public int getInstructionsPerPackage() {
		return instructionsPerPackage;
	}

	public int getInstructionSizeBytes() {
		return INSTRUCTION_SIZE_BYTES;
	}

	public int getSequenceWordSizeBytes() {
		return SEQUENCE_WORD_SIZE_BYTES;
	}

	public int getPackageSizeBytes() {
		return instructionsPerPackage * INSTRUCTION_SIZE_BYTES + SEQUENCE_WORD_SIZE_BYTES;
	}

	/** Size of the whole microcode address space, in packages: the range a branch target can name. */
	public int getAddressablePackages() {
		return addressablePackages;
	}

	public MatchFormat getMatchFormat() {
		return matchFormat;
	}

	public boolean isObfuscated() {
		return obfuscated;
	}
}
