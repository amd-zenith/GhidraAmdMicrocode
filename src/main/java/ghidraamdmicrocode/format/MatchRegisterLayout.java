/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

public final class MatchRegisterLayout {

	/** One address in the low half of the register (families 0x0f-0x12); a free slot reads {@link MatchRegisters#UNUSED_ADDRESS}. */
	public static final MatchRegisterLayout SINGLE_ADDRESS = new MatchRegisterLayout(1, 16, false);

	/** Zen: two 13-bit addresses, each followed by its in-use flag, with four unused bits at the top. */
	public static final MatchRegisterLayout PACKED_ADDRESS_PAIR = new MatchRegisterLayout(2, 13, true);

	private final int addressesPerRegister;
	private final int addressBits;
	private final boolean inUseFlag;

	private MatchRegisterLayout(int addressesPerRegister, int addressBits, boolean inUseFlag) {
		this.addressesPerRegister = addressesPerRegister;
		this.addressBits = addressBits;
		this.inUseFlag = inUseFlag;
	}

	public int getAddressesPerRegister() {
		return addressesPerRegister;
	}

	public int getAddressBits() {
		return addressBits;
	}

	/** The flag sits in the bit just above its address. Without one, a free slot reads {@link MatchRegisters#UNUSED_ADDRESS}. */
	public boolean hasInUseFlag() {
		return inUseFlag;
	}

	/** Bits per address, including its in-use flag if any. */
	public int getStride() {
		return addressBits + (inUseFlag ? 1 : 0);
	}

	public int getAddressMask() {
		return (1 << addressBits) - 1;
	}
}
