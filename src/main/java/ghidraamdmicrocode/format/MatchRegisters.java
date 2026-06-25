/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.util.bin.BinaryReader;

/** The 32-bit registers naming the ROM addresses a patch takes over, packed per {@link MatchRegisterLayout}. */
public final class MatchRegisters {

	public static final int REGISTER_SIZE = 4;

	/** Address read by a free slot on layouts that have no in-use flag. */
	public static final int UNUSED_ADDRESS = 0xFFFF;

	public record Slot(int address, boolean inUse) {
	}

	private final long[] values;
	private final MatchRegisterLayout layout;

	private MatchRegisters(long[] values, MatchRegisterLayout layout) {
		this.values = values;
		this.layout = layout;
	}

	/** 0 if the family opens its body with none. */
	public static int countForFamily(int family) {
		switch (family) {
		case 0x0F:
		case 0x10:
		case 0x11:
		case 0x12:
			return 8;
		case 0x17:
			return 22;
		case 0x19:
			return 38;
		case 0x1A:
			return 62;
		default:
			return 0;
		}
	}

	public static MatchRegisterLayout layoutForFamily(int family) {
		switch (family) {
		case 0x0F:
		case 0x10:
		case 0x11:
		case 0x12:
			return MatchRegisterLayout.SINGLE_ADDRESS;
		case 0x17:
		case 0x19:
		case 0x1A:
			return MatchRegisterLayout.PACKED_ADDRESS_PAIR;
		default:
			return null;
		}
	}

	/** Returns {@code null} when the family's body does not begin with match registers. */
	public static MatchRegisters forFamily(BinaryReader reader, long offset, long length, int family)
			throws IOException {
		int count = countForFamily(family);
		if (count <= 0) {
			return null;
		}
		return read(reader, offset, length, count, layoutForFamily(family));
	}

	public static MatchRegisters read(BinaryReader reader, long offset, long length, int count,
			MatchRegisterLayout layout) throws IOException {
		long needed = (long) count * REGISTER_SIZE;
		if (length < needed) {
			throw new IOException(String.format("not enough bytes for %d match registers: got %d, need %d", count,
					length, needed));
		}
		long[] values = new long[count];
		for (int i = 0; i < count; i++) {
			values[i] = reader.readUnsignedInt(offset + (long) i * REGISTER_SIZE);
		}
		return new MatchRegisters(values, layout);
	}

	public int getCount() {
		return values.length;
	}

	public int getSize() {
		return values.length * REGISTER_SIZE;
	}

	public long getValue(int index) {
		return values[index];
	}

	public MatchRegisterLayout getLayout() {
		return layout;
	}

	public List<Slot> slots(int index) {
		long value = values[index];
		List<Slot> slots = new ArrayList<>(layout.getAddressesPerRegister());
		for (int s = 0; s < layout.getAddressesPerRegister(); s++) {
			int shift = s * layout.getStride();
			int address = (int) ((value >>> shift) & layout.getAddressMask());
			boolean inUse;
			if (layout.hasInUseFlag()) {
				inUse = ((value >>> (shift + layout.getAddressBits())) & 1) != 0;
			} else {
				inUse = address != UNUSED_ADDRESS;
			}
			slots.add(new Slot(address, inUse));
		}
		return slots;
	}

	/** Includes free slots. */
	public List<Integer> getAddresses() {
		List<Integer> addresses = new ArrayList<>();
		for (int i = 0; i < values.length; i++) {
			for (Slot slot : slots(i)) {
				addresses.add(slot.address());
			}
		}
		return addresses;
	}

	public List<Integer> getUsed() {
		List<Integer> used = new ArrayList<>();
		for (int i = 0; i < values.length; i++) {
			for (Slot slot : slots(i)) {
				if (slot.inUse()) {
					used.add(slot.address());
				}
			}
		}
		return used;
	}
}
