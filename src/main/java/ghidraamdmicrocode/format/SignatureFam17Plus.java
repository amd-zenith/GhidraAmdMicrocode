/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;

/**
 * Zen signature block (offsets are from the start of the patch):
 *
 * <pre>
 * offset  32  signature[256]  RSA-2048 signature (PKCS#1 v1.5, e=0x10001)
 * offset 288  modulus[256]    RSA-2048 public key, embedded in the patch
 * offset 544  check[256]      Montgomery helper derived from the modulus
 * </pre>
 */
public final class SignatureFam17Plus extends Signature {

	public static final int SIG_SIZE = 256;

	public static final int MODULUS_SIZE = 256;

	public static final int CHECK_SIZE = 256;

	public static final int SIZE = SIG_SIZE + MODULUS_SIZE + CHECK_SIZE;

	public static final String DATA_TYPE_NAME = "signature_zen";

	private static final CategoryPath CATEGORY_PATH = new CategoryPath("/AMD");

	private final byte[] signature;
	private final byte[] modulus;
	private final byte[] check;

	private SignatureFam17Plus(byte[] signature, byte[] modulus, byte[] check) {
		this.signature = signature;
		this.modulus = modulus;
		this.check = check;
	}

	public static SignatureFam17Plus read(BinaryReader reader, long offset) throws IOException {
		byte[] signature = reader.readByteArray(offset, SIG_SIZE);
		byte[] modulus = reader.readByteArray(offset + SIG_SIZE, MODULUS_SIZE);
		byte[] check = reader.readByteArray(offset + SIG_SIZE + MODULUS_SIZE, CHECK_SIZE);
		return new SignatureFam17Plus(signature, modulus, check);
	}

	@Override
	public int getSize() {
		return SIZE;
	}

	/** Both the signature and the modulus must be non-zero, which rejects padding or an absent block. */
	@Override
	public boolean isValid() {
		return !isAllZero(signature) && !isAllZero(modulus);
	}

	private static boolean isAllZero(byte[] bytes) {
		for (byte b : bytes) {
			if (b != 0)
				return false;
		}
		return true;
	}

	public byte[] getSignature() {
		return signature;
	}

	public byte[] getModulus() {
		return modulus;
	}

	public byte[] getCheck() {
		return check;
	}

	@Override
	public DataType toDataType() {
		StructureDataType struct = new StructureDataType(CATEGORY_PATH, DATA_TYPE_NAME, 0);
		struct.add(new ArrayDataType(BYTE, SIG_SIZE, 1), "signature",
				"RSA-2048 signature (PKCS#1 v1.5, e=0x10001)");
		struct.add(new ArrayDataType(BYTE, MODULUS_SIZE, 1), "modulus", "RSA-2048 public key");
		struct.add(new ArrayDataType(BYTE, CHECK_SIZE, 1), "check", "Montgomery helper, derived from the modulus");
		return struct;
	}
}
