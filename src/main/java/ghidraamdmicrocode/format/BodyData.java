/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode.format;

import ghidra.program.model.data.CategoryPath;

/** Body contents past the {@link BodyHeader}; the concrete model is picked by {@link BodyDataRegistry}. */
public abstract class BodyData {

	protected static final CategoryPath CATEGORY_PATH = new CategoryPath("/AMD");

	public abstract boolean isEncrypted();

	public abstract long getSize();
}
