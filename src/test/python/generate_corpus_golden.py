#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>

"""Writes the CorpusParityTest fixture. Usage: generate_corpus_golden.py <patch dir> <output .tsv>"""

import hashlib
import sys
import warnings
from pathlib import Path

from amd_ucode_patch.structures.body_data_encrypted import EncryptedBodyData
from amd_ucode_patch.structures.body_data_fam0fto12 import BodyDataFam0fto12
from amd_ucode_patch.structures.body_data_fam14to15 import BodyDataFam14to15
from amd_ucode_patch.structures.body_data_fam17plus import BodyDataFam17Plus
from amd_ucode_patch.structures.body_data_plaintext import PlaintextBodyData
from amd_ucode_patch.structures.body_header_fam1a import BodyHeaderFam1a
from amd_ucode_patch.structures.header_data_default import HeaderDataDefault
from amd_ucode_patch.structures.header_data_fam0fto12 import HeaderDataFam0fto12
from amd_ucode_patch.structures.header_data_fam14to15 import HeaderDataFam14to15
from amd_ucode_patch.structures.header_data_fam19to1a import HeaderDataFam19to1a
from amd_ucode_patch.structures.patch import Patch
from amd_ucode_patch.structures.signature_fam16 import SignatureFam16
from amd_ucode_patch.structures.signature_fam17plus import SignatureFam17Plus

HEADER_DATA_KINDS = {
    HeaderDataFam0fto12: "fam0fto12",
    HeaderDataFam14to15: "fam14to15",
    HeaderDataFam19to1a: "fam19to1a",
    HeaderDataDefault: "default",
}
SIGNATURE_KINDS = {SignatureFam16: "fam16", SignatureFam17Plus: "fam17plus"}
BODY_DATA_KINDS = {
    BodyDataFam0fto12: "fam0fto12",
    BodyDataFam14to15: "fam14to15",
    BodyDataFam17Plus: "fam17plus",
    EncryptedBodyData: "encrypted",
    PlaintextBodyData: "plaintext",
}


def cpu(c):
    return f"{c.ucode_signature:04x}/{c.family:02x}:{c.model:02x}:{c.stepping:x}"


def match_registers(r):
    values = ",".join(f"{v:08x}" for v in r.values)
    used = "/".join(f"{a:04x}" for a in r.used)
    return [f"mr={r.count}:{values}", f"used={used}", f"slots={len(r.addresses)}"]


def fields(raw):
    patch = Patch.from_bytes(raw)
    h = patch.header
    pl = h.patch_level
    d = h.data
    out = [
        f"date={h.date}",
        f"pl={pl}",
        f"fam={pl.family:02x}",
        f"extfam={pl.extended_family:02x}",
        f"anom={int(pl.is_anomalous)}",
        f"plcpuid={cpu(pl.cpuid) if pl.cpuid else 'none'}",
        f"loader={h.loader_id}",
        f"hd={HEADER_DATA_KINDS[type(d)]}",
        f"cpuid={cpu(d.cpuid)}",
        f"henc={'none' if d.is_encrypted is None else int(d.is_encrypted)}",
    ]
    if isinstance(d, HeaderDataFam0fto12):
        out += [f"triads={d.op_triad_count}", f"init={d.init_flag}",
                f"cksum={d.op_triad_checksum:08x}", f"nbdev={d.nb_dev_id:08x}"]
    elif isinstance(d, HeaderDataFam14to15):
        out.append(f"eqid={d.equivalence_id:04x}")
    elif isinstance(d, HeaderDataFam19to1a):
        required = d.required_patch_level.value if d.required_patch_level else 0
        out += [f"units={d.patch_size_units or 0}", f"req={required:08x}"]
    out += [f"u0={d.unknown0.hex()}", f"u1={d.unknown1.hex()}"]
    sig = h.signature
    out += [f"sig={SIGNATURE_KINDS[type(sig)] if sig else 'none'}", f"hsize={h.size}"]

    body = patch.body
    bh = body.body_header
    if bh is None:
        out.append("bh=none")
    else:
        # Offset 2-3 is the loader-id copy on 0x1a and two unknown bytes elsewhere;
        # compare it as one u16 either way.
        off2_3 = int(bh.loader_id) if isinstance(bh, BodyHeaderFam1a) else bh.unknown1 | (bh.unknown2 << 8)
        out.append(f"bh={bh.init_flag:02x},{bh.encrypted:02x},{off2_3:04x},{bh.patch_level}")
    bd = body.body_data
    out += [f"bd={BODY_DATA_KINDS[type(bd)]}", f"benc={int(bd.is_encrypted)}",
            f"bsize={len(body.to_bytes())}", f"bdsize={len(bd.to_bytes())}"]
    if isinstance(bd, BodyDataFam0fto12):
        try:
            checksum = f"{bd.op_triad_checksum:08x}"
        except ValueError:
            checksum = "none"
        # Decoded triads, little-endian: the bytes the loader writes into patch RAM.
        decoded = b"".join(g.to_bytes() for g in bd.op_groups)
        out += match_registers(bd.match_registers) + [
            f"groups={bd.op_triad_count}", f"gsize={len(bd.op_triads)}",
            f"whole={int(bd.holds_whole_triads)}", f"gcksum={checksum}",
            f"decoded={hashlib.sha256(decoded).hexdigest()[:16]}"]
    elif isinstance(bd, BodyDataFam17Plus):
        out += match_registers(bd.match_registers) + [
            f"groups={bd.op_quad_count}", f"gsize={len(bd.op_quads)}",
            f"whole={int(bd.holds_whole_quads)}", f"pad={len(bd.op_quad_padding)}"]
    elif isinstance(bd, BodyDataFam14to15):
        out += [f"fpl={bd.patch_level}", f"fu1={len(bd.unknown1)}"]
    if pl.family in (0x14, 0x15):
        # The frame cross-check reads the body bytes whatever the encrypted flag says.
        bd_bytes = body.to_bytes()[8 if bh is not None else 0:]
        out.append(f"frame={int(BodyDataFam14to15.frame_is_readable(bd_bytes, pl))}")
    return " ".join(out)


def main(corpus, output):
    warnings.simplefilter("ignore")  # the known-anomalous patch levels warn
    lines = []
    for path in sorted(Path(corpus).glob("*.bin")):
        lines.append(f"{path.name}\t{fields(path.read_bytes())}\n")
    Path(output).write_text("".join(lines), encoding="utf-8", newline="\n")
    print(f"wrote {len(lines)} patches to {output}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
