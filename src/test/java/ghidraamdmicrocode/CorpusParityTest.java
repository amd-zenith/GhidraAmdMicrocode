/*
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  SPDX-FileCopyrightText: Antonio Vázquez Blanco <antoniovazquezblanco@gmail.com>
 */
package ghidraamdmicrocode;

import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.Assume;
import org.junit.Test;

import ghidra.app.util.bin.BinaryReader;
import ghidraamdmicrocode.disasm.PreZenTriadCodec;
import ghidraamdmicrocode.format.Body;
import ghidraamdmicrocode.format.BodyData;
import ghidraamdmicrocode.format.BodyDataEncrypted;
import ghidraamdmicrocode.format.BodyDataFam0fto12;
import ghidraamdmicrocode.format.BodyDataFam14to15;
import ghidraamdmicrocode.format.BodyDataFam17Plus;
import ghidraamdmicrocode.format.BodyDataPlaintext;
import ghidraamdmicrocode.format.BodyHeader;
import ghidraamdmicrocode.format.BodyHeaderFam16to19;
import ghidraamdmicrocode.format.BodyHeaderFam1a;
import ghidraamdmicrocode.format.HeaderData;
import ghidraamdmicrocode.format.HeaderDataDefault;
import ghidraamdmicrocode.format.HeaderDataFam0fto12;
import ghidraamdmicrocode.format.HeaderDataFam14to15;
import ghidraamdmicrocode.format.HeaderDataFam19to1a;
import ghidraamdmicrocode.format.MatchRegisters;
import ghidraamdmicrocode.format.PatchHeader;
import ghidraamdmicrocode.format.PatchLevel;
import ghidraamdmicrocode.format.Signature;
import ghidraamdmicrocode.format.SignatureFam16;
import ghidraamdmicrocode.format.SignatureFam17Plus;
import ghidraamdmicrocode.utils.AmdCpuid;

/** Reads the patch corpus from {@code $AMD_UCODE_CORPUS}; the test is skipped when it is not found. */
public class CorpusParityTest {

	private static final String GOLDEN = "/ghidraamdmicrocode/corpus_golden.tsv";

	private static final int HEADER_DATA_OFFSET = 10;
	private static final int CPUID_END = 26;
	private static final int CORE_END = 32;

	static Path corpusDir() {
		String env = System.getenv("AMD_UCODE_CORPUS");
		return env != null && !env.isEmpty() ? Paths.get(env) : Paths.get("..", "amd-ucode-collection", "patches");
	}

	@Test
	public void matchesTheReferenceParserOnEveryCorpusPatch() throws Exception {
		Path corpus = corpusDir();
		Assume.assumeTrue("patch corpus not found at " + corpus.toAbsolutePath(), Files.isDirectory(corpus));

		Map<String, String> golden = readGolden();
		List<String> mismatches = new ArrayList<>();
		int compared = 0;
		for (Map.Entry<String, String> entry : golden.entrySet()) {
			Path file = corpus.resolve(entry.getKey());
			if (!Files.isRegularFile(file)) {
				continue;
			}
			compared++;
			String actual;
			try {
				actual = fields(Files.readAllBytes(file));
			} catch (Exception e) {
				mismatches.add(entry.getKey() + ": " + e);
				continue;
			}
			String diff = diff(entry.getValue(), actual);
			if (diff != null) {
				mismatches.add(entry.getKey() + ": " + diff);
			}
		}
		assertTrue("no golden patch found in " + corpus.toAbsolutePath(), compared > 0);
		if (!mismatches.isEmpty()) {
			fail(mismatches.size() + " of " + compared + " patches differ from the reference parser:\n  "
					+ mismatches.stream().limit(20).collect(Collectors.joining("\n  ")));
		}
	}

	private static Map<String, String> readGolden() throws IOException {
		Map<String, String> golden = new LinkedHashMap<>();
		try (InputStream in = CorpusParityTest.class.getResourceAsStream(GOLDEN)) {
			if (in == null) {
				throw new IOException("missing test resource " + GOLDEN);
			}
			for (String line : new String(in.readAllBytes(), StandardCharsets.UTF_8).split("\n")) {
				int tab = line.indexOf('\t');
				if (tab > 0) {
					golden.put(line.substring(0, tab), line.substring(tab + 1).trim());
				}
			}
		}
		return golden;
	}

	private static String diff(String expected, String actual) {
		Map<String, String> want = parse(expected);
		Map<String, String> got = parse(actual);
		List<String> out = new ArrayList<>();
		for (String key : want.keySet()) {
			if (!want.get(key).equals(got.get(key))) {
				out.add(key + ": " + want.get(key) + " -> " + got.get(key));
			}
		}
		for (String key : got.keySet()) {
			if (!want.containsKey(key)) {
				out.add(key + ": (absent) -> " + got.get(key));
			}
		}
		return out.isEmpty() ? null : String.join("; ", out);
	}

	private static Map<String, String> parse(String fields) {
		Map<String, String> map = new LinkedHashMap<>();
		for (String field : fields.split(" ")) {
			int eq = field.indexOf('=');
			map.put(field.substring(0, eq), field.substring(eq + 1));
		}
		return map;
	}

	static String fields(byte[] data) throws Exception {
		BinaryReader reader = TestBytes.reader(data);
		PatchHeader h = PatchHeader.read(reader);
		PatchLevel pl = h.getPatchLevel();
		HeaderData d = h.getHeaderData();
		List<String> out = new ArrayList<>();
		out.add("date=" + h.getDate());
		out.add("pl=" + pl);
		out.add(String.format("fam=%02x", pl.getFamily()));
		out.add(String.format("extfam=%02x", pl.getExtendedFamily()));
		out.add("anom=" + (pl.isAnomalous() ? 1 : 0));
		out.add("plcpuid=" + (pl.getCpuid() != null ? cpu(pl.getCpuid()) : "none"));
		out.add("loader=" + h.getLoaderId());
		out.add("hd=" + headerDataKind(d));
		out.add("cpuid=" + cpu(d.getCpuid()));
		out.add("henc=" + (d.getEncrypted() == null ? "none" : d.getEncrypted() ? 1 : 0));
		// The unmodeled spans, compared as the bytes each model leaves verbatim.
		int unknown0Start = HEADER_DATA_OFFSET;
		if (d instanceof HeaderDataFam0fto12 f) {
			out.add("triads=" + f.getOpTriadCount());
			out.add("init=" + f.getInitFlag());
			out.add(String.format("cksum=%08x", f.getOpTriadChecksum()));
			out.add(String.format("nbdev=%08x", f.getNbDevId()));
			unknown0Start = 20;
		} else if (d instanceof HeaderDataFam14to15 f) {
			out.add(String.format("eqid=%04x", f.getEquivalenceId()));
		} else if (d instanceof HeaderDataFam19to1a f) {
			out.add("units=" + f.getPatchSizeUnits());
			out.add(String.format("req=%08x",
					f.getRequiredPatchLevel() != null ? f.getRequiredPatchLevel().getValue() : 0));
			unknown0Start = 16;
		}
		out.add("u0=" + hex(Arrays.copyOfRange(data, unknown0Start, CPUID_END - 2)));
		out.add("u1=" + hex(Arrays.copyOfRange(data, CPUID_END, CORE_END)));
		out.add("sig=" + signatureKind(h.getSignature()));
		out.add("hsize=" + h.getSize());

		Body body = Body.read(reader, h.getSize(), h.getFamily(), h.getEncrypted());
		BodyHeader bh = body.getBodyHeader();
		if (bh == null) {
			out.add("bh=none");
		} else {
			int off23 = bh instanceof BodyHeaderFam1a f ? f.getLoaderId().getValue()
					: ((BodyHeaderFam16to19) bh).getUnknown1() | (((BodyHeaderFam16to19) bh).getUnknown2() << 8);
			out.add(String.format("bh=%02x,%02x,%04x,%08x", bh.getInitFlag(), bh.getEncrypted(), off23, bh.getRev()));
		}
		BodyData bd = body.getBodyData();
		out.add("bd=" + bodyDataKind(bd));
		out.add("benc=" + (bd.isEncrypted() ? 1 : 0));
		out.add("bsize=" + body.getSize());
		out.add("bdsize=" + bd.getSize());
		if (bd instanceof BodyDataFam0fto12 t) {
			out.addAll(matchRegisters(t.getMatchRegisters()));
			out.add("groups=" + t.getOpTriadCount());
			out.add("gsize=" + t.getOpTriadsSize());
			out.add("whole=" + (t.holdsWholeTriads() ? 1 : 0));
			Long checksum = t.getOpTriadChecksum();
			out.add(checksum == null ? "gcksum=none" : String.format("gcksum=%08x", checksum));
			// The bytes the loader copies into patch RAM.
			int start = (int) (body.getBodyDataOffset() + t.getOpTriadsOffset());
			int count = t.getOpTriadCount();
			byte[] raw = Arrays.copyOfRange(data, start, start + count * PreZenTriadCodec.TRIAD_SIZE);
			byte[] digest = MessageDigest.getInstance("SHA-256").digest(PreZenTriadCodec.deobfuscate(raw, count));
			out.add("decoded=" + hex(digest).substring(0, 16));
		} else if (bd instanceof BodyDataFam17Plus q) {
			out.addAll(matchRegisters(q.getMatchRegisters()));
			out.add("groups=" + q.getOpQuadCount());
			out.add("gsize=" + q.getOpQuadsSize());
			out.add("whole=" + (q.holdsWholeQuads() ? 1 : 0));
			out.add("pad=" + q.getOpQuadPaddingSize());
		} else if (bd instanceof BodyDataFam14to15 f) {
			out.add("fpl=" + f.getPatchLevel());
			out.add("fu1=" + f.getUnknown1Size());
		}
		if (pl.getFamily() == 0x14 || pl.getFamily() == 0x15) {
			long offset = body.getBodyDataOffset();
			out.add("frame=" + (BodyDataFam14to15.frameIsReadable(reader, offset, data.length - offset, pl) ? 1 : 0));
		}
		return String.join(" ", out);
	}

	private static List<String> matchRegisters(MatchRegisters r) {
		List<String> values = new ArrayList<>();
		for (int i = 0; i < r.getCount(); i++) {
			values.add(String.format("%08x", r.getValue(i)));
		}
		String used = r.getUsed().stream().map(a -> String.format("%04x", a)).collect(Collectors.joining("/"));
		return List.of("mr=" + r.getCount() + ":" + String.join(",", values), "used=" + used,
				"slots=" + r.getAddresses().size());
	}

	private static String cpu(AmdCpuid c) {
		return String.format("%04x/%02x:%02x:%x", c.ucodeSignature(), c.getFamily(), c.getModel(), c.getStepping());
	}

	private static String hex(byte[] bytes) {
		return HexFormat.of().formatHex(bytes);
	}

	private static String headerDataKind(HeaderData d) {
		if (d instanceof HeaderDataFam0fto12) {
			return "fam0fto12";
		}
		if (d instanceof HeaderDataFam14to15) {
			return "fam14to15";
		}
		if (d instanceof HeaderDataFam19to1a) {
			return "fam19to1a";
		}
		return d instanceof HeaderDataDefault ? "default" : d.getClass().getSimpleName();
	}

	private static String signatureKind(Signature s) {
		if (s == null) {
			return "none";
		}
		if (s instanceof SignatureFam16) {
			return "fam16";
		}
		return s instanceof SignatureFam17Plus ? "fam17plus" : s.getClass().getSimpleName();
	}

	private static String bodyDataKind(BodyData d) {
		if (d instanceof BodyDataFam0fto12) {
			return "fam0fto12";
		}
		if (d instanceof BodyDataFam14to15) {
			return "fam14to15";
		}
		if (d instanceof BodyDataFam17Plus) {
			return "fam17plus";
		}
		if (d instanceof BodyDataEncrypted) {
			return "encrypted";
		}
		return d instanceof BodyDataPlaintext ? "plaintext" : d.getClass().getSimpleName();
	}
}
