import { describe, expect, it } from "vitest";
import { makeContents } from "#internal/test-support/fixtures.js";
import { extractObfuscation } from "#internal/scanner/extractors/obfuscation.js";
import { scanCyrillicHomoglyphRuns } from "#internal/scanner/extractors/homoglyph.js";

describe("homoglyph scanner", () => {
  it("classifies mixed Latin/Cyrillic tokens", () => {
    const cyrillicO = String.fromCodePoint(0x043e);
    const matches = Array.from(
      scanCyrillicHomoglyphRuns(`const url = "https://g${cyrillicO}${cyrillicO}gle.com";`),
    );

    expect(matches).toHaveLength(1);
    expect(matches[0]?.kind).toBe("mixed-script");
    expect(matches[0]?.firstHomoglyph.decoded).toBe(cyrillicO);
  });

  it("breaks tokens on decoded escaped whitespace", () => {
    const escapedSpace = "\\" + "u0020";
    const matches = Array.from(
      scanCyrillicHomoglyphRuns(`const label = "Русский${escapedSpace}English";`),
    );

    expect(matches).toHaveLength(0);
  });

  it("classifies all-lookalike Cyrillic domain labels", () => {
    const spoofedPaypal = String.fromCodePoint(0x0440, 0x0430, 0x0443, 0x0440, 0x0430, 0x04cf);
    const matches = Array.from(
      scanCyrillicHomoglyphRuns(`const url = "https://${spoofedPaypal}.com/login";`),
    );

    expect(matches).toHaveLength(1);
    expect(matches[0]?.kind).toBe("all-lookalike-domain");
  });

  it("does not classify all-lookalike Cyrillic text outside domain contexts", () => {
    const lookAlikeWord = String.fromCodePoint(0x0440, 0x0430, 0x0443, 0x0440, 0x0430, 0x04cf);
    const matches = Array.from(scanCyrillicHomoglyphRuns(`const label = "${lookAlikeWord}";`));

    expect(matches).toHaveLength(0);
  });

  it("reports decoded code points for escaped homoglyphs", () => {
    const escapedO = "\\" + "u043E";
    const source = 'const url = "https://g' + escapedO + escapedO + 'gle.com";';
    const { observations } = extractObfuscation(makeContents({ "main.js": source }));
    expect(observations).toContainEqual(
      expect.objectContaining({
        pattern: "homoglyph",
        count: 1,
        codePoints: ["U+043E"],
        location: { file: "main.js", line: 1, column: source.indexOf(escapedO) + 1 },
      }),
    );
  });

  it("preserves source spans around escapes, separators and the final token", () => {
    const source = "😀a\\u{043E}\\u0020bо";
    const matches = Array.from(scanCyrillicHomoglyphRuns(source));
    expect(
      matches.map(({ sourceStart, sourceEnd }) => source.slice(sourceStart, sourceEnd)),
    ).toEqual(["a\\u{043E}", "bо"]);
  });
});
