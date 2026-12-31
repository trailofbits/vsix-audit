import { describe, expect, it } from "vitest";
import { makeContents } from "#internal/test-support/fixtures.js";
import {
  detectFromFeatures,
  extractFeatures,
  type Evidence,
  type Extraction,
} from "#internal/scanner/index.js";

function extract(files: Record<string, string>): Extraction {
  return extractFeatures(makeContents(files), { modules: ["obfuscation"] });
}

describe("obfuscation evidence", () => {
  it("counts every match when only a preview is needed", async () => {
    const features = extract({ "note.md": "x\u200b".repeat(200) + "a\u043e ".repeat(120) });
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    const summaries = saved.observations.filter((item) => item.kind === "unicode");
    expect(summaries).toMatchObject([
      { pattern: "zero-width", count: 200 },
      { pattern: "homoglyph", count: 120 },
    ]);
    for (const summary of summaries) {
      expect(summary.codePoints).toHaveLength(5);
      expect(summary).not.toHaveProperty("occurrences");
    }
    const report = await detectFromFeatures(saved);
    expect(report.findings.map((item) => item.metadata?.["matchCount"])).toEqual(
      expect.arrayContaining([120, 200]),
    );
  });

  it("keeps every non-exempt occurrence below the finding threshold and away from execution", async () => {
    const source = [
      "const ranges = /[a-\u202a]/u;",
      "// ☀\ufe0f 1\ufe0f\u20e3 ب\u200cب",
      "// 🐈\ufe01x\ufe02x\ufe01",
      " ".repeat(500) + "eval(payload);",
    ].join("\r\n");
    const features = extract({ "example.js": source, "other.js": "eval(payload);" });
    expect(features.observations.filter((item) => item.kind === "unicode")).toMatchObject([
      {
        kind: "unicode",
        pattern: "variation-selector",
        count: 3,
        occurrences: [
          { index: source.indexOf("\ufe01"), line: 3, column: 6, matched: "\ufe01" },
          { index: source.indexOf("\ufe02"), line: 3, column: 8, matched: "\ufe02" },
          { index: source.lastIndexOf("\ufe01"), line: 3, column: 10, matched: "\ufe01" },
        ],
      },
    ]);
    const start = source.indexOf("eval(");
    expect(features.inputs).toEqual([
      {
        name: "obfuscation",
        execution: [{ file: "example.js", spans: [[start, start + 5]] }],
      },
    ]);
    expect((await detectFromFeatures(features)).findings).toEqual([]);
  });

  it("replays mixed controls in source order and attaches a nearby import only in the same file", async () => {
    const features = extract({
      "early.js": 'require("child_process");',
      "main.js": [
        "// \ufe01\ufe02\ufe03\ufe04",
        " ".repeat(300) + "// marker outside snippets" + " ".repeat(300),
        "// \u202e\ufe02\u202d",
        'require("node:child_process");',
      ].join("\n"),
      "other.js": "// \ufe01\ufe02\ufe03\ufe04\ufe05",
    });
    const text = JSON.stringify(features);
    expect(text).not.toContain("marker outside snippets");
    const saved = JSON.parse(text) as Evidence;
    const replay = await detectFromFeatures(saved);
    expect(replay.findings).toEqual((await detectFromFeatures(features)).findings);
    expect(replay.observations).toEqual(features.observations);
    expect(replay.findings.filter((item) => item.id === "INVISIBLE_CODE_EXECUTION")).toMatchObject([
      {
        location: { file: "main.js", line: 3, column: 4 },
        metadata: {
          matchCount: 3,
          codePoints: ["U+202E", "U+FE02", "U+202D"],
          processImport: {
            specifier: "node:child_process",
            location: { file: "main.js", line: 4 },
          },
        },
      },
    ]);
    expect(saved).toEqual(JSON.parse(text));
  });

  it("retains every control past the five-code-point preview", async () => {
    const source = "\u202e\ufe01".repeat(55);
    const features = extract({ "note.md": source });
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    const controls = saved.observations.filter((item) => item.kind === "unicode");
    expect(controls.map((item) => item.occurrences?.length)).toEqual([55, 55]);
    for (const item of controls) {
      expect(item.codePoints).toHaveLength(5);
      for (const match of item.occurrences ?? []) expect(source[match.index]).toBe(match.matched);
    }
    const result = await detectFromFeatures(saved);
    expect(result.findings.map((item) => item.id)).toEqual(["BIDI_OVERRIDE", "VARIATION_SELECTOR"]);
  });

  it("checks complete execution matches against the 200-character window during detection", async () => {
    const features = extract({ "main.js": "\ufe01".repeat(5) + " ".repeat(500) + "eval(x)" });
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    const input = saved.inputs[0];
    if (input?.name !== "obfuscation") throw new Error("Missing execution spans");
    const check = async (start: number): Promise<number> => {
      input.execution = [{ file: "main.js", spans: [[start, start + 5]] }];
      const report = await detectFromFeatures(saved);
      return Number(report.findings[0]?.metadata?.["matchCount"] ?? 0);
    };
    expect(await check(195)).toBe(5);
    expect(await check(199)).toBe(1);
    expect(await check(200)).toBe(0);
  });

  it("retains the overlapping Function call when new falls outside the left edge", async () => {
    const features = extract({ "main.js": "new Function(".padEnd(204) + "\ufe01".repeat(5) });
    const result = await detectFromFeatures(features);
    expect(result.findings).toMatchObject([
      { id: "INVISIBLE_CODE_EXECUTION", metadata: { matchCount: 1 } },
    ]);
  });
});
