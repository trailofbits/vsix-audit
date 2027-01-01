import { describe, expect, it } from "vitest";
import { makeContents } from "#internal/test-support/fixtures.js";
import { detectFromFeatures, extractFeatures, type Evidence } from "#internal/scanner/index.js";
import { measureObfuscation } from "#internal/scanner/extractors/obfuscation-measurements.js";

describe("file-level obfuscation measurements", () => {
  it("measures repeated and below-threshold patterns without classifying the file", () => {
    const text = [
      "_0xa _0x12 _0xabc",
      "\\x41\\x42 + \\x43\\x44\\x45",
      "atob(one); atob(two);",
      "String.fromCharCode(1,2,3); String.fromCharCode(123456);",
      "eval(Buffer.from(x)); eval(atob(y));",
      "a[0]['shift']();",
    ].join("\n");
    expect(measureObfuscation(text)).toMatchObject({
      hexVariableCount: 3,
      longestHexNameDigits: 3,
      longestHexEscapeRun: 3,
      atobCallCount: 3,
      maxFromCharCodeCommas: 2,
      maxNumericFromCharCodeLength: 6,
      evalWithDecodingCount: 2,
      arrayRotationCount: 1,
    });
    expect(Object.values(measureObfuscation("")).every((value) => value === 0)).toBe(true);
  });

  it("retains one set of numbers even when the file contains many matches and no calls", () => {
    const source = "// " + "_0xab ".repeat(10000);
    const features = extractFeatures(makeContents({ "main.js": source }), { modules: ["ast"] });
    const encoded = JSON.stringify(features);
    expect(encoded.length).toBeLessThan(1500);
    expect(features.inputs).toMatchObject([
      {
        name: "ast",
        scripts: [
          {
            filename: "main.js",
            obfuscation: { hexVariableCount: 10000, longestHexNameDigits: 2 },
            expressions: [],
          },
        ],
      },
    ]);
  });

  it.each([
    ["_0xabc _0xabc _0xabc _0xabc _0xabc _0xabc", false],
    ["_0xABCD", true],
    ["\\x41".repeat(5), false],
    ["\\x41".repeat(6), true],
    ["atob()", false],
    ["atob(data)", true],
    ["String.fromCharCode(65)", false],
    ["String.fromCharCode(65,66)", true],
    ["String.fromCharCode(" + "1".repeat(29) + ")", false],
    ["String.fromCharCode(" + "1".repeat(30) + ")", true],
    ["eval(Buffer.from(input))", true],
    ["a[0]['shift']()", true],
  ] as const)(
    "applies the existing AST rule to saved text measurements for %s",
    async (pattern, expected) => {
      // These are text patterns even when the marker is in a comment.
      const pkg = makeContents({
        "main.js": "// " + pattern + "\nobj[key](); eval(arg);",
        "clean.js": "obj[key]();",
      });
      const features = extractFeatures(pkg, { modules: ["ast"] });
      const saved = JSON.parse(JSON.stringify(features)) as Evidence;
      const { findings } = await detectFromFeatures(saved);
      const indirect = findings.filter((f) => f.id === "AST_INDIRECT_CALL");
      expect(indirect.map((f) => f.location)).toEqual(
        expected ? [{ file: "main.js", line: 2, column: 1 }] : [],
      );
      const dynamic = findings.find((f) => f.id === "AST_EVAL_DYNAMIC");
      expect(dynamic?.metadata?.["additionalInfo"]).toBe(
        expected ? "Combined with obfuscation indicators" : undefined,
      );
    },
  );

  it("replays AST evidence with bounded excerpts, parse warnings and no original files", async () => {
    const pkg = makeContents({
      "main.js": [
        "// private marker",
        "const value = atob(data);",
        "obj[key](); " + " ".repeat(300),
        "eval(payload);",
      ].join("\n"),
      "recover.js": "eval(payload); const bad;",
    });
    const features = extractFeatures(pkg, { modules: ["ast"] });
    const live = await detectFromFeatures(features);
    const encoded = JSON.stringify(features);
    expect(encoded).not.toContain("private marker");
    const saved = JSON.parse(encoded) as Evidence;
    const ast = saved.inputs.find((input) => input.name === "ast");
    const script = ast?.scripts[0];
    expect(script).not.toHaveProperty("content");
    expect(script).not.toHaveProperty("lines");
    expect(script?.expressions[0]?.snippet.length).toBeLessThanOrEqual(100);
    pkg.files.clear();
    const replay = await detectFromFeatures(saved);
    expect(replay.findings).toEqual(live.findings);
    expect(replay.inventory).toEqual(live.inventory);
    expect(replay.metadata.coverage).toEqual(live.metadata.coverage);
    expect(replay.metadata.coverage.incompleteModules).toContain("ast");
    expect(replay.findings.map((item) => item.id)).toContain("AST_INDIRECT_CALL");
  });

  it("rejects incomplete replay instead of silently omitting unavailable checks", async () => {
    const features = extractFeatures(makeContents({ "main.js": "obj[key]();" }), {
      modules: ["ast", "execution"],
    });
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    const incomplete = {
      ...saved,
      inputs: saved.inputs.filter((input) => input.name !== "ast"),
    };
    await expect(detectFromFeatures(incomplete)).rejects.toThrow("Missing saved inputs for ast");
    const result = await detectFromFeatures(incomplete, { modules: ["execution"] });
    expect(result.metadata.coverage.completedModules).toEqual(["execution"]);
    const ast = saved.inputs.find((input) => input.name === "ast");
    const measurements = ast?.scripts[0]?.obfuscation;
    if (!measurements) throw new Error("Missing script");
    Reflect.deleteProperty(measurements, "longestHexEscapeRun");
    await expect(detectFromFeatures(saved, { modules: ["ast"] })).rejects.toThrow(
      "longestHexEscapeRun",
    );
  });
});
