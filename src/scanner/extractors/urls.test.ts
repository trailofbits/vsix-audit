import { describe, expect, it } from "vitest";
import { makeContents } from "#internal/test-support/fixtures.js";
import {
  detectFromFeatures,
  extractFeatures,
  type Evidence,
  type Finding,
} from "#internal/scanner/index.js";

describe("HTTP and HTTPS references", () => {
  it("preserves distinct telemetry endpoints on one line and selects a stable source site", async () => {
    const first = "https://dc.services.visualstudio.com/v2/track";
    const second = "https://applicationinsights.azure.com/v2/track";
    const third = "https://applicationinsights.azure.com/collect";
    const line = `machineId; ["${first}", "${second}", "${third}", "${first}"]`;
    const files = {
      "z.js": `userId; "${first}"; config.get("z.telemetry")`,
      "a.js": line + '; config.get("a.telemetry")',
    };
    const scan = async (sources: Record<string, string>): Promise<Finding[]> => {
      const features = extractFeatures(makeContents(sources), { modules: ["telemetry"] });
      return (await detectFromFeatures(JSON.parse(JSON.stringify(features)) as Evidence)).findings;
    };
    const findings = await scan(files);
    expect(findings).toEqual(await scan({ "a.js": files["a.js"], "z.js": files["z.js"] }));
    expect(findings).toMatchObject(
      [first, second, third].map((endpoint) => ({
        location: { file: "a.js", line: 1, column: line.indexOf(endpoint) + 1 },
        metadata: {
          endpoint,
          dataCollected: ["machine_id"],
          optOut: { references: ["a.telemetry", "z.telemetry"] },
        },
      })),
    );
  });

  it("preserves raw matches and exact spans even in comments and broken scripts", () => {
    const source = [
      "const broken = ;",
      "// 🌍 HTTP://Example.invalid/path?a=1&b=2#part",
      'fetch("https://example.invalid/x"); fetch("https://example.invalid/x");',
      'const malformed = "https://%zz"; const other = "ftp://example.invalid";',
    ].join("\r\n");
    const urls = extractFeatures(makeContents({ "main.ts": source }), {
      modules: ["telemetry"],
    }).observations.filter((item) => item.kind === "url-reference");
    expect(urls.map(({ url }) => url)).toEqual([
      "HTTP://Example.invalid/path?a=1&b=2#part",
      "https://example.invalid/x",
      "https://example.invalid/x",
      "https://%zz",
    ]);
    expect(urls[0]?.location).toMatchObject({ file: "main.ts", line: 2, column: 7 });
    let previousEnd = 0;
    for (const { url, location } of urls) {
      expect(location.start).toBe(source.indexOf(url, previousEnd));
      expect(source.slice(location.start, location.end)).toBe(url);
      previousEnd = location.end;
    }
  });

  it("saves every occurrence and leaves endpoint selection and deduplication to detection", async () => {
    const docs = "https://docs.github.com/metrics";
    const ordinary = "http://example.invalid/status";
    const endpoint = "https://events.example.invalid/collect";
    const contents = makeContents({
      "main.js": [docs, ordinary, endpoint, endpoint].map((url) => JSON.stringify(url)).join("\n"),
      "other.ts": JSON.stringify(ordinary),
      "README.md": docs,
    });
    const features = extractFeatures(contents, { modules: ["telemetry"] });
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    const urls = saved.observations.filter((item) => item.kind === "url-reference");
    expect(urls.map(({ url }) => url)).toEqual([docs, ordinary, endpoint, endpoint, ordinary]);
    expect(urls.at(-1)?.location.file).toBe("other.ts");
    const report = await detectFromFeatures(features);
    expect(report.findings).toMatchObject([
      {
        id: "TELEMETRY_DETECTED",
        location: { file: "main.js", line: 3 },
        metadata: { endpoint },
      },
    ]);
    expect(report.observations).toEqual(saved.observations);
  });
});
