import { describe, expect, it } from "vitest";
import { makeContents } from "#internal/test-support/fixtures.js";
import {
  DEFAULT_OBSERVATION_LIMITS,
  detectFromFeatures,
  extractFeatures,
  type Evidence,
  type FeatureKind,
  type FeatureModule,
  type LimitExceededObservation,
  type ObservationLimits,
} from "#internal/scanner/index.js";

function marker(
  observationKind: FeatureKind,
  file: string,
  limit: number,
): LimitExceededObservation {
  return { kind: "limit-exceeded", observationKind, location: { file }, limit };
}

describe("per-file observation limits", () => {
  it.each([256, 257])("retains up to 256 process calls per file by default (%i calls)", (count) => {
    const pkg = makeContents({
      "main.js": 'const cp = require("node:child_process");' + 'cp.exec("test");'.repeat(count),
    });
    const result = extractFeatures(pkg, { modules: ["execution", "ast"] });
    expect(result.observations.filter((item) => item.kind === "process-execution")).toHaveLength(
      256,
    );
    expect(result.observations.filter((item) => item.kind === "limit-exceeded")).toEqual(
      count > 256 ? [marker("process-execution", "main.js", 256)] : [],
    );
    expect(result.coverage.incompleteModules).toEqual(count > 256 ? ["execution", "ast"] : []);
  });

  it.each([-1, 0, 1, 1000])(
    "checks the default network request limit with a difference of %i",
    (delta) => {
      const limit = DEFAULT_OBSERVATION_LIMITS["network-request"];
      const count = limit + delta;
      const pkg = makeContents({ "main.js": "fetch(url);".repeat(count) });
      const result = extractFeatures(pkg, { modules: ["ast"] });
      const calls = result.observations.filter((item) => item.kind === "network-request");
      expect(calls).toHaveLength(Math.min(count, limit));
      expect(calls.at(-1)?.location).toMatchObject({
        start: (calls.length - 1) * "fetch(url);".length,
      });
      expect(result.observations.filter((item) => item.kind === "limit-exceeded")).toEqual(
        delta > 0 ? [marker("network-request", "main.js", limit)] : [],
      );
      expect(result.coverage.degraded).toBe(delta > 0);
      expect(result.coverage.incompleteModules).toEqual(delta > 0 ? ["ast"] : []);
    },
  );

  it("counts grouped text rows separately from binary occurrences in each file", () => {
    const result = extractFeatures(
      makeContents({
        "first.js": "a.example b.example a.example",
        "second.js": "a.example a.example",
        "other.bin": "a.example a.example",
      }),
      { modules: ["ioc"], observationLimits: { "domain-candidate": 1 } },
    );
    expect(result.observations.filter((item) => item.kind === "domain-candidate")).toMatchObject([
      { value: "a.example", count: 2, location: { file: "first.js" } },
      { value: "a.example", count: 2, location: { file: "second.js" } },
      { value: "a.example", count: 1, location: { file: "other.bin", byteOffset: 0 } },
    ]);
    expect(result.observations.filter((item) => item.kind === "limit-exceeded")).toEqual([
      marker("domain-candidate", "first.js", 1),
      marker("domain-candidate", "other.bin", 1),
    ]);
    expect(result.coverage.warnings).toHaveLength(2);
    expect(result.coverage.incompleteModules).toEqual(["ioc"]);
  });

  it("marks every selected import consumer once and preserves partial results on replay", async () => {
    const features = extractFeatures(
      makeContents({ "index.js": 'require("@sentry/node");require("other");require("third");' }),
      { observationLimits: { "import-reference": 1 } },
    );
    expect(features.coverage.incompleteModules).toEqual([
      "execution",
      "deps",
      "intel",
      "obfuscation",
      "telemetry",
    ]);
    expect(features.coverage.completedModules).toEqual(["manifest", "ast", "ioc"]);
    expect(features.observations.filter((item) => item.kind === "module-load")).toHaveLength(3);
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    const report = await detectFromFeatures(saved, { modules: ["ast", "telemetry"] });
    expect(report.metadata.coverage.incompleteModules).toEqual(["telemetry"]);
    expect(report.metadata.coverage.completedModules).toEqual(["ast"]);
    expect(report.inventory.find((item) => item.name === "Deps")?.status).toBe("skipped");
    expect(report.inventory.find((item) => item.name === "Telemetry")?.status).toBe("incomplete");
    expect(report.findings.map((item) => item.id)).toContain("TELEMETRY_DETECTED");
    expect(report.observations).toContainEqual(marker("import-reference", "index.js", 1));
    expect(report.metadata.coverage.warnings).toHaveLength(1);
  });

  it("shares the version limit across deps and intel without enabling skipped modules", () => {
    const lock = JSON.stringify({ dependencies: { a: { version: "1" }, b: { version: "2" } } });
    const pkg = makeContents({ "package-lock.json": lock, "npm-shrinkwrap.json": lock });
    const selections: FeatureModule[][] = [["deps"], ["intel"], ["deps", "intel"], []];
    for (const modules of selections) {
      const result = extractFeatures(pkg, {
        modules,
        observationLimits: { "dependency-version": 1 },
      });
      expect(result.coverage.incompleteModules).toEqual(modules);
      expect(result.coverage.warnings).toHaveLength(modules.length ? 2 : 0);
      expect(
        result.observations
          .filter((item) => item.kind === "dependency-version")
          .map((item) => item.name),
      ).toEqual(modules.length ? ["a", "a"] : []);
    }
  });

  it("keeps the first rows in extractor order and emits one marker per kind", () => {
    const source = [
      'require("a"); require("b"); exec(x); spawn(y);',
      'fetch("https://a.example"); fetch("https://b.example");',
      "// userId USER_ID userId \u200b \u202e",
      "// 192.0.2.1 192.0.2.2 github.com/aa/x github.com/bb/y",
      "// 0x" + "a".repeat(40) + " 0x" + "b".repeat(40),
    ].join("\n");
    const pkg = makeContents({ "main.js": source });
    const kinds: FeatureKind[] = [
      "import-reference",
      "execution-reference",
      "module-load",
      "network-request",
      "url-reference",
      "telemetry-field",
      "unicode",
      "domain-candidate",
      "ip-candidate",
      "github-account",
      "wallet-candidate",
    ];
    const all = extractFeatures(pkg);
    const limited = extractFeatures(pkg, {
      observationLimits: Object.fromEntries(kinds.map((kind) => [kind, 1])),
    });
    for (const kind of kinds) {
      const original = all.observations.filter((item) => item.kind === kind);
      expect(original.length).toBeGreaterThan(1);
      expect(limited.observations.filter((item) => item.kind === kind)).toEqual(
        original.slice(0, 1),
      );
      expect(limited.observations).toContainEqual(marker(kind, "main.js", 1));
    }
    expect(limited.coverage.warnings).toHaveLength(kinds.length);
    expect(limited.observations.filter((item) => item.kind === "limit-exceeded")).toHaveLength(
      kinds.length,
    );
    expect(limited.coverage.completedModules).toEqual(["manifest"]);
  });

  it("retains the first valid repository links but never trusts malformed XML", () => {
    const limit = DEFAULT_OBSERVATION_LIMITS["repository-link"];
    const file = "extension.vsixmanifest";
    const links = Array.from(
      { length: limit + 1 },
      (_, i) =>
        `<Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="org/repo${i}"/>`,
    ).join("");
    const xml = `<PackageManifest><Metadata><Properties>${links}</Properties></Metadata></PackageManifest>`;
    const extract = (text: string): Evidence =>
      extractFeatures(makeContents({ [file]: text }, { repository: "org/root" }), {
        modules: ["repository"],
      });
    const result = extract(xml);
    const kept = result.observations.filter((item) => item.kind === "repository-link");
    expect(kept).toHaveLength(limit + 1);
    expect(kept.at(-1)?.value).toBe(`https://github.com/org/repo${limit - 1}`);
    expect(result.observations).toContainEqual(marker("repository-link", file, limit));
    expect(result.coverage.incompleteModules).toEqual(["repository"]);
    const invalid = extract(xml.slice(0, -5));
    expect(invalid.observations.filter((item) => item.kind === "repository-link")).toHaveLength(1);
    expect(invalid.observations.some((item) => item.kind === "limit-exceeded")).toBe(false);
    expect(invalid.coverage.incompleteModules).toEqual(["repository"]);
  });

  it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
    "rejects invalid limits (%s)",
    (n) => {
      expect(() =>
        extractFeatures(makeContents({}), { observationLimits: { "file-read": n } }),
      ).toThrow("positive safe integer");
    },
  );

  it("rejects unknown kinds and limits on the markers themselves", () => {
    for (const key of ["unknown", "constructor", "limit-exceeded"]) {
      const observationLimits: ObservationLimits = { [key]: 1 };
      expect(() => extractFeatures(makeContents({}), { observationLimits })).toThrow(
        "Unknown observation kind",
      );
    }
  });
});
