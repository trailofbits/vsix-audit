import { afterEach, describe, expect, it, vi } from "vitest";
import { makeContents } from "#internal/test-support/fixtures.js";
import {
  detectFromFeatures,
  extractFeatures,
  type Evidence,
  type ImportObservation,
  type ScanResult,
} from "#internal/scanner/index.js";
import * as shared from "#internal/scanner/extractors/imports.js";

function imports(evidence: Evidence): ImportObservation[] {
  return evidence.observations.filter((item) => item.kind === "import-reference");
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe("shared literal import references", () => {
  const pkg = makeContents({
    "main.ts": [
      'import { captureException } from "@sentry/node";',
      'const cp = require("node:child_process");',
      'import "other-package";',
      'require("../local");',
      'import("./more");',
    ].join("\n"),
  });

  const expected = ["@sentry/node", "node:child_process", "other-package"];

  it.each(["telemetry", "execution", "obfuscation", "deps", "intel"] as const)(
    "keeps every non-relative literal import for %s alone",
    (module) => {
      const features = extractFeatures(pkg, { modules: [module] });
      expect(imports(features).map((item) => item.specifier)).toEqual(expected);
    },
  );

  it("skips the import scan when no selected module uses it", () => {
    const scan = vi.spyOn(shared, "extractImports");
    const features = extractFeatures(pkg, { modules: ["ast", "manifest", "repository", "ioc"] });
    expect(scan).not.toHaveBeenCalled();
    expect(imports(features)).toEqual([]);
  });

  it("scans once across all five consumers, saves each site once and never loads datasets", () => {
    vi.stubEnv("VSIX_AUDIT_ZOO_PATH", "/missing-datasets");
    const scan = vi.spyOn(shared, "extractImports");
    const features = extractFeatures(pkg, {
      modules: ["intel", "deps", "obfuscation", "execution", "telemetry"],
    });
    expect(scan).toHaveBeenCalledOnce();
    expect(features.coverage.skippedModules).toContain("ast");
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    expect(imports(saved)).toEqual(imports(features));
    expect(imports(saved).map((item) => item.specifier)).toEqual(expected);
  });

  it("omits relative paths from text references but keeps them in AST observations", () => {
    const features = extractFeatures(pkg, { modules: ["ast", "telemetry"] });
    expect(imports(features).map((item) => item.specifier)).toEqual(expected);
    expect(features.observations).toContainEqual(
      expect.objectContaining({
        kind: "module-load",
        arguments: [{ kind: "literal", value: "../local" }],
      }),
    );
  });

  it("recognizes relative paths with either separator and bare directory names", () => {
    const source = String.raw`require("."); require(".."); require(".\\file"); require("..\\file");`;
    const features = extractFeatures(makeContents({ "main.js": source }), { modules: ["deps"] });
    expect(imports(features)).toEqual([]);
  });

  it("keeps literal sites and package roots in source order without parsing", () => {
    const code = [
      "const broken = ;",
      "import {",
      "  value as alias",
      '} from "@org/some-lib/lib";',
      '  require("pkg/utils"); require("pkg");',
      'import("another-package");',
      "import 'side-effect';",
      'require("./pkg"); import "/absolute"; require("node:fs");',
      'require("vscode"); import fs from "fs/promises"; require("#private");',
      'require("http://example.invalid"); require("pkg" + suffix); import(name); obj.require("fake");',
    ].join("\r\n");
    const found = imports(
      extractFeatures(makeContents({ "main.tsx": code, "README.md": code }), { modules: ["deps"] }),
    );
    expect(found).toMatchObject([
      {
        syntax: "import",
        specifier: "@org/some-lib/lib",
        packageName: "@org/some-lib",
        location: { file: "main.tsx", line: 2, column: 1 },
      },
      {
        syntax: "require",
        specifier: "pkg/utils",
        packageName: "pkg",
        location: { line: 5, column: 3 },
      },
      {
        syntax: "require",
        specifier: "pkg",
        packageName: "pkg",
        location: { line: 5, column: 25 },
      },
      { syntax: "dynamic-import", specifier: "another-package" },
      { syntax: "import", specifier: "side-effect" },
      { specifier: "/absolute" },
      { specifier: "node:fs" },
      { specifier: "vscode" },
      { specifier: "fs/promises" },
      { specifier: "#private" },
      { specifier: "http://example.invalid" },
    ]);
    expect(
      found.filter((item) => item.packageName !== undefined).map((item) => item.specifier),
    ).toEqual(["@org/some-lib/lib", "pkg/utils", "pkg", "another-package", "side-effect"]);
    for (const { location, specifier } of found) {
      expect(code.slice(location.start, location.end)).toContain(specifier);
    }
  });

  it("identifies only known SDKs from the shared list during detection", async () => {
    const features = extractFeatures(pkg, {
      modules: ["deps", "execution", "telemetry"],
    });
    const result = await detectFromFeatures(features, { modules: ["telemetry"] });
    expect(result.findings).toMatchObject([
      {
        id: "TELEMETRY_DETECTED",
        location: { file: "main.ts", line: 1 },
        metadata: { sdkPackage: "@sentry/node" },
      },
    ]);
  });

  it("matches undeclared package roots once, with separate declaration and import evidence", async () => {
    const features = extractFeatures(
      makeContents(
        {
          "main.js":
            'require("crossenv/feature"); require("crossenv"); require("lodahs"); require("./node-ipc");',
        },
        { dependencies: { lodahs: "*" } },
      ),
      { modules: ["deps", "intel"] },
    );
    const report = await detectFromFeatures(features);
    const malicious = report.findings.filter((item) => item.id === "MALICIOUS_NPM_PACKAGE");
    expect(malicious).toMatchObject([
      { metadata: { package: "lodahs" }, location: { file: "package.json" } },
      {
        metadata: {
          package: "crossenv",
          matched: "crossenv/feature",
          evidenceSource: "import-reference",
        },
        location: { file: "main.js", line: 1, column: 1 },
      },
    ]);
    expect(report.findings.filter((item) => item.id === "TYPOSQUAT_PACKAGE")).toMatchObject([
      { metadata: { package: "lodahs" }, location: { file: "package.json" } },
      { metadata: { package: "crossenv" }, location: { file: "main.js", line: 1 } },
    ]);
    const offline = await detectFromFeatures(features, { intel: "none" });
    expect(offline.findings.every((item) => item.id === "TYPOSQUAT_PACKAGE")).toBe(true);
    expect(offline.observations).toEqual(features.observations);
  });

  it("retains bare imports without inferring typosquats from edit distance", async () => {
    const names = ["yeast", "utif", "asn1", "urix", "vows"];
    const pkg = makeContents({
      "node_modules/lib/test.js": names.map((name) => `require("${name}");`).join("\n"),
      "node_modules/utif/package.json": '{"name":"utif","version":"3.1.0"}',
    });
    const evidence = extractFeatures(pkg, { modules: ["deps"] });
    expect(imports(evidence).map((item) => item.packageName)).toEqual(names);
    expect((await detectFromFeatures(evidence)).findings).toEqual([]);
  });

  it("requires a resolved affected release for a version-specific package alert", async () => {
    const pkg = makeContents(
      {
        "build.js": 'require("event-stream"); require("ua-parser-js"); require("rc");',
        "node_modules/ua-parser-js/package.json": '{"name":"ua-parser-js","version":"0.7.41"}',
      },
      { devDependencies: { "event-stream": "3.3.4" }, dependencies: { "ua-parser-js": "^0.7.0" } },
    );
    const features = extractFeatures(pkg, { modules: ["intel"] });
    expect(imports(features)).toHaveLength(3);
    expect((await detectFromFeatures(features)).findings).toEqual([]);
    pkg.files.set(
      "package-lock.json",
      Buffer.from(
        JSON.stringify({
          packages: {
            "node_modules/event-stream": { version: "3.3.6" },
            "node_modules/other/node_modules/ua-parser-js": { version: "0.7.29" },
          },
        }),
      ),
    );
    const affected = extractFeatures(pkg, { modules: ["intel"] });
    const report = await detectFromFeatures(JSON.parse(JSON.stringify(affected)) as Evidence);
    expect(report.findings).toMatchObject([
      {
        id: "MALICIOUS_NPM_PACKAGE_VERSION",
        metadata: { package: "event-stream", version: "3.3.6" },
      },
      {
        id: "MALICIOUS_NPM_PACKAGE_VERSION",
        metadata: { package: "ua-parser-js", version: "0.7.29" },
      },
    ]);
  });

  it("keeps distinct malicious declarations and repeated observations", async () => {
    const pkg = makeContents(
      { "main.js": 'require("lodahs"); require("lodahs");' },
      { dependencies: { lodahs: "*", crossenv: "*" } },
    );
    const report = await detectFromFeatures(extractFeatures(pkg, { modules: ["intel", "deps"] }));
    for (const id of ["MALICIOUS_NPM_PACKAGE", "TYPOSQUAT_PACKAGE"]) {
      expect(
        report.findings.filter((f) => f.id === id).map((f) => f.metadata?.["package"]),
      ).toEqual(["lodahs", "crossenv"]);
    }
    expect(report.observations.filter((o) => o.kind === "import-reference")).toHaveLength(2);
  });

  it("separates importing a process API from a startup launch", async () => {
    const manifest = { activationEvents: ["onStartupFinished"] };
    const run = (source: string): Promise<ScanResult> =>
      detectFromFeatures(
        extractFeatures(makeContents({ "main.js": source }, manifest), { modules: ["execution"] }),
      );
    const statement = 'import { spawn } from "node:child_process";';
    expect((await run(statement)).findings).toEqual([]);
    expect((await run('const {exec} = require("child_process");')).findings).toEqual([]);
    const launch = await run(statement + "\nspawn(args);");
    expect(launch.findings).toMatchObject([
      {
        id: "STARTUP_EXECUTION_CHAIN",
        location: { line: 2 },
        metadata: { processImport: { specifier: "node:child_process", location: { line: 1 } } },
      },
    ]);
  });

  it("links nearby process imports to Unicode findings only in the same file", async () => {
    const controls = "\uFE01\uFE02\uFE03\uFE04\uFE05";
    const features = extractFeatures(
      makeContents({
        "near.js": 'require("child_process");' + controls,
        "far.js": 'import "node:child_process";' + " ".repeat(300) + controls,
        "other.js": controls,
      }),
      { modules: ["obfuscation"] },
    );
    const report = await detectFromFeatures(features);
    expect(report.findings.filter((item) => item.id === "INVISIBLE_CODE_EXECUTION")).toMatchObject([
      {
        location: { file: "near.js" },
        metadata: { processImport: { specifier: "child_process", location: { file: "near.js" } } },
      },
    ]);
  });
});
