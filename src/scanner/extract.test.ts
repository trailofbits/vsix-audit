import { cp, mkdir, mkdtempDisposable, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeContents } from "#internal/test-support/fixtures.js";
import {
  detectFromFeatures,
  detectIocs,
  extractFeatures,
  loadExtension,
  scanExtension,
  scanYara,
  type Evidence,
  type VsixContents,
} from "#internal/scanner/index.js";
import * as yara from "#internal/scanner/checks/yara.js";
import * as vsix from "#internal/scanner/vsix.js";
import type { ModuleName, ScanResult } from "#internal/scanner/types.js";

const yaraAvailable = await yara.isYaraAvailable();
const fixture = join(import.meta.dirname, "../../test-corpus/behavior/fixture.vsix");
const bundled = join(import.meta.dirname, "../../zoo");
const options = { output: "json", severity: "low" } as const;
const identity = { name: "fixture", publisher: "test", version: "1.0.0" };

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("independent extraction and detection", () => {
  it.skipIf(!yaraAvailable)(
    "runs YARA independently in either order on a single snapshot",
    async () => {
      let pkg: VsixContents;
      {
        await using root = await mkdtempDisposable(join(tmpdir(), "vsix-snapshot-"));
        const path = join(root.path, "fixture.vsix");
        await cp(fixture, path);
        pkg = await loadExtension(path);
      }
      const before = await scanYara(pkg);
      const features = extractFeatures(pkg);
      expect(features).not.toHaveProperty("contents");
      expect(features.coverage.skippedModules).toContain("yara");
      const report = await detectFromFeatures(features);
      expect(report.metadata.coverage.skippedModules).toContain("yara");
      expect(report.inventory.find((item) => item.name === "YARA")?.status).toBe("skipped");
      expect(report.findings.some((item) => item.category === "yara")).toBe(false);
      const after = await scanYara(pkg);
      expect(after).toEqual(before);
      expect(before.warnings).toEqual([]);
      expect(before.findings.length).toBeGreaterThan(0);
      pkg.files.clear();
      expect((await detectFromFeatures(features)).findings).toEqual(report.findings);
    },
  );

  it("loads once and invokes YARA once only when selected in a combined scan", async () => {
    const pkg = await loadExtension(fixture);
    const load = vi.spyOn(vsix, "loadExtension").mockResolvedValue(pkg);
    const scan = vi.spyOn(yara, "scanYara").mockResolvedValue({ findings: [], warnings: [] });
    const report = await scanExtension(fixture, { ...options, profile: true });
    expect(load).toHaveBeenCalledOnce();
    expect(scan).toHaveBeenCalledOnce();
    expect(scan.mock.calls[0]?.[0]).toBe(pkg);
    expect(report.metadata.coverage.completedModules).toContain("yara");
    expect(report.metadata.timings?.["yara"]).toBeDefined();
    const without = await scanExtension(pkg, { ...options, modules: ["ast"] });
    expect(without.metadata.coverage.skippedModules).toContain("yara");
    await detectFromFeatures(extractFeatures(pkg));
    expect(scan).toHaveBeenCalledOnce();
    const only = await scanExtension(pkg, { ...options, modules: ["yara"], requireYara: true });
    expect(only.metadata.coverage.completedModules).toEqual(["yara"]);
    expect(only.inventory.find((item) => item.name === "YARA")?.status).toBe("completed");
    expect(only.observations.map((item) => item.kind)).toEqual(["file-hash", "file-hash"]);
    expect(scan).toHaveBeenCalledTimes(2);
    expect(load).toHaveBeenCalledOnce();
  });

  it("directs callers requesting YARA on features to the independent scanner", async () => {
    const pkg = await loadExtension(fixture);
    // JavaScript callers can pass unsupported module selections.
    // @ts-expect-error YARA is excluded from feature modules.
    expect(() => extractFeatures(pkg, { modules: ["yara"] })).toThrow("scanYara");
    const features = extractFeatures(pkg, { modules: ["manifest"] });
    // @ts-expect-error YARA is excluded from feature modules.
    await expect(detectFromFeatures(features, { modules: ["yara"] })).rejects.toThrow("scanYara");
  });

  it("extracts locally, then reuses evidence across detector selections and severity levels", async () => {
    await using root = await mkdtempDisposable(join(tmpdir(), "vsix-reuse-"));
    const dir = root.path;
    vi.stubEnv("VSIX_AUDIT_ZOO_PATH", join(dir, "missing"));
    const request = vi.fn<typeof fetch>();
    vi.stubGlobal("fetch", request);
    await writeFile(
      join(dir, "package.json"),
      JSON.stringify({
        ...identity,
        repository: "example/source",
        main: "main.js",
        activationEvents: ["onStartupFinished"],
      }),
    );
    await writeFile(join(dir, "main.js"), 'eval(payload); fetch("https://example.invalid/path");');
    const extracted = extractFeatures(await loadExtension(dir), { checkRepository: true });
    expect(extracted).not.toHaveProperty("findings");
    expect(extracted.observations).toContainEqual(
      expect.objectContaining({
        kind: "repository-link",
        value: "https://github.com/example/source",
      }),
    );
    expect(extracted.coverage.skippedModules).toContain("yara");
    expect(JSON.parse(JSON.stringify(extracted))).toEqual({
      extension: extracted.extension,
      manifest: extracted.manifest,
      observations: extracted.observations,
      coverage: extracted.coverage,
      archiveWarnings: [],
      filesExamined: extracted.filesExamined,
      inputs: extracted.inputs,
    });
    const before = structuredClone(extracted.observations);
    await writeFile(join(dir, "package.json"), "invalid");
    await writeFile(join(dir, "main.js"), "");
    const report = await detectFromFeatures(extracted, { modules: ["ast", "manifest"] });
    const filtered = await detectFromFeatures(extracted, {
      modules: ["ast"],
      severity: "critical",
    });
    expect(report.findings.map((item) => item.id)).toEqual([
      "AST_EVAL_DYNAMIC",
      "ACTIVATION_STARTUP",
    ]);
    expect(filtered.findings).toEqual([]);
    expect(filtered.metadata.coverage.completedModules).toEqual(["ast"]);
    expect(report.observations).toEqual(before);
    expect(filtered.observations).toEqual(before);
    expect(report).not.toHaveProperty("contents");
    expect(request).not.toHaveBeenCalled();
  });

  it("requires explicit network selection during detection even with extracted links", async () => {
    await using root = await mkdtempDisposable(join(tmpdir(), "vsix-repo-"));
    await writeFile(
      join(root.path, "package.json"),
      JSON.stringify({ ...identity, repository: "example/source" }),
    );
    const request = vi
      .fn<typeof fetch>()
      .mockResolvedValue(Response.json([{ sha: "a".repeat(40) }]));
    vi.stubGlobal("fetch", request);
    const input = extractFeatures(await loadExtension(root.path), { modules: ["repository"] });
    const saved = JSON.parse(JSON.stringify(input)) as Evidence;
    expect(saved.inputs).toEqual([{ name: "repository", warnings: [] }]);
    expect((await detectFromFeatures(saved)).metadata.coverage.skippedModules).toContain(
      "repository",
    );
    expect(request).not.toHaveBeenCalled();
    const report = await detectFromFeatures(saved, { checkRepository: true });
    expect(report.metadata.coverage.completedModules).toEqual(["repository"]);
    expect(request).toHaveBeenCalledOnce();
  });

  it("replays every feature check after the package is gone and fetches fresh repository status", async () => {
    const request = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json([{ sha: "a".repeat(40) }]))
      .mockResolvedValueOnce(Response.json([]));
    vi.stubGlobal("fetch", request);
    const pkg = makeContents(
      { "main.js": 'require("lib");' },
      { ...identity, repository: "example/source" },
    );
    const input = extractFeatures(pkg, { checkRepository: true });
    const saved = JSON.parse(JSON.stringify(input)) as Evidence;
    pkg.files.clear();
    expect((await detectFromFeatures(saved)).metadata.coverage.skippedModules).toEqual([
      "yara",
      "repository",
    ]);
    expect(request).not.toHaveBeenCalled();
    const first = await detectFromFeatures(saved, { checkRepository: true });
    expect(first.metadata.coverage.skippedModules).toEqual(["yara"]);
    expect(first.findings).toEqual([]);
    const second = await detectFromFeatures(saved, { checkRepository: true });
    expect(second.findings).toMatchObject([{ id: "REPOSITORY_EMPTY" }]);
    expect(second.observations).toEqual(first.observations);
    expect(request).toHaveBeenCalledTimes(2);
  });

  it("retains changed manifest declarations even with identical source and zero findings", async () => {
    await using root = await mkdtempDisposable(join(tmpdir(), "vsix-manifest-"));
    const scan = async (main: string, event: string, range: string): Promise<ScanResult> => {
      const declarations = {
        main,
        browser: "web.js",
        activationEvents: [event],
        extensionDependencies: ["example.helper"],
        dependencies: { lib: range },
        devDependencies: { test: "1" },
        scripts: { build: "tsc" },
      };
      await writeFile(
        join(root.path, "package.json"),
        JSON.stringify({ ...identity, ...declarations, other: "unrelated" }),
      );
      const result = await scanExtension(root.path, { ...options, modules: ["ast"] });
      expect(result.manifest).toEqual(declarations);
      expect(result.findings).toEqual([]);
      expect(result.metadata.coverage.skippedModules).toContain("manifest");
      return result;
    };
    for (const file of ["local.js", "sync.js", "web.js"])
      await writeFile(join(root.path, file), "");
    const first = await scan("local.js", "onCommand:test.run", "^1");
    const second = await scan("sync.js", "onLanguage:python", "^2");
    const manifestHash = (result: ScanResult): string => {
      const hash = result.observations.find(
        (item) => item.kind === "file-hash" && item.location.file === "package.json",
      );
      if (hash?.kind !== "file-hash") throw new Error("Missing manifest hash");
      return hash.sha256;
    };
    expect(manifestHash(first)).not.toEqual(manifestHash(second));
    expect(first.observations.filter((item) => item.location.file !== "package.json")).toEqual(
      second.observations.filter((item) => item.location.file !== "package.json"),
    );
    expect(first.manifest).not.toEqual(second.manifest);
  });

  it.each(["dependencies", "devDependencies"])(
    "replays typosquatting and lifecycle checks from saved %s, imports and scripts",
    async (field) => {
      const pkg = makeContents(
        { "main.js": 'require("lodahs"); require("crossenv/feature");' },
        {
          [field]: { lodahs: "^1" },
          scripts: { postinstall: "node setup.js" },
          description: "unrelated manifest field",
        },
      );
      const features = extractFeatures(pkg, { modules: ["deps"] });
      expect(features.coverage.completedModules).toEqual(["deps"]);
      expect(features.inputs).toEqual([]);
      const live = await detectFromFeatures(features);
      const saved = JSON.parse(JSON.stringify(features)) as Evidence;
      expect(saved.manifest).toEqual({
        [field]: { lodahs: "^1" },
        scripts: { postinstall: "node setup.js" },
      });
      const replay = await detectFromFeatures(saved);
      expect(replay.findings).toEqual(live.findings);
      expect(replay.metadata.coverage).toEqual(live.metadata.coverage);
      expect(replay.findings).toMatchObject([
        {
          id: "TYPOSQUAT_PACKAGE",
          metadata: { package: "lodahs" },
          location: { file: "package.json" },
        },
        {
          id: "TYPOSQUAT_PACKAGE",
          metadata: { package: "crossenv" },
          location: { file: "main.js" },
        },
        { id: "LIFECYCLE_SCRIPT", metadata: { script: "postinstall" } },
      ]);
    },
  );

  it("keeps every version source with escaped JSON pointers, once per source across deps and intel", async () => {
    await using root = await mkdtempDisposable(join(tmpdir(), "vsix-versions-"));
    const dir = root.path;
    const name = "@example/lib";
    const path = "node_modules/" + name;
    const version = "1.0.1";
    await mkdir(join(dir, path), { recursive: true });
    await writeFile(
      join(dir, "package.json"),
      JSON.stringify({ ...identity, dependencies: { [name]: "^1.0.0" } }),
    );
    await writeFile(join(dir, path, "package.json"), JSON.stringify({ name, version }));
    await writeFile(
      join(dir, "package-lock.json"),
      JSON.stringify({ packages: { [path]: { version } } }),
    );
    await writeFile(
      join(dir, "npm-shrinkwrap.json"),
      JSON.stringify({ dependencies: { outer: { dependencies: { [name]: { version } } } } }),
    );
    const input = extractFeatures(await loadExtension(dir), { modules: ["deps", "intel"] });
    expect(input.inputs).toEqual([{ name: "intel", errors: [] }]);
    const versions = input.observations.filter((item) => item.kind === "dependency-version");
    expect(versions).toHaveLength(3);
    const locations = versions.map((item) => item.location);
    expect(locations).toEqual(
      expect.arrayContaining([
        { file: "package-lock.json", pointer: "/packages/node_modules~1@example~1lib/version" },
        { file: path + "/package.json", pointer: "/version" },
        {
          file: "npm-shrinkwrap.json",
          pointer: "/dependencies/outer/dependencies/@example~1lib/version",
        },
      ]),
    );
    for (const item of versions) expect(item).toMatchObject({ name, version });
    const report = await detectFromFeatures(input, { intel: "none" });
    expect(report.observations).toEqual((await detectFromFeatures(input)).observations);
    expect(report.metadata.coverage.completedModules).toEqual(["deps"]);
    expect(report.metadata.coverage.skippedModules).toContain("intel");
    expect(report.inventory.find((item) => item.name === "Intel")?.status).toBe("skipped");
    expect(report.findings).toEqual([]);
  });

  it("preserves partial evidence and coverage independently of filtered parse findings", async () => {
    await using root = await mkdtempDisposable(join(tmpdir(), "vsix-partial-"));
    await writeFile(join(root.path, "package.json"), JSON.stringify(identity));
    await writeFile(join(root.path, "package-lock.json"), "{");
    await writeFile(
      join(root.path, "npm-shrinkwrap.json"),
      JSON.stringify({ dependencies: { lib: { version: "2" } } }),
    );
    await writeFile(join(root.path, "file.js"), "fetch(url); const bad;");
    const input = extractFeatures(await loadExtension(root.path), {
      modules: ["manifest", "ast", "deps", "intel"],
    });
    const result = await detectFromFeatures(input, { severity: "critical" });
    expect(result.metadata.coverage).toEqual(input.coverage);
    expect(input.coverage).toMatchObject({
      degraded: true,
      completedModules: ["manifest"],
      incompleteModules: ["deps", "intel", "ast"],
    });
    expect(input.coverage.warnings).toHaveLength(2);
    const saved = JSON.parse(JSON.stringify(input)) as Evidence;
    const replay = await detectFromFeatures(saved, { modules: ["deps"] });
    expect(replay.metadata.coverage.incompleteModules).toEqual(["deps"]);
    expect(replay.inventory.find((item) => item.name === "Deps")?.status).toBe("incomplete");
    expect(replay.inventory.find((item) => item.name === "AST")?.status).toBe("skipped");
    expect(replay.metadata.coverage.warnings).toEqual(input.coverage.warnings);
    const fullReplay = await detectFromFeatures(saved, { severity: "critical" });
    expect(fullReplay.metadata.coverage).toEqual(result.metadata.coverage);
    expect(fullReplay.findings).toEqual(result.findings);
    expect(result.findings).toEqual([]);
    expect(
      result.observations.filter((item) => item.kind !== "file-hash").map((item) => item.kind),
    ).toEqual(["dependency-version", "network-request"]);
    await expect(detectFromFeatures(input, { modules: ["telemetry"] })).rejects.toThrow(
      "not extracted",
    );
  });

  it("replays package intelligence with saved errors and datasets supplied after extraction", async () => {
    await using zoo = await mkdtempDisposable(join(tmpdir(), "vsix-intel-data-"));
    vi.stubEnv("VSIX_AUDIT_ZOO_PATH", zoo.path);
    const pkg = makeContents(
      {
        "main.js": 'require("imported/subpath");',
        "package-lock.json": "null",
        "npm-shrinkwrap.json": JSON.stringify({ dependencies: { lib: { version: "1.0.0" } } }),
        "node_modules/lib/package.json": JSON.stringify({ name: "lib", version: "1.0.0" }),
        "node_modules/broken/package.json": "[]",
      },
      {
        ...identity,
        displayName: "Different display name",
        description: "unrelated manifest field",
        dependencies: { declared: "^2" },
      },
    );
    const live = extractFeatures(pkg, { modules: ["intel"] });
    const encoded = JSON.stringify(live);
    const saved = JSON.parse(encoded) as Evidence;
    expect(encoded).not.toContain("unrelated manifest field");
    expect(saved.inputs).toEqual([
      {
        name: "intel",
        errors: [
          { file: "package-lock.json", error: "Expected a JSON object" },
          { file: "node_modules/broken/package.json", error: "Expected a JSON object" },
        ],
      },
    ]);
    pkg.files.clear();
    const offline = await detectFromFeatures(saved, { intel: "none" });
    expect(offline.findings).toEqual([]);
    expect(offline.metadata.coverage.skippedModules).toContain("intel");
    expect(offline.metadata.coverage.warnings).toEqual(saved.coverage.warnings);

    await mkdir(join(zoo.path, "blocklist"));
    await mkdir(join(zoo.path, "iocs"));
    await writeFile(
      join(zoo.path, "blocklist/extensions.json"),
      JSON.stringify({
        extensions: [{ id: "test.fixture", name: "Fixture", reason: "Test", campaign: "Test" }],
      }),
    );
    await writeFile(join(zoo.path, "iocs/malicious-npm.txt"), "declared\nimported");
    await writeFile(
      join(zoo.path, "iocs/malicious-npm-versions.json"),
      JSON.stringify({
        packages: [{ name: "lib", affectedVersions: ["1.0.0"], advisory: "TEST", reason: "Test" }],
      }),
    );

    const replay = await detectFromFeatures(saved);
    expect(replay.findings).toEqual((await detectFromFeatures(live)).findings);
    expect(replay.metadata.coverage).toEqual(saved.coverage);
    expect(replay.metadata.coverage.incompleteModules).toEqual(["intel"]);
    expect(replay.findings).toMatchObject([
      { id: "BLOCKLIST_MATCH", metadata: { blocklistEntry: "test.fixture" } },
      { id: "MALICIOUS_NPM_PACKAGE", metadata: { package: "declared" } },
      {
        id: "MALICIOUS_NPM_PACKAGE",
        metadata: { package: "imported" },
        location: { file: "main.js" },
      },
      {
        id: "MALICIOUS_NPM_PACKAGE_VERSION",
        metadata: { package: "lib", evidenceSource: "bundled-node-module" },
      },
      {
        id: "PARSE_FAILURE_PACKAGE_LOCK",
        location: { file: "package-lock.json" },
        metadata: { error: "Expected a JSON object" },
      },
    ]);
  });

  it("reruns all IOC checks from saved evidence after the source is gone", async () => {
    await using zoo = await mkdtempDisposable(join(tmpdir(), "vsix-ioc-data-"));
    vi.stubEnv("VSIX_AUDIT_ZOO_PATH", zoo.path);
    const wallet = "0x1234567890abcdef1234567890abcdef12345678";
    let saved: Evidence;
    {
      await using root = await mkdtempDisposable(join(tmpdir(), "vsix-ioc-source-"));
      await writeFile(join(root.path, "package.json"), JSON.stringify(identity));
      await writeFile(
        join(root.path, "main.js"),
        [
          "// Example.invalid example.invalid",
          "// 127.0.0.1",
          "// https://api.github.com/repos/example/project",
          wallet,
        ].join("\n"),
      );
      await writeFile(join(root.path, "icon.png"), Buffer.from("\xff\x008.8.8.8", "latin1"));
      const input = extractFeatures(await loadExtension(root.path), { modules: ["ioc"] });
      saved = JSON.parse(JSON.stringify(input)) as Evidence;
    }
    expect(saved).not.toHaveProperty("contents");
    expect(saved.observations).toContainEqual({
      kind: "domain-candidate",
      value: "example.invalid",
      count: 2,
      location: { file: "main.js", line: 1, column: 4 },
    });
    expect(saved.observations).toContainEqual({
      kind: "ip-candidate",
      value: "127.0.0.1",
      count: 1,
      location: { file: "main.js", line: 2, column: 4 },
    });
    expect(saved.observations.filter((item) => item.kind === "github-account")).toMatchObject([
      { value: "example", matched: "api.github.com/repos/example/" },
    ]);
    expect(await detectIocs(saved, "none")).toMatchObject([{ id: "CRYPTO_WALLET_DETECTED" }]);

    const script = saved.observations.find(
      (item) => item.kind === "file-hash" && item.location.file === "main.js",
    );
    if (script?.kind !== "file-hash") throw new Error("Missing script hash");
    const iocs = join(zoo.path, "iocs");
    await mkdir(iocs);
    await writeFile(join(iocs, "hashes.txt"), script.sha256);
    await writeFile(join(iocs, "c2-domains.txt"), "example.invalid");
    await writeFile(join(iocs, "c2-ips.txt"), "127.0.0.1\n8.8.8.8");
    await writeFile(join(iocs, "github-c2.txt"), "example");
    await writeFile(join(iocs, "wallets.txt"), "ETH " + wallet);
    await writeFile(join(iocs, "blockchain-extensions.txt"), "");
    expect(await detectIocs(saved)).toMatchObject([
      { id: "KNOWN_C2_DOMAIN", location: { file: "main.js", line: 1 } },
      { id: "KNOWN_C2_IP", location: { file: "icon.png", byteOffset: 2 } },
      { id: "KNOWN_GITHUB_C2", location: { file: "main.js", line: 3 } },
      { id: "KNOWN_MALWARE_HASH", location: { file: "main.js" } },
      { id: "KNOWN_MALWARE_WALLET", location: { file: "main.js", line: 4 } },
    ]);
  });

  it("rejects replay when IOC coverage is missing or incomplete", async () => {
    const saved = extractFeatures(await loadExtension(fixture), { modules: ["ast"] }).toJSON();
    await expect(detectIocs(saved)).rejects.toThrow("IOC extraction was skipped or incomplete");
    const incomplete = {
      ...saved,
      coverage: { ...saved.coverage, incompleteModules: ["ioc" as const] },
    };
    await expect(detectIocs(incomplete)).rejects.toThrow(
      "IOC extraction was skipped or incomplete",
    );
  });

  it("clips both AST context edges before adding ellipses and preserves the call location", async () => {
    const before = "1234567*/";
    const after = "; //".padEnd(29, "x");
    const source = `/*😀${before}eval(value)${after}😀`;
    const input = extractFeatures(makeContents({ "main.js": source }), { modules: ["ast"] });
    const saved = JSON.parse(JSON.stringify(input)) as Evidence;
    const snippet = `...${before}eval(value)${after}...`;
    expect(saved.inputs).toMatchObject([
      { name: "ast", scripts: [{ expressions: [{ snippet }] }] },
    ]);
    expect((await detectFromFeatures(saved)).findings).toMatchObject([
      {
        id: "AST_EVAL_DYNAMIC",
        location: { line: 1, column: source.indexOf("eval") + 1 },
        metadata: { codeSnippet: snippet },
      },
    ]);
  });

  it("keeps whole characters at the final AST snippet limit including the prefix", async () => {
    const call = "eval(value /*".padEnd(86, "x");
    const source = " ".repeat(11) + call + "😀*/)";
    const input = extractFeatures(makeContents({ "main.js": source }), { modules: ["ast"] });
    expect((await detectFromFeatures(input)).findings).toMatchObject([
      { metadata: { codeSnippet: "..." + " ".repeat(10) + call } },
    ]);
  });

  it("clips Unicode context at character boundaries without changing match offsets", () => {
    const source = "𝕏" + "x".repeat(19) + "\u202e" + "y".repeat(19) + "𝕐";
    const { observations } = extractFeatures(makeContents({ "main.js": source }), {
      modules: ["obfuscation"],
    });
    const row = observations.find((o) => o.kind === "unicode" && o.pattern === "bidi");
    expect(row).toMatchObject({
      location: { line: 1, column: 22 },
      snippet: "..." + "x".repeat(19) + "\u202e" + "y".repeat(19) + "...",
      occurrences: [{ index: 21, matched: "\u202e" }],
    });
  });

  it("retains hash and Unicode evidence below reporting thresholds without IOC datasets", async () => {
    await using root = await mkdtempDisposable(join(tmpdir(), "vsix-text-"));
    await writeFile(join(root.path, "package.json"), JSON.stringify(identity));
    await writeFile(join(root.path, "main.js"), "// x\u200By");
    const pkg = await loadExtension(root.path);
    const input = extractFeatures(pkg, { modules: ["obfuscation", "ioc"] });
    const result = await detectFromFeatures(input, { intel: "none" });
    expect(result.findings).toEqual([]);
    expect(result.observations).toContainEqual(
      expect.objectContaining({
        kind: "unicode",
        pattern: "zero-width",
        count: 1,
        location: { file: "main.js", line: 1, column: 5 },
      }),
    );
    const script = pkg.artifacts?.find((entry) => entry.path === "main.js");
    expect(result.observations).toContainEqual({
      kind: "file-hash",
      size: script?.size,
      sha256: script?.sha256,
      location: { file: "main.js" },
    });
  });

  it("keeps text references distinct from calls without requiring a detector match", async () => {
    await using root = await mkdtempDisposable(join(tmpdir(), "vsix-references-"));
    await writeFile(join(root.path, "package.json"), JSON.stringify(identity));
    await writeFile(join(root.path, "main.js"), "// spawn\n// https://example.invalid/path");
    const result = await scanExtension(root.path, {
      ...options,
      modules: ["execution", "ast", "telemetry"],
    });
    expect(result.findings).toEqual([]);
    expect(result.observations.filter((item) => item.kind !== "file-hash")).toEqual([
      {
        kind: "execution-reference",
        pattern: "process",
        matched: "spawn",
        callLike: false,
        location: { file: "main.js", line: 1, column: 4, start: 3, end: 8 },
      },
      {
        kind: "url-reference",
        url: "https://example.invalid/path",
        location: { file: "main.js", line: 2, column: 4, start: 12, end: 40 },
      },
    ]);
  });
});

describe("selected detection datasets", () => {
  it("does not read datasets for AST or generic checks", async () => {
    await using root = await mkdtempDisposable(join(tmpdir(), "vsix-no-data-"));
    vi.stubEnv("VSIX_AUDIT_ZOO_PATH", root.path);
    for (const intel of ["none", "local"] as const) {
      const scan = await scanExtension(fixture, { ...options, modules: ["ast"], intel });
      expect(scan.observations.filter((item) => "api" in item)).toHaveLength(7);
      expect(scan.observations.filter((item) => item.kind === "file-hash")).toHaveLength(2);
      expect(scan.findings).toEqual([]);
    }
    const generic = await scanExtension(fixture, {
      ...options,
      modules: ["manifest", "execution", "deps", "intel", "ioc", "obfuscation"],
      intel: "none",
    });
    expect(generic.metadata.coverage.skippedModules).toContain("intel");
    for (const name of ["intel", "ioc", "telemetry"] as const) {
      await expect(scanExtension(fixture, { ...options, modules: [name] })).rejects.toThrow(
        "Cannot load detection dataset",
      );
    }
  });

  const groups: [ModuleName, string[]][] = [
    [
      "intel",
      ["blocklist/extensions.json", "iocs/malicious-npm.txt", "iocs/malicious-npm-versions.json"],
    ],
    [
      "ioc",
      [
        "iocs/hashes.txt",
        "iocs/c2-domains.txt",
        "iocs/c2-ips.txt",
        "iocs/wallets.txt",
        "iocs/blockchain-extensions.txt",
        "iocs/github-c2.txt",
      ],
    ],
    ["telemetry", ["telemetry/known-services.txt"]],
  ];
  it.each(groups)("only requires datasets used by %s", async (name, files) => {
    await using root = await mkdtempDisposable(join(tmpdir(), "vsix-data-"));
    for (const file of files) await cp(join(bundled, file), join(root.path, file));
    vi.stubEnv("VSIX_AUDIT_ZOO_PATH", root.path);
    const scan = await scanExtension(fixture, {
      ...options,
      modules: [name],
      intel: name === "telemetry" ? "none" : "local",
    });
    expect(scan.metadata.coverage.completedModules).toEqual([name]);
  });
});
