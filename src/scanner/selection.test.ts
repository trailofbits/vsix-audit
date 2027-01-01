import { createHash } from "node:crypto";
import { mkdtempDisposable, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeContents } from "#internal/test-support/fixtures.js";
import {
  detectFromFeatures,
  detectIocs,
  extractFeatures,
  loadExtension,
  MODULE_NAMES,
  type Evidence,
} from "#internal/scanner/index.js";
import * as dependencies from "#internal/scanner/extractors/dependencies.js";
import * as zoo from "#internal/scanner/loaders/zoo.js";
import * as utils from "#internal/scanner/utils.js";

const modules = MODULE_NAMES.filter((name) => name !== "yara");

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("selected extraction and replay", () => {
  it("retains only package metadata and hashes with an empty selection", async () => {
    const pkg = makeContents(
      { "main.js": 'require("lib"); eval(x);', "package-lock.json": "{" },
      { main: "main.js" },
    );
    const features = extractFeatures(pkg, { modules: [] });
    expect(features.manifest.main).toBe("main.js");
    expect(features.coverage.skippedModules).toEqual(MODULE_NAMES);
    expect(features.coverage.warnings).toEqual([]);
    expect(features.observations.map((item) => item.kind)).toEqual(["file-hash", "file-hash"]);
    expect(features.inputs).toEqual([]);
    expect(pkg.stringContents).toBeUndefined();
    const { inventory } = await detectFromFeatures(features);
    expect(inventory.map((check) => check.name.toLowerCase())).toEqual(MODULE_NAMES);
    for (const check of inventory) {
      expect(check.status).toBe("skipped");
      expect(check).not.toHaveProperty("enabled");
      expect(check).not.toHaveProperty("filesExamined");
      expect(check).not.toHaveProperty("rulesApplied");
    }
    const full = extractFeatures(pkg);
    expect((await detectFromFeatures(full, { modules: [] })).inventory).toEqual(inventory);
  });

  it.each(modules)(
    "records %s even with no matches and refuses every unselected check",
    async (name) => {
      const features = extractFeatures(makeContents({}), { modules: [name, name] });
      const saved = JSON.parse(JSON.stringify(features)) as Evidence;
      expect(saved.observations).toEqual([]);
      expect(saved.coverage.completedModules).toEqual([name]);
      expect(saved.coverage.skippedModules).toEqual(MODULE_NAMES.filter((other) => other !== name));
      const report = await detectFromFeatures(saved, { modules: [name] });
      expect(report.metadata.coverage.completedModules).toEqual([name]);
      expect(report.inventory.map((check) => [check.name.toLowerCase(), check.status])).toEqual(
        MODULE_NAMES.map((other) => [other, other === name ? "completed" : "skipped"]),
      );
      for (const missing of modules) {
        if (missing === name) continue;
        await expect(detectFromFeatures(saved, { modules: [missing] })).rejects.toThrow(
          `Module ${missing} was not extracted`,
        );
      }
    },
  );

  it("checks the entire selection before allowing a network lookup", async () => {
    const fetch = vi.fn<typeof globalThis.fetch>();
    vi.stubGlobal("fetch", fetch);
    const features = extractFeatures(makeContents({}, { repository: "example/source" }), {
      modules: ["repository"],
    });
    await expect(
      detectFromFeatures(features, { modules: ["repository", "execution"] }),
    ).rejects.toThrow("Module execution was not extracted");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("uses coverage even when an older input contains a name-only entry", async () => {
    const features = extractFeatures(makeContents({}), { modules: ["execution"] });
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    expect(saved.inputs).toEqual([]);
    // Older evidence included redundant entries. A marker alone cannot enable a detector.
    const prior = JSON.parse(
      JSON.stringify({ ...saved, inputs: [{ name: "execution" }, { name: "deps" }] }),
    ) as Evidence;
    expect((await detectFromFeatures(prior)).metadata.coverage.completedModules).toEqual([
      "execution",
    ]);
    await expect(detectFromFeatures(prior, { modules: ["deps"] })).rejects.toThrow(
      "Module deps was not extracted",
    );
  });

  it.each([
    "coverage",
    "observations",
    "manifest",
    "inputs",
    "extension",
    "archiveWarnings",
    "filesExamined",
  ])("rejects missing %s before replay", async (key) => {
    const saved = extractFeatures(makeContents({}), { modules: ["ioc"] }).toJSON();
    Reflect.deleteProperty(saved, key);
    await expect(detectFromFeatures(saved)).rejects.toThrow("Missing detector inputs");
  });

  it.each([
    ["ast", "scripts"],
    ["intel", "errors"],
    ["obfuscation", "execution"],
    ["repository", "warnings"],
    ["telemetry", "data"],
  ] as const)("checks for saved %s data before loading datasets", async (name, field) => {
    const read = vi.spyOn(zoo, "loadIocData");
    const modules = ["ioc", name, "manifest"] as const;
    const saved = extractFeatures(makeContents({}), { modules: [...modules] }).toJSON();
    const input = saved.inputs[0];
    if (!input) throw new Error("Missing test input");
    Reflect.deleteProperty(input, field);
    await expect(detectFromFeatures(saved, { modules: [...modules] })).rejects.toThrow(
      `Missing saved inputs for ${name}`,
    );
    expect(read).not.toHaveBeenCalled();
    const report = await detectFromFeatures(saved, { modules: ["manifest"] });
    expect(report.metadata.coverage.completedModules).toEqual(["manifest"]);
  });

  it("extracts the version inventory once for deps, intel or both, and skips it otherwise", () => {
    const read = vi.spyOn(dependencies, "extractDependencies");
    const pkg = makeContents({
      "main.js": 'require("lib");',
      "package-lock.json": "{",
      "node_modules/lib/package.json": '{"name":"lib","version":"1.0.0"}',
    });
    extractFeatures(pkg, {
      modules: modules.filter((name) => name !== "intel" && name !== "deps"),
    });
    expect(read).not.toHaveBeenCalled();
    for (const selected of [["deps"], ["intel"], ["deps", "intel"]] as const) {
      read.mockClear();
      const features = extractFeatures(pkg, { modules: [...selected] });
      expect(read).toHaveBeenCalledOnce();
      expect(
        features.observations.filter((item) => item.kind !== "file-hash").map((item) => item.kind),
      ).toEqual(["import-reference", "dependency-version"]);
      expect(features.coverage.incompleteModules).toEqual(selected);
      expect(features.coverage.warnings).toHaveLength(1);
    }
  });

  it("does not enable intel just because deps collected imports and versions", async () => {
    const pkg = makeContents({
      "main.js": 'require("lib");',
      "node_modules/lib/package.json": '{"name":"lib","version":"1.0.0"}',
    });
    const saved = extractFeatures(pkg, { modules: ["deps"] }).toJSON();
    const load = vi.spyOn(zoo, "loadPackageIntel");
    await expect(detectFromFeatures(saved, { modules: ["intel"] })).rejects.toThrow(
      "Module intel was not extracted",
    );
    expect(load).not.toHaveBeenCalled();
  });

  it.each(["directory", "archive"])(
    "records hashes once across scans of a %s without enabling IOC checks",
    async (source) => {
      await using root = await mkdtempDisposable(join(tmpdir(), "vsix-selection-"));
      await writeFile(join(root.path, "package.json"), '{"name":"fixture","version":"1.0.0"}');
      await writeFile(join(root.path, "main.js"), "const value = 42;");
      await writeFile(join(root.path, "bytes.bin"), Buffer.from([0, 0xff, 0xc3, 0x28]));
      const archive = join(import.meta.dirname, "../../test-corpus/behavior/fixture.vsix");
      const hash = vi.spyOn(utils, "computeSha256");
      const pkg = await loadExtension(source === "archive" ? archive : root.path);
      const load = vi.spyOn(zoo, "loadIocData");
      const expected = Array.from(pkg.files, ([file, bytes]) => ({
        kind: "file-hash",
        location: { file },
        sha256: createHash("sha256").update(bytes).digest("hex"),
        size: bytes.length,
      }));
      const manifest = extractFeatures(pkg, { modules: ["manifest"] });
      const saved = JSON.parse(JSON.stringify(manifest)) as Evidence;
      expect(saved.observations.filter((item) => item.kind === "file-hash")).toEqual(expected);
      expect(saved.coverage.skippedModules).toContain("ioc");
      const report = await detectFromFeatures(saved);
      expect(report.metadata.coverage.completedModules).toEqual(["manifest"]);
      await expect(detectIocs(saved)).rejects.toThrow("IOC extraction was skipped");
      await expect(detectFromFeatures(saved, { modules: ["ioc"] })).rejects.toThrow(
        "Module ioc was not extracted",
      );
      expect(load).not.toHaveBeenCalled();

      const withIoc = extractFeatures(pkg, { modules: ["ioc"] });
      expect(withIoc.observations.filter((item) => item.kind === "file-hash")).toEqual(expected);
      expect(hash).toHaveBeenCalledTimes(pkg.files.size);
    },
  );

  it("counts eligible files during extraction, including files with zero matches", () => {
    const pkg = makeContents({ "a.js": "", "b.ts": "", "c.sh": "", "d.md": "", "e.png": "" });
    const features = extractFeatures(pkg, {
      modules: ["execution", "obfuscation", "telemetry", "ast"],
    });
    expect(features.filesExamined).toEqual({ execution: 3, obfuscation: 4, telemetry: 2, ast: 2 });
  });
});
