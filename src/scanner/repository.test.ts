import { mkdtempDisposable, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Command } from "commander";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  detectFromFeatures,
  extractFeatures,
  scanExtension,
  scanPaths,
  type Evidence,
} from "#internal/scanner/index.js";
import { makeContents } from "#internal/test-support/fixtures.js";
import type { ScanOptions } from "#internal/scanner/types.js";
import {
  configureScanOptions,
  hasCoverageExitFailure,
  parseScanOptions,
} from "#internal/scan-options.js";
import type { CliScanOptions } from "#internal/scan-options.js";

const fetchMock = vi.fn<typeof fetch>();
const options: ScanOptions = { severity: "low", output: "json" };
async function writeExtension(path: string): Promise<void> {
  await writeFile(
    join(path, "package.json"),
    JSON.stringify({
      name: "fixture",
      publisher: "test",
      version: "1.0.0",
      repository: "example/source",
    }),
  );
}

beforeEach(() => {
  fetchMock.mockReset();
  fetchMock.mockImplementation(async (): Promise<Response> =>
    Response.json([{ sha: "a".repeat(40) }]),
  );
  vi.stubGlobal("fetch", fetchMock);
  vi.stubEnv("GITHUB_TOKEN", "");
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("repository scan selection", () => {
  it("keeps default scans offline", async () => {
    await using root = await mkdtempDisposable(join(tmpdir(), "vsix-repository-offline-"));
    await writeExtension(root.path);
    const result = await scanExtension(root.path, options);
    expect(result.inventory.find((entry) => entry.name === "Repository")?.status).toBe("skipped");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each<ScanOptions>([
    { ...options, checkRepository: true },
    { ...options, modules: ["repository"] },
  ])("runs repository checks when explicitly requested", async (selection) => {
    await using root = await mkdtempDisposable(join(tmpdir(), "vsix-repository-enabled-"));
    await writeExtension(root.path);
    const result = await scanExtension(root.path, selection);
    expect(result.inventory).toContainEqual({
      name: "Repository",
      status: "completed",
      description: "Opt-in source repository accessibility and empty-repository checks",
    });
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it("makes failed repository lookups explicit coverage failures under strict mode", async () => {
    await using root = await mkdtempDisposable(join(tmpdir(), "vsix-repository-failure-"));
    await writeExtension(root.path);
    fetchMock.mockResolvedValue(new Response(null, { status: 503 }));
    const selection: ScanOptions = { ...options, modules: ["repository"], strict: true };
    const result = await scanExtension(root.path, selection);
    expect(result.findings).toEqual([]);
    expect(result.metadata.coverage).toMatchObject({
      degraded: true,
      incompleteModules: ["repository"],
    });
    expect(result.inventory.find((entry) => entry.name === "Repository")?.status).toBe(
      "incomplete",
    );
    expect(hasCoverageExitFailure(result, selection)).toBe(true);
  });

  it("shares repository lookups across concurrent batch scans", async () => {
    await using first = await mkdtempDisposable(join(tmpdir(), "vsix-repository-batch-"));
    await using second = await mkdtempDisposable(join(tmpdir(), "vsix-repository-batch-"));
    await Promise.all([writeExtension(first.path), writeExtension(second.path)]);
    const result = await scanPaths([first.path, second.path], {
      ...options,
      modules: ["repository"],
    });
    expect(result.errors).toEqual([]);
    expect(result.results).toHaveLength(2);
    expect(fetchMock).toHaveBeenCalledOnce();
  });
});

describe("repository replay", () => {
  const selection = { modules: ["repository" as const] };

  it("reports missing declarations only when extraction succeeded", async () => {
    const input = extractFeatures(makeContents({}), selection);
    const saved = JSON.parse(JSON.stringify(input)) as Evidence;
    const report = await detectFromFeatures(saved, selection);
    expect(report.findings).toMatchObject([{ id: "REPOSITORY_LINK_MISSING" }]);
    expect(report.metadata.coverage.completedModules).toEqual(["repository"]);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    makeContents({}, { repository: "https://gitlab.com/example/private-source" }),
    makeContents({}, { repository: { url: false } }),
    makeContents(
      {},
      { repository: "https://user:example-token@github.com/example/private-source" },
    ),
    makeContents({ "extension.vsixmanifest": "<PackageManifest>" }),
  ])("preserves incomplete repository coverage without leaking the declaration", async (pkg) => {
    const input = extractFeatures(pkg, selection);
    const encoded = JSON.stringify(input);
    expect(encoded).not.toContain("example-token");
    expect(encoded).not.toContain("private-source");
    const saved = JSON.parse(encoded) as Evidence;
    expect(saved.observations.filter((item) => item.kind === "repository-link")).toEqual([]);
    expect(saved.coverage.warnings).toHaveLength(1);
    expect(saved.inputs).toEqual([{ name: "repository", warnings: saved.coverage.warnings }]);
    const report = await detectFromFeatures(saved, selection);
    expect(report.findings).toEqual([]);
    expect(report.metadata.coverage).toEqual(saved.coverage);
    expect(report.metadata.coverage.incompleteModules).toEqual(["repository"]);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("checks a valid VSIX link even when the package link is unsupported", async () => {
    const field = "Microsoft.VisualStudio.Services.Links.Source";
    const xml = `<PackageManifest><Metadata><Properties>
      <Property Id="${field}" Value="https://github.com/Example/Source.git.git?token=example-token"/>
      </Properties></Metadata></PackageManifest>`;
    const pkg = makeContents(
      { "extension.vsixmanifest": xml },
      { repository: "https://gitlab.com/example/source" },
    );
    const input = extractFeatures(pkg, selection);
    const encoded = JSON.stringify(input);
    expect(encoded).not.toContain("example-token");
    const saved = JSON.parse(encoded) as Evidence;
    expect(saved.observations.filter((item) => item.kind === "repository-link")).toEqual([
      {
        kind: "repository-link",
        value: "https://github.com/example/source.git",
        location: { file: "extension.vsixmanifest", field },
      },
    ]);
    pkg.files.clear();
    fetchMock.mockResolvedValueOnce(Response.json([]));
    const report = await detectFromFeatures(saved, selection);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0]?.[0]).toEqual(
      new URL("https://api.github.com/repos/example/source.git/commits?per_page=1"),
    );
    expect(report.findings).toMatchObject([
      {
        id: "REPOSITORY_EMPTY",
        location: { file: "extension.vsixmanifest" },
        metadata: { field },
      },
    ]);
    expect(report.metadata.coverage.incompleteModules).toEqual(["repository"]);
    expect(report.metadata.coverage.warnings).toHaveLength(1);
  });

  it("rejects a modified repository URL before any network request", async () => {
    const input = extractFeatures(makeContents({}, { repository: "example/source" }), selection);
    const saved = JSON.parse(JSON.stringify(input)) as Evidence;
    const link = saved.observations[0];
    if (link?.kind !== "repository-link") throw new Error("Missing repository observation");
    link.value = "https://example.invalid/example/source";
    const report = await detectFromFeatures(saved, selection);
    expect(report.findings).toEqual([]);
    expect(report.metadata.coverage.incompleteModules).toEqual(["repository"]);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("repository CLI options", () => {
  it("passes --check-repository through the shared CLI parser", () => {
    const command = configureScanOptions(new Command()).exitOverride();
    command.parse(["node", "test", "--check-repository"]);
    expect(parseScanOptions(command.opts<CliScanOptions>())).toMatchObject({
      checkRepository: true,
    });
  });

  it("disables repository lookups unless requested", () => {
    const command = configureScanOptions(new Command()).exitOverride();
    command.parse(["node", "test"]);
    expect(parseScanOptions(command.opts<CliScanOptions>())).toMatchObject({
      checkRepository: false,
    });
  });

  it("rejects a repository flag excluded by the module filter", () => {
    expect(() =>
      parseScanOptions({
        ...options,
        checkRepository: true,
        module: "ast",
      }),
    ).toThrow("module filter excludes repository");
  });
});
