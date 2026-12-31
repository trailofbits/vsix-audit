import { describe, expect, it } from "vitest";
import { makeContents } from "#internal/test-support/fixtures.js";
import {
  detectFromFeatures,
  extractFeatures,
  type Evidence,
  type ScanResult,
} from "#internal/scanner/index.js";

describe("manifest observations", () => {
  it("replays every manifest check from declarations and observations alone", async () => {
    const pkg = makeContents(
      {},
      {
        activationEvents: ["*", "onStartupFinished"],
        extensionDependencies: ["ms-vscode-remote.remote-ssh"],
        main: "./node.js",
        browser: "./web.js",
        contributes: {
          themes: [{ label: "Light" }, { label: "Dark" }],
          iconThemes: [{ label: "Icons" }],
          commands: [{ command: "unrelated.command" }],
        },
      },
    );
    const features = extractFeatures(pkg, { modules: ["manifest"] });
    const live = await detectFromFeatures(features);
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    expect(saved.coverage.completedModules).toEqual(["manifest"]);
    expect(saved.inputs).toEqual([]);
    expect(saved.manifest).not.toHaveProperty("contributes");
    expect(saved.observations).toEqual([
      {
        kind: "theme-contributions",
        themes: 2,
        iconThemes: 1,
        location: { file: "package.json", pointer: "/contributes" },
      },
      {
        kind: "node-entry-point",
        path: "./node.js",
        location: { file: "package.json", pointer: "/main" },
      },
      {
        kind: "web-entry-point",
        path: "./web.js",
        location: { file: "package.json", pointer: "/browser" },
      },
    ]);
    const replay = await detectFromFeatures(saved);
    expect(replay.findings).toEqual(live.findings);
    expect(replay.metadata.coverage).toEqual(live.metadata.coverage);
    expect(replay.findings.map((item) => item.id).sort()).toEqual([
      "ACTIVATION_STARTUP",
      "ACTIVATION_WILDCARD",
      "REMOTE_DEPENDENCY",
      "THEME_WITH_CODE",
    ]);
    expect(replay.findings.find((item) => item.id === "THEME_WITH_CODE")).toMatchObject({
      severity: "high",
      metadata: { themes: 2, iconThemes: 1, main: "./node.js", browser: "./web.js" },
    });
  });

  it("keeps a pure theme or a standalone entry point without raising a finding", async () => {
    const theme = makeContents({}, { contributes: { themes: [{}] } });
    const code = makeContents(
      {},
      { browser: "./web.js", contributes: { themes: [], iconThemes: [] } },
    );
    const themeOnly = extractFeatures(theme, { modules: ["manifest"] });
    const codeOnly = extractFeatures(code, { modules: ["manifest"] });
    expect(themeOnly.observations).toMatchObject([
      { kind: "theme-contributions", themes: 1, iconThemes: 0 },
    ]);
    expect(codeOnly.observations).toMatchObject([{ kind: "web-entry-point", path: "./web.js" }]);
    expect((await detectFromFeatures(themeOnly)).findings).toEqual([]);
    expect((await detectFromFeatures(codeOnly)).findings).toEqual([]);
    expect(extractFeatures(code, { modules: ["ast"] }).observations).toEqual([]);
  });

  it("flags an icon theme with only a web entry point and ignores empty paths", async () => {
    const run = (browser: string): Promise<ScanResult> =>
      detectFromFeatures(
        extractFeatures(makeContents({}, { browser, contributes: { iconThemes: [{}] } }), {
          modules: ["manifest"],
        }),
      );
    expect((await run("./web.js")).findings).toMatchObject([
      { id: "THEME_WITH_CODE", metadata: { themes: 0, iconThemes: 1, browser: "./web.js" } },
    ]);
    expect((await run("")).findings).toEqual([]);
  });
});
