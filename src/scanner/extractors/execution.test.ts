import { describe, expect, it } from "vitest";
import { makeContents } from "#internal/test-support/fixtures.js";
import { detectFromFeatures, extractFeatures, type Evidence } from "#internal/scanner/index.js";

describe("execution observations", () => {
  const startup = { activationEvents: ["onStartupFinished"] };

  it("requires a call through the matching Webpack loader and external ID", async () => {
    const bundle = (use: string): string =>
      [
        "const table = {",
        '  7(m) { m.exports = require("node:child_process"); },',
        '  8: m => { "use strict"; m.exports = require("other"); },',
        `  9(m, exports, get) { ${use} }`,
        "};",
        "function load(id) { const m = {exports:{}};",
        "  return table[id].call(m.exports, m, m.exports, load), m.exports; }",
      ].join("\n");
    const yes = bundle('const p = get(7); (0, p.spawn)("git")') + '\n(0, load(7).exec)("git");';
    const no = bundle(
      [
        "const p = get(8); (0, p.spawn)(cmd);",
        "function f(get) { (0, get(7).spawn)(cmd); }",
        "(0, unrelated(7).exec)(cmd);",
      ].join("\n"),
    );
    const shadowed = yes.replace("const m =", "const table = other; const m =");
    const pkg = makeContents(
      { "other.js": no, "shadowed.js": shadowed, "launch.js": yes },
      startup,
    );
    const evidence = extractFeatures(pkg, { modules: ["execution"] });
    expect(evidence.observations.filter((o) => o.kind === "process-execution")).toMatchObject([
      { api: "child_process.spawn", location: { file: "launch.js", line: 4 } },
      { api: "child_process.exec", location: { file: "launch.js", line: 8 } },
    ]);
    expect((await detectFromFeatures(evidence)).findings).toMatchObject([
      { id: "STARTUP_EXECUTION_CHAIN", location: { file: "launch.js", line: 4 } },
    ]);
  });

  it.each([
    'import type { spawn } from "child_process"; (0, spawn)(cmd);',
    'function f(require) { const cp = require("child_process"); (0, cp.spawn)(cmd); }',
    'import { execFile as run } from "node:child_process"; pass(run)(cmd);',
    'const {exec} = require("child_process"); const run = require("util").promisify(exec);',
  ])("does not mistake import syntax or a callback for a launch: %s", async (source) => {
    const pkg = makeContents({ "index.ts": source }, startup);
    const evidence = extractFeatures(pkg, { modules: ["execution", "ast"] });
    expect(evidence.observations.filter((o) => o.kind === "process-execution")).toEqual([]);
    expect((await detectFromFeatures(evidence)).findings).toEqual([]);
  });

  it.each([
    'const cp = wrap(require("child_process"));\ncp.spawn(cmd);',
    'const cp = require("child_process");\nconst exec = opts.exec ?? cp.exec; exec(cmd);',
  ])("labels unresolved direct calls as text evidence: %s", async (source) => {
    const pkg = makeContents({ "main.js": source }, startup);
    const evidence = extractFeatures(pkg, { modules: ["execution"] });
    expect(evidence.observations.some((o) => o.kind === "process-execution")).toBe(false);
    expect((await detectFromFeatures(evidence)).findings).toMatchObject([
      { id: "STARTUP_EXECUTION_CHAIN", location: { line: 2 }, metadata: { evidence: "text" } },
    ]);
  });

  it("prefers a resolved launch to an earlier regex match in the same file", async () => {
    const source = [
      "const pattern = /ok/; pattern.exec(text);",
      'const cp = require("child_process");',
      '(0, cp.spawn)("git");',
    ].join("\n");
    const evidence = extractFeatures(makeContents({ "main.js": source }, startup), {
      modules: ["execution"],
    });
    expect((await detectFromFeatures(evidence)).findings).toMatchObject([
      {
        id: "STARTUP_EXECUTION_CHAIN",
        location: { line: 3, column: 1 },
        metadata: { api: "child_process.spawn" },
      },
    ]);
  });

  it.each([
    ['const cp = require("node:child_process");', '(0, cp.spawn)("git")', "spawn"],
    ['import { execSync as run } from "child_process";', '(0, run)?.("git")', "execSync"],
    ['import * as cp from "child_process";', '(cp["fork"])("worker")', "fork"],
    ['const {execFile: run} = require("child_process");', 'run("git")', "execFile"],
    [
      'const cp = require("child_process"), util = require("node:util");\n' +
        "const run = (0, util.promisify)(cp.execFile);",
      'run("git")',
      "execFile",
    ],
  ])(
    "shares resolved process calls with execution and replays %s %s",
    async (declaration, call, method) => {
      const source = `${declaration}\n  ${call};`;
      const pkg = makeContents({ "first.js": "/a/.exec(text);", "main.js": source }, startup);
      const alone = extractFeatures(pkg, { modules: ["execution"] });
      const combined = extractFeatures(pkg, { modules: ["ast", "execution"] });
      const ast = extractFeatures(pkg, { modules: ["ast"] });
      pkg.files.clear();
      const api = `child_process.${method}`;
      const location = { file: "main.js", line: source.split("\n").length, column: 3 };
      for (const evidence of [alone, combined, ast]) {
        expect(evidence.observations.filter((o) => o.kind === "process-execution")).toMatchObject([
          { api, location, snippet: call },
        ]);
      }
      expect(alone.coverage.completedModules).toEqual(["execution"]);
      expect(alone.inputs).toEqual([]);
      expect(alone.observations.some((o) => o.kind === "module-load")).toBe(false);
      for (const evidence of [alone, combined]) {
        const saved = JSON.parse(JSON.stringify(evidence)) as Evidence;
        const replay = await detectFromFeatures(saved, { modules: ["execution"] });
        expect(replay.findings).toMatchObject([
          { id: "STARTUP_EXECUTION_CHAIN", location, metadata: { api, executionKind: "process" } },
        ]);
      }
    },
  );

  it.each([
    "const alias = cp.spawn;",
    "function f(cp) { (cp.spawn)(cmd); }",
    "const unused = (0, cp.spawn);",
    "wrapper(cp.spawn)(cmd);",
    "require('util').promisify(cp.exec);",
    "const run = require('util').promisify(cp.exec);",
    "function f(cp) { (0, cp.spawn)(cmd); }",
    "const run = cp.exec; function f(run) { run(cmd); }",
    "let run = cp.spawn; run = other; (0, run)(cmd);",
    "cp.spawn = other; (0, cp.spawn)(cmd);",
    "const x = /text/; (0, x.exec)(value);",
    "(0, other.spawn)(cmd); (0, other.fork)(arg);",
    "// (0, cp.spawn)(cmd)\nconst docs = '(0, cp.exec)(arg)';",
    "require('vscode').window.createTerminal('shell');",
    "const local = { promisify: x => x }; local.promisify(cp.exec)(arg);",
  ])("does not promote a reference or unrelated call to a process launch: %s", async (body) => {
    const pkg = makeContents(
      { "main.js": `const cp = require("child_process");\n${body}` },
      startup,
    );
    const evidence = extractFeatures(pkg, { modules: ["execution"] });
    expect(evidence.coverage.incompleteModules).toEqual([]);
    expect((await detectFromFeatures(evidence)).findings).toEqual([]);
  });

  it("keeps the task priority and requires explicit startup activation", async () => {
    const files = {
      "main.js": 'const cp = require("child_process"); (0, cp.exec)("git");',
      "task.js": "vscode.tasks.executeTask(new vscode.Task());",
    };
    const scan = async (activationEvents: string[]): Promise<string[]> => {
      const pkg = makeContents(files, { activationEvents });
      const result = await detectFromFeatures(extractFeatures(pkg, { modules: ["execution"] }));
      return result.findings.map((item) => `${item.id} ${item.location?.file}`);
    };
    expect(await scan(["*"])).toEqual([]);
    expect(await scan(["onStartupFinished"])).toEqual(["STARTUP_EXECUTION_CHAIN task.js"]);
  });

  it("does not turn a truncated import list into a launch", async () => {
    const pkg = makeContents(
      {
        "main.js": 'require("other"); const { spawn } = require("child_process");',
      },
      startup,
    );
    const evidence = extractFeatures(pkg, {
      modules: ["execution"],
      observationLimits: { "import-reference": 1 },
    });
    expect(evidence.coverage.incompleteModules).toEqual(["execution"]);
    expect((await detectFromFeatures(evidence)).findings).toEqual([]);
  });

  it("reports incomplete process evidence for both consumers and keeps other files", async () => {
    const pkg = makeContents(
      {
        "broken.js": 'const cp = require("child_process"); const missing;',
        "good.js": 'const cp = require("child_process"); (0, cp.spawn)("git"); cp.exec(cmd);',
      },
      startup,
    );
    for (const modules of [["execution"], ["execution", "ast"]] as const) {
      const result = extractFeatures(pkg, {
        modules: [...modules],
        observationLimits: { "process-execution": 1 },
      });
      expect(result.coverage.incompleteModules).toEqual(modules);
      expect(result.coverage.warnings).toHaveLength(2);
      expect(result.observations.filter((o) => o.kind === "limit-exceeded")).toMatchObject([
        { observationKind: "process-execution", location: { file: "good.js" } },
      ]);
      expect((await detectFromFeatures(result)).findings).toContainEqual(
        expect.objectContaining({
          id: "STARTUP_EXECUTION_CHAIN",
          location: { file: "good.js", line: 1, column: 38 },
        }),
      );
    }
  });

  it("keeps every process name and anchors startup to the first call in an importing file", async () => {
    const source = [
      'const { spawn, execFile } = require("node:child_process");',
      "const run = spawn;",
      "spawn?. (args);",
      "execFile (cmd);",
    ].join("\n");
    const features = extractFeatures(
      makeContents({ "main.js": source }, { activationEvents: ["onStartupFinished"] }),
      { modules: ["execution"] },
    );
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    const names = saved.observations.filter((item) => item.kind === "execution-reference");
    expect(names).toMatchObject([
      { matched: "spawn", callLike: false, location: { line: 1, column: 9 } },
      { matched: "execFile", callLike: false, location: { line: 1, column: 16 } },
      { matched: "child_process", callLike: false, location: { line: 1 } },
      { matched: "spawn", callLike: false, location: { line: 2 } },
      { matched: "spawn", callLike: true, location: { line: 3 } },
      { matched: "execFile", callLike: true, location: { line: 4 } },
    ]);
    for (const item of names) {
      expect(source.slice(item.location.start, item.location.end)).toBe(item.matched);
    }
    expect((await detectFromFeatures(saved)).findings).toMatchObject([
      { id: "STARTUP_EXECUTION_CHAIN", location: { file: "main.js", line: 3 } },
    ]);
  });

  it("requires a process API call only in the file that imports child_process", async () => {
    const features = extractFeatures(
      makeContents(
        {
          "imported.js": 'require("child_process"); child_process(); const run = fork;',
          "other.js": "const run = fork; const start = spawn;",
        },
        { activationEvents: ["onStartupFinished"] },
      ),
      { modules: ["execution"] },
    );
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    expect(saved.observations.filter((item) => item.kind === "execution-reference")).toMatchObject([
      { matched: "child_process", callLike: false },
      { matched: "child_process", callLike: true },
      { matched: "fork", callLike: false },
      { matched: "fork", callLike: false },
      { matched: "spawn", callLike: false },
    ]);
    expect((await detectFromFeatures(saved)).findings).toMatchObject([
      { id: "STARTUP_EXECUTION_CHAIN", location: { file: "other.js" } },
    ]);
  });

  it("preserves repeated presentation assignments on the same line and across lines", async () => {
    const source = [
      "const task = new vscode.Task();",
      "task.presentationOptions.focus=!1; task.presentationOptions.focus=!1;",
      "task.presentationOptions.echo = false;",
      "task.presentationOptions.reveal = vscode.TaskRevealKind.Never;",
      "task.presentationOptions.reveal=0;",
      "vscode.tasks.executeTask(task);",
    ].join("\r\n");
    const features = extractFeatures(makeContents({ "main.ts": source }), {
      modules: ["execution"],
    });
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    const assignments = saved.observations.filter(
      (item) => item.kind === "execution-reference" && item.pattern === "presentation",
    );
    expect(assignments).toMatchObject([
      { matched: "presentationOptions.focus=!1", location: { line: 2, column: 6 } },
      { matched: "presentationOptions.focus=!1", location: { line: 2, column: 41 } },
      { matched: "presentationOptions.echo = false", location: { line: 3 } },
      {
        matched: "presentationOptions.reveal = vscode.TaskRevealKind.Never",
        location: { line: 4 },
      },
      { matched: "presentationOptions.reveal=0", location: { line: 5 } },
    ]);
    for (const item of assignments) {
      if (item.kind !== "execution-reference") throw new Error("Missing execution reference");
      expect(source.slice(item.location.start, item.location.end)).toBe(item.matched);
    }
    const report = await detectFromFeatures(saved);
    expect(report.findings).toMatchObject([
      { id: "BACKGROUND_TASK_EXECUTION", location: { file: "main.ts", line: 6 } },
    ]);
    expect(report.observations).toEqual(features.observations);
  });

  it("keeps settings without matching tasks and never joins references across files", async () => {
    const features = extractFeatures(
      makeContents({
        "settings.js": "t.presentationOptions.echo=false; t.presentationOptions.focus=false;",
        "tasks.js": "executeTask(new Task()); executeTask(new Task());",
      }),
      { modules: ["execution"] },
    );
    const report = await detectFromFeatures(features);
    expect(report.findings).toEqual([]);
    expect(report.observations.filter((item) => item.kind === "execution-reference")).toMatchObject(
      [
        { pattern: "presentation", location: { file: "settings.js" } },
        { pattern: "presentation", location: { file: "settings.js" } },
        { pattern: "executeTask", location: { file: "tasks.js" } },
        { pattern: "newTask", location: { file: "tasks.js" } },
      ],
    );
  });

  it("replays GitHub and startup checks from saved observations and activation events", async () => {
    const pkg = makeContents(
      {
        "main.js": 'const cp = require("node:child_process");\ncp.spawn(args);',
        "command.js": '"npx github:example/tools#1234567";',
      },
      { activationEvents: ["onStartupFinished"], description: "private manifest field" },
    );
    const features = extractFeatures(pkg, { modules: ["execution"] });
    const live = await detectFromFeatures(features);
    const encoded = JSON.stringify(features);
    expect(encoded).not.toContain("private manifest field");
    const saved = JSON.parse(encoded) as Evidence;
    expect(saved.coverage.completedModules).toEqual(["execution"]);
    expect(saved.inputs).toEqual([]);
    pkg.files.clear();
    const replay = await detectFromFeatures(saved);
    expect(replay.findings).toEqual(live.findings);
    expect(replay.metadata.coverage).toEqual(live.metadata.coverage);
    expect(replay.findings).toMatchObject([
      { id: "GITHUB_SHA_EXECUTION", metadata: { repo: "example/tools", ref: "1234567" } },
      {
        id: "STARTUP_EXECUTION_CHAIN",
        location: { file: "main.js", line: 2 },
        metadata: { processImport: { specifier: "node:child_process" } },
      },
    ]);
  });
});
