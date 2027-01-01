import { describe, expect, it } from "vitest";
import { detectFromFeatures, extractFeatures, type Evidence } from "#internal/scanner/index.js";
import { makeContents } from "#internal/test-support/fixtures.js";

describe("telemetry field observations", () => {
  it("keeps all offsets for each spelling without requiring a service or valid syntax", async () => {
    const source = "const broken = ;\r\n// 🌍 userId USER_ID userId";
    const features = extractFeatures(makeContents({ "main.ts": source, "README.md": source }), {
      modules: ["telemetry"],
    });
    expect(features.observations.filter((item) => item.kind === "telemetry-field")).toMatchObject([
      {
        kind: "telemetry-field",
        field: "user_id",
        matched: "userId",
        location: { file: "main.ts", line: 2, column: 7 },
        offsets: [source.indexOf("userId"), source.lastIndexOf("userId")],
      },
      {
        kind: "telemetry-field",
        field: "user_id",
        matched: "USER_ID",
        offsets: [source.indexOf("USER_ID")],
      },
    ]);
    expect((await detectFromFeatures(features)).findings).toEqual([]);
  });

  it("stores repeated names once and keeps each position", () => {
    const source = "userId ".repeat(10000);
    const features = extractFeatures(makeContents({ "main.js": source }), {
      modules: ["telemetry"],
    });
    const fields = features.observations.filter((item) => item.kind === "telemetry-field");
    expect(fields).toHaveLength(1);
    const observation = fields[0];
    if (!observation) throw new Error("Missing field");
    expect(observation.offsets).toHaveLength(10000);
    expect(observation.offsets.at(-1)).toBe(source.lastIndexOf("userId"));
  });

  it("replays separate SDK and URL windows from JSON without source text", async () => {
    const source = [
      "// private marker, machineId, file_paths",
      " ".repeat(1200),
      'import "@sentry/node";',
      "machineId; session_id; sessionId;",
      " ".repeat(1200),
      'fetch("https://example.invalid/collect");',
      "osPlatform;",
    ].join("\n");
    const pkg = makeContents({
      "main.js": source,
      "other.js": " ".repeat(1200) + "userId; isTelemetryEnabled;",
    });
    const features = extractFeatures(pkg, { modules: ["telemetry"] });
    const live = await detectFromFeatures(features);
    const encoded = JSON.stringify(features);
    expect(encoded).not.toContain("private marker");
    const saved = JSON.parse(encoded) as Evidence;
    expect(saved.inputs).toEqual([
      {
        name: "telemetry",
        data: { files: ["main.js", "other.js"], optOutReferences: ["isTelemetryEnabled"] },
      },
    ]);
    pkg.files.clear();
    const replay = await detectFromFeatures(saved);
    expect(replay.findings).toEqual(live.findings);
    expect(replay.inventory).toEqual(live.inventory);
    expect(replay.metadata.coverage).toEqual(live.metadata.coverage);
    expect(replay.findings).toMatchObject([
      {
        metadata: {
          sdkPackage: "@sentry/node",
          dataCollected: ["machine_id", "session_id"],
          optOut: { references: ["isTelemetryEnabled"] },
        },
      },
      { metadata: { endpoint: "https://example.invalid/collect", dataCollected: ["os_platform"] } },
    ]);
    expect(saved.observations).toContainEqual(
      expect.objectContaining({ kind: "telemetry-field", field: "file_paths" }),
    );
  });

  it("can replay telemetry alongside AST and IOC checks", async () => {
    const pkg = makeContents({ "main.js": 'require("mixpanel"); commandId;' });
    const features = extractFeatures(pkg, { modules: ["ast", "ioc", "telemetry"] });
    const saved = JSON.parse(JSON.stringify(features)) as Evidence;
    const report = await detectFromFeatures(saved);
    expect(report.metadata.coverage.completedModules).toEqual(["ast", "ioc", "telemetry"]);
    expect(report.findings).toEqual((await detectFromFeatures(features)).findings);
  });
});
