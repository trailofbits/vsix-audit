import { describe, expect, it } from "vitest";
import { extractFeatures } from "#internal/scanner/index.js";
import { extractIocs } from "#internal/scanner/extractors/ioc.js";
import { makeContents } from "#internal/test-support/fixtures.js";

describe("domain candidate suffixes", () => {
  it("checks the entire final label and keeps case folding, grouping and locations", () => {
    const pkg = makeContents({
      "main.js": [
        "Object.defineProperty package.json node.js 1.2.3 foo.com-not-a-tld",
        "  API.Example.CO.UK. api.example.co.uk",
        "x.XN--P1AI foo..com bad-.com array.map",
      ].join("\n"),
    });
    expect(extractIocs(pkg)).toMatchObject([
      {
        kind: "domain-candidate",
        value: "api.example.co.uk",
        count: 2,
        location: { line: 2, column: 3 },
      },
      { kind: "domain-candidate", value: "x.xn--p1ai", location: { line: 3, column: 1 } },
      { kind: "domain-candidate", value: "array.map" },
    ]);
  });

  it("retains special-use, private and alternative suffixes offline", () => {
    const suffixes = [
      "alt",
      "example",
      "invalid",
      "local",
      "localhost",
      "onion",
      "test",
      "corp",
      "home",
      "internal",
      "intranet",
      "lan",
      "i2p",
      "bit",
      "eth",
    ];
    const names = suffixes.map((suffix) => `host.${suffix}`);
    const data = extractIocs(makeContents({ "config.json": JSON.stringify(names) }));
    expect(data).toMatchObject(names.map((value) => ({ kind: "domain-candidate", value })));
  });

  it("filters before counting limited rows on both paths and leaves IPs alone", () => {
    const text = "1.0 package.json node.js 192.0.2.1 api.example.com";
    const pkg = makeContents({ "main.js": text });
    pkg.files.set("plugin.bin", Buffer.from("\xff" + text, "latin1"));
    const result = extractFeatures(pkg, {
      modules: ["ioc"],
      observationLimits: { "domain-candidate": 1 },
    });
    expect(result.coverage.incompleteModules).toEqual([]);
    expect(result.observations.filter((o) => o.kind === "domain-candidate")).toMatchObject([
      { value: "api.example.com", location: { column: text.indexOf("api.") + 1 } },
      { value: "api.example.com", location: { byteOffset: text.indexOf("api.") + 1 } },
    ]);
    expect(result.observations.filter((o) => o.kind === "ip-candidate")).toMatchObject([
      { value: "192.0.2.1" },
      { value: "192.0.2.1" },
    ]);
  });

  it("does not suppress URL or network evidence for an unknown suffix", () => {
    const url = "https://agent.private-suffix/status";
    const result = extractFeatures(makeContents({ "main.js": `fetch("${url}");` }), {
      modules: ["ioc", "ast", "telemetry"],
    });
    expect(result.observations.some((o) => o.kind === "domain-candidate")).toBe(false);
    expect(result.observations).toContainEqual(
      expect.objectContaining({ kind: "url-reference", url }),
    );
    expect(result.observations).toContainEqual(
      expect.objectContaining({
        kind: "network-request",
        arguments: [{ kind: "literal", value: url }],
      }),
    );
  });
});
