import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { expect, it } from "vitest";

it("releases binding and extraction state after successful and interrupted AST walks", () => {
  const script = `
    import assert from "node:assert/strict";
    import { parseSync } from "oxc-parser";
    import { SourceBindings } from "./dist/scanner/source-bindings.js";
    import { extractAST } from "./dist/scanner/extractors/ast.js";

    function walk(interrupt) {
      const source = "const send = fetch; send(url);";
      const bindings = new SourceBindings(parseSync("main.js", source).program);
      const buffer = Buffer.from(source);
      const result = extractAST({ files: new Map([["main.js", buffer]]) }, () => {
        if (interrupt) throw new Error("stop");
        return true;
      });
      assert.equal(result.scripts[0].failure, interrupt ? "stop" : undefined);
      assert.equal(result.observations.length, interrupt ? 0 : 1);
      return [new WeakRef(bindings), new WeakRef(buffer)];
    }

    const refs = [walk(false), walk(true), walk(false)].flat();
    // WeakRef targets stay alive through the turn that created them.
    await new Promise(setImmediate);
    global.gc();
    assert.deepEqual(refs.map(ref => ref.deref() === undefined), refs.map(() => true));
  `;
  const result = spawnSync(process.execPath, ["--expose-gc", "--input-type=module", "-e", script], {
    cwd: join(import.meta.dirname, ".."),
    encoding: "utf8",
    timeout: 10_000,
  });
  expect(result.stderr).toBe("");
  expect(result.status).toBe(0);
});
