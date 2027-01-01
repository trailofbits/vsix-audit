import { isBuiltin } from "node:module";
import { JS_EXTENSIONS } from "#internal/scanner/constants.js";
import type { TakeObservation } from "#internal/scanner/observation-limits.js";
import type { ImportObservation, VsixContents } from "#internal/scanner/types.js";
import { sourceFiles } from "#internal/scanner/source-file.js";

// Match static imports (including side effects), require() and literal import().
// Only accept a complete quoted argument, never a prefix of a computed specifier.
const bindings = String.raw`(?:type\s+)?(?:(?:[\w$]+\s*,\s*)?(?:\*\s*as\s+[\w$]+|\{[^{};'"]*\})|[\w$]+)`;
const statement = String.raw`import\b\s*(?:${bindings}\s*\bfrom\s*)?(?<quote>["'])(?<source>[^"'\r\n]+)\k<quote>`;
const call = String.raw`(?<callee>require|import)\s*\(\s*(?<delimiter>["'])(?<argument>[^"'\r\n]+)\k<delimiter>\s*\)`;
const IMPORT_PATTERN = new RegExp(String.raw`(?<![\w$.])(?:${statement}|${call})`, "g");

function packageName(specifier: string): string | undefined {
  const name = /^(?:@[\w.-]+\/)?[\w-][\w.-]*(?=\/|$)/.exec(specifier)?.[0];
  if (name === undefined || name === "vscode" || isBuiltin(specifier) || isBuiltin(name))
    return undefined;
  return name;
}

/** Record non-relative literal imports in source order. */
export function* extractImports(
  contents: VsixContents,
  take: TakeObservation,
): Generator<ImportObservation> {
  for (const script of sourceFiles(contents, JS_EXTENSIONS)) {
    const { content } = script;
    for (const match of content.matchAll(IMPORT_PATTERN)) {
      const { source, argument, callee } = match.groups ?? {};
      const specifier = source ?? argument;
      if (specifier === undefined || /^\.{1,2}(?:[\\/]|$)/.test(specifier)) continue;
      if (!take("import-reference", script.filename)) break;
      const name = packageName(specifier);
      yield {
        kind: "import-reference",
        syntax:
          callee === "require" ? "require" : callee === "import" ? "dynamic-import" : "import",
        specifier,
        ...(name === undefined ? {} : { packageName: name }),
        location: script.location(match),
      };
    }
  }
}
