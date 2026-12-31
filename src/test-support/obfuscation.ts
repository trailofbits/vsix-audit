import { detectObfuscation } from "#internal/scanner/checks/obfuscation.js";
import { extractFeatures } from "#internal/scanner/extract.js";
import type { Finding, VsixContents } from "#internal/scanner/types.js";

export function checkObfuscation(contents: VsixContents): Finding[] {
  const { observations, inputs } = extractFeatures(contents, { modules: ["obfuscation"] });
  const input = inputs[0];
  if (input?.name !== "obfuscation") throw new Error("Missing obfuscation input");
  return detectObfuscation(observations, input.execution);
}
