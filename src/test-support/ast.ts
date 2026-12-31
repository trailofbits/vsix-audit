import { detectAST } from "#internal/scanner/checks/ast.js";
import { extractAST } from "#internal/scanner/extractors/ast.js";
import type { Finding, SourceObservation, VsixContents } from "#internal/scanner/types.js";

export function checkAST(contents: VsixContents): {
  findings: Finding[];
  observations: SourceObservation[];
  warnings: string[];
} {
  const evidence = extractAST(contents);
  return {
    findings: detectAST(evidence.scripts),
    warnings: evidence.warnings,
    observations: evidence.observations,
  };
}
