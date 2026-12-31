import { parseSync } from "oxc-parser";
import type { Node, Span } from "oxc-parser";
import { createTraversal } from "#internal/scanner/ast-visitor.js";
import { SourceBindings } from "#internal/scanner/source-bindings.js";
import { ObservationCollector } from "#internal/scanner/observations.js";
import type { TakeObservation } from "#internal/scanner/observation-limits.js";
import { JS_EXTENSIONS } from "#internal/scanner/constants.js";
import type { SourceObservation, VsixContents } from "#internal/scanner/types.js";
import {
  measureObfuscation,
  type ObfuscationMeasurements,
} from "#internal/scanner/extractors/obfuscation-measurements.js";
import { sourceFiles, type SourceFile } from "#internal/scanner/source-file.js";
import { sliceSnippet } from "#internal/scanner/utils.js";

interface ExpressionSite {
  line: number;
  column: number;
  snippet: string;
}

/** Keep syntactic distinctions lost in normalized arguments, without retaining parse trees. */
export interface Expression extends ExpressionSite {
  form: "call" | "new" | "member" | "import";
  api: string | null;
  computed?: boolean;
  dynamicFirst?: boolean;
  dynamicArguments?: boolean;
  emptyStringBody?: boolean;
}

export interface Script {
  filename: string;
  obfuscation: ObfuscationMeasurements;
  expressions: Expression[];
  recovery?: { error: string; errorCount: number };
  failure?: string;
}

export interface AstEvidence {
  scripts: Script[];
  observations: SourceObservation[];
  warnings: string[];
}

function literal(node: Node): boolean {
  return (
    node.type === "Literal" || (node.type === "TemplateLiteral" && node.expressions.length === 0)
  );
}

/** Keep the original finding context without retaining the source or its line index. */
function expressionSite({ start, end }: Span, source: SourceFile): ExpressionSite {
  const { content, lines } = source;
  const { line, column } = source.position(start);
  const lineStart = lines[line - 1] ?? 0;
  const lineEnd = (lines[line] ?? content.length + 1) - 1;
  const left = Math.max(lineStart, start - 10);
  const right = Math.min(lineEnd, end + 30);
  const prefix = left > lineStart ? "..." : "";
  const suffix = right < lineEnd ? "..." : "";
  const excerpt = sliceSnippet(content, left, Math.min(right, left + 100));
  const snippet = sliceSnippet(prefix + excerpt + suffix, 0, 100);
  return { line, column, snippet };
}

function collectScript(
  source: SourceFile,
  collector: ObservationCollector,
  script: Pick<Script, "recovery">,
  expressions: Expression[] | undefined,
): void {
  const result = parseSync(source.filename.toLowerCase(), source.content, {
    sourceType: "unambiguous",
  });
  if (result.errors.length > 0) {
    script.recovery = {
      errorCount: result.errors.length,
      error: result.errors[0]?.message ?? "Unknown parser error",
    };
  }
  const bindings = new SourceBindings(result.program);
  visitExpressions(result.program, { bindings, collector, source, expressions });
  if (bindings.failure !== undefined) throw bindings.failure;
}

const visitExpressions = createTraversal<{
  bindings: SourceBindings;
  collector: ObservationCollector;
  source: SourceFile;
  expressions: Expression[] | undefined;
}>((current) => ({
  ImportDeclaration(node): void {
    const { collector, expressions } = current();
    if (expressions) collector.visit(node, null);
  },
  ImportExpression(node): void {
    const { collector, expressions, source } = current();
    if (!expressions) return;
    collector.visit(node, null);
    expressions.push({
      form: "import",
      api: "import",
      ...expressionSite(node, source),
      dynamicFirst: !literal(node.source),
    });
  },
  CallExpression(node): void {
    const { bindings, collector, expressions, source } = current();
    const api = bindings.resolve(node.callee);
    collector.visit(node, api);
    if (!expressions) return;
    const computed =
      node.callee.type === "MemberExpression" &&
      node.callee.computed &&
      !literal(node.callee.property);
    if (
      !computed &&
      api !== "global.eval" &&
      api !== "global.require" &&
      api !== "process.binding" &&
      api !== "process._linkedBinding"
    )
      return;
    const first = node.arguments[0];
    expressions.push({
      form: "call",
      api,
      ...expressionSite(node, source),
      computed,
      dynamicFirst: first !== undefined && !literal(first),
    });
  },
  NewExpression(node): void {
    const { bindings, collector, expressions, source } = current();
    const api = bindings.resolve(node.callee);
    collector.visit(node, api);
    if (!expressions || api !== "global.Function") return;
    const first = node.arguments[0];
    expressions.push({
      form: "new",
      api,
      ...expressionSite(node, source),
      dynamicArguments: node.arguments.some((arg) => !literal(arg)),
      emptyStringBody:
        node.arguments.length === 1 && first?.type === "Literal" && first.value === "",
    });
  },
  MemberExpression(node): void {
    const { bindings, expressions, source } = current();
    if (!expressions) return;
    const api = bindings.resolve(node);
    if (api === "global.eval")
      expressions.push({
        form: "member",
        api,
        ...expressionSite(node, source),
      });
  },
}));

/**
 * With execution alone, parse only process-importing files and retain only
 * process calls. A full AST scan supplies the same calls in its normal walk.
 */
export function extractAST(
  contents: VsixContents,
  take?: TakeObservation,
  processFiles?: ReadonlySet<string>,
): AstEvidence {
  const scripts: Script[] = [];
  const warnings: string[] = [];
  const observations: SourceObservation[] = [];
  const limit: TakeObservation | undefined = processFiles
    ? (kind, file) => kind === "process-execution" && (take?.(kind, file) ?? true)
    : take;
  for (const source of sourceFiles(contents, JS_EXTENSIONS)) {
    const { filename, content } = source;
    if (processFiles && !processFiles.has(filename)) continue;
    const collector = new ObservationCollector(source, limit);
    const script: Script | undefined = processFiles
      ? undefined
      : { filename, obfuscation: measureObfuscation(content), expressions: [] };
    const diagnostics: Pick<Script, "recovery" | "failure"> = script ?? {};
    try {
      collectScript(source, collector, diagnostics, script?.expressions);
    } catch (error) {
      diagnostics.failure = error instanceof Error ? error.message : String(error);
    }
    for (const item of collector.observations) observations.push(item);
    if (diagnostics.recovery || diagnostics.failure !== undefined) {
      warnings.push(
        `AST analysis incomplete for ${JSON.stringify(filename)}; inspect it manually.`,
      );
    }
    if (script) scripts.push(script);
  }
  return { scripts, observations, warnings };
}
