import type { ObfuscationMeasurements } from "#internal/scanner/extractors/obfuscation-measurements.js";
import type { Expression, Script } from "#internal/scanner/extractors/ast.js";
import type { Finding, Severity } from "#internal/scanner/types.js";

interface ASTPattern {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  matches: (expression: Expression, obfuscated: boolean) => boolean;
  detail?: (expression: Expression, obfuscated: boolean) => string | undefined;
  legitimateUses?: string[];
  redFlags?: string[];
}

// A measurement only affects detection when a rule explicitly uses it.
const fileIndicators: ReadonlyArray<[keyof ObfuscationMeasurements, number]> = [
  ["longestHexNameDigits", 4],
  ["longestHexEscapeRun", 6],
  ["atobCallCount", 1],
  ["maxFromCharCodeCommas", 1],
  ["maxNumericFromCharCodeLength", 30],
  ["evalWithDecodingCount", 1],
  ["arrayRotationCount", 1],
];

/** Any one indicator supplies file-wide context for the AST rules. */
function hasObfuscationIndicators(measurements: ObfuscationMeasurements): boolean {
  return fileIndicators.some(([name, minimum]) => {
    const value = measurements[name];
    if (!Number.isFinite(value))
      throw new Error(`Missing AST measurement ${name}. Extract features again.`);
    return value >= minimum;
  });
}

const AST_PATTERNS: ASTPattern[] = [
  {
    id: "AST_EVAL_DYNAMIC",
    title: "eval() with dynamic argument",
    description:
      "eval() is called with a non-literal argument. " +
      "Review where the argument comes from and what code it can execute.",
    severity: "high",
    matches: (e) => e.form === "call" && e.api === "global.eval" && e.dynamicFirst === true,
    detail: (_, obfuscated) => (obfuscated ? "Combined with obfuscation indicators" : undefined),
    legitimateUses: ["REPL implementations", "Dynamic expression evaluators"],
    redFlags: ["Argument is decoded/decrypted value", "Combined with obfuscation"],
  },
  {
    id: "AST_FUNCTION_CONSTRUCTOR",
    title: "Function() constructor creates code from string",
    description:
      "new Function() creates executable code from strings, similar to eval(). This can execute arbitrary code and bypass static analysis.",
    severity: "high",
    matches: (e) => e.form === "new" && e.api === "global.Function" && e.emptyStringBody !== true,
    detail: (e) =>
      e.dynamicArguments === true ? "Uses dynamic (non-literal) argument" : undefined,
    legitimateUses: ["Template compilation", "Code generators", "Bundlers"],
    redFlags: ["Dynamic arguments", "Combined with decode functions"],
  },
  {
    id: "AST_DYNAMIC_REQUIRE",
    title: "require() with dynamic argument",
    description:
      "require() is called with a variable or expression instead of a string literal. This can load arbitrary modules at runtime.",
    severity: "medium",
    matches: (e) => e.form === "call" && e.api === "global.require" && e.dynamicFirst === true,
    legitimateUses: ["Plugin systems", "Dynamic module loading", "Bundlers"],
    redFlags: ["Module name from network", "Combined with obfuscation"],
  },
  {
    id: "AST_DYNAMIC_IMPORT",
    title: "Dynamic import() with non-literal source",
    description:
      "import() is called with a variable or expression. This can load arbitrary modules at runtime.",
    severity: "medium",
    matches: (e) => e.form === "import" && e.dynamicFirst === true,
    legitimateUses: ["Lazy loading", "Code splitting"],
    redFlags: ["Module URL from network", "User-controlled path"],
  },
  {
    id: "AST_INDIRECT_CALL",
    title: "Indirect function call via computed property",
    description:
      "Function is called using computed property access like obj[var](). This can hide which function is being called.",
    severity: "low",
    matches: (e, obfuscated) => e.computed === true && obfuscated,
    detail: () => "Appears in obfuscated code context",
    redFlags: ["Property name is computed/decoded"],
  },
  {
    id: "AST_PROCESS_BINDING",
    title: "Access to process internal bindings",
    description:
      "Code accesses process.binding() or process._linkedBinding() which provide access to Node.js internals and can bypass security restrictions.",
    severity: "high",
    matches: (e) =>
      e.form === "call" && (e.api === "process.binding" || e.api === "process._linkedBinding"),
    redFlags: ["Access to internal modules", "Bypass security checks"],
  },
  {
    id: "AST_GLOBAL_THIS_EVAL",
    title: "eval accessed via globalThis/window/global",
    description:
      "Code accesses eval through global object property access, which can evade simple eval detection.",
    severity: "high",
    matches: (e) => e.form === "member" && e.api === "global.eval",
    redFlags: ["Evasion of eval detection"],
  },
];

function parseFailure(script: Script): Finding {
  const failed = script.failure !== undefined;
  return {
    id: "PARSE_FAILURE_AST",
    title: failed ? "AST analysis failure" : "AST parse recovery encountered errors",
    description: failed
      ? "AST analysis could not complete for this file. Inspect it manually; structural checks may have missed executable code."
      : "File parsed with recoverable AST errors. AST-based checks may be incomplete for this file, which can hide suspicious control flow.",
    severity: "low",
    category: "pattern",
    location: { file: script.filename },
    metadata: {
      analysisIncomplete: true,
      ...script.recovery,
      ...(failed ? { error: script.failure } : {}),
      ...(failed && script.recovery ? { recoveryError: script.recovery.error } : {}),
    },
  };
}

/** Run structural rules over compact syntax records. No file reads or parsing. */
export function detectAST(scripts: readonly Script[]): Finding[] {
  const findings: Finding[] = [];
  for (const script of scripts) {
    if (script.failure !== undefined || script.recovery) findings.push(parseFailure(script));
    const { filename, expressions, obfuscation } = script;
    if (expressions.length === 0) continue;
    const obfuscated = hasObfuscationIndicators(obfuscation);
    const seen = new Set<string>();
    for (const expression of expressions) {
      for (const rule of AST_PATTERNS) {
        if (!rule.matches(expression, obfuscated)) continue;
        const { line, column, snippet } = expression;
        const key = `${rule.id}:${line}:${column}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const additionalInfo = rule.detail?.(expression, obfuscated);
        findings.push({
          id: rule.id,
          title: rule.title,
          description: rule.description,
          severity: rule.severity,
          category: "ast",
          capabilities: ["execution"],
          location: {
            file: filename,
            line,
            column,
          },
          metadata: {
            codeSnippet: snippet,
            ...(additionalInfo !== undefined ? { additionalInfo } : {}),
            ...(rule.legitimateUses && { legitimateUses: rule.legitimateUses }),
            ...(rule.redFlags && { redFlags: rule.redFlags }),
          },
        });
      }
    }
  }
  return findings;
}
