import { SCANNABLE_EXTENSIONS_PATTERN } from "#internal/scanner/constants.js";
import type { TakeObservation } from "#internal/scanner/observation-limits.js";
import type { ExecutionObservation, VsixContents } from "#internal/scanner/types.js";
import { sourceFiles } from "#internal/scanner/source-file.js";

const TASK_EXECUTION_PATTERN = /\b[\w$.]*executeTask\s*\(/;
const TASK_CONSTRUCTION_PATTERN = /\bnew\s+[\w$.]*Task\s*\(/;
const SHELL_EXECUTION_PATTERN = /\b[\w$.]*ShellExecution\s*\(/;
const PROCESS_NAME_PATTERN =
  /\b(?:child_process|execFileSync|execFile|execSync|exec|spawnSync|spawn|fork)\b/g;
const CALL_SUFFIX = /^\s*(?:\?\.\s*)?\(/;
const TASK_PRESENTATION_PATTERN =
  /presentationOptions\.(?:focus|echo)\s*=\s*(?:false|!1)|presentationOptions\.reveal\s*=\s*(?:[\w$.]*Never|0)/g;
const NPX_EXECUTION_PATTERN = /\b(?:npx|npm\s+(?:exec|x))\b/i;
const GITHUB_SHA_REF_PATTERN = /github:([a-z0-9_.-]+\/[a-z0-9_.-]+)#([0-9a-f]{7,40}|\$\{[^}]+\})/i;
const COMMIT_SHA_PATTERN = /\b[0-9a-f]{40}\b/i;

const PATTERNS: [ExecutionObservation["pattern"], RegExp][] = [
  ["executeTask", TASK_EXECUTION_PATTERN],
  ["newTask", TASK_CONSTRUCTION_PATTERN],
  ["shellExecution", SHELL_EXECUTION_PATTERN],
  ["process", PROCESS_NAME_PATTERN],
  ["presentation", TASK_PRESENTATION_PATTERN],
  ["npm", NPX_EXECUTION_PATTERN],
  ["github", GITHUB_SHA_REF_PATTERN],
  ["commit", COMMIT_SHA_PATTERN],
];

/** Scan process names and presentation matches, and the first site of each other pattern per file. */
export function extractExecution(
  contents: VsixContents,
  take: TakeObservation,
): {
  observations: ExecutionObservation[];
  filesExamined: number;
} {
  const observations: ExecutionObservation[] = [];
  let filesExamined = 0;
  files: for (const script of sourceFiles(contents, SCANNABLE_EXTENSIONS_PATTERN)) {
    filesExamined++;
    const { content } = script;
    for (const [pattern, matcher] of PATTERNS) {
      const matches = matcher.global ? content.matchAll(matcher) : [matcher.exec(content)];
      for (const match of matches) {
        if (!match) continue;
        if (!take("execution-reference", script.filename)) continue files;
        const item: ExecutionObservation = {
          kind: "execution-reference",
          pattern,
          matched: match[0],
          location: script.location(match),
        };
        if (pattern === "process") {
          item.callLike = CALL_SUFFIX.test(content.slice(item.location.end));
        }
        if (pattern === "github" && match[1] !== undefined && match[2] !== undefined) {
          item.github = { repo: match[1], ref: match[2] };
        }
        observations.push(item);
      }
    }
  }
  return { observations, filesExamined };
}
