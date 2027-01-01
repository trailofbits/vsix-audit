import { isProcessImport } from "#internal/scanner/utils.js";
import type {
  ExecutionObservation,
  Finding,
  ImportObservation,
  ManifestDeclarations,
  Observation,
  SourceObservation,
  TextMatchLocation,
} from "#internal/scanner/types.js";

type References = Partial<Record<ExecutionObservation["pattern"], ExecutionObservation>> & {
  processCall?: SourceObservation;
  callLike?: ExecutionObservation;
};

function launchesTask(references: References): boolean {
  return !!references.executeTask && (!!references.newTask || !!references.shellExecution);
}

function hiddenTaskFindings(references: References): Finding[] {
  if (!launchesTask(references) || !references.executeTask || !references.presentation) return [];
  const { file, line } = references.executeTask.location;
  return [
    {
      id: "BACKGROUND_TASK_EXECUTION",
      capabilities: ["execution"],
      title: "Hidden VS Code task execution",
      description:
        `File "${file}" creates and executes a VS Code task while suppressing task UI. ` +
        "This is a strong indicator of background command execution.",
      severity: "high",
      category: "pattern",
      location: { file, line },
      metadata: { hiddenTask: true },
    },
  ];
}

function githubExecutionFindings(references: References): Finding[] {
  const match = references.github;
  if (!references.npm || !match?.github) return [];
  const { repo, ref } = match.github;
  const { file, line } = match.location;
  const interpolated = ref.startsWith("${");
  if (interpolated && !references.commit) return [];
  const reference = interpolated
    ? { display: "…", evidence: "interpolated" }
    : { display: ref, evidence: ref };
  return [
    {
      id: "GITHUB_SHA_EXECUTION",
      capabilities: ["execution"],
      title: "Executes npx/npm command from GitHub commit",
      description:
        `File "${file}" executes an npx/npm command against ` +
        `github:${repo}#${reference.display}. Running code directly from ` +
        "a GitHub commit inside extension runtime is highly suspicious.",
      severity: "critical",
      category: "pattern",
      location: { file, line },
      metadata: { repo, ref: reference.evidence, command: match.matched },
    },
  ];
}

interface StartupExecution {
  location: TextMatchLocation;
  kind: "task" | "process";
  processImport?: ImportObservation;
  api?: string;
}

function startupFinding(execution: StartupExecution): Finding {
  const { file, line, column } = execution.location;
  const textOnly = execution.kind === "process" && execution.api === undefined;
  const signal = textOnly
    ? "a text match for a possible process launch"
    : `a possible ${execution.kind} launch`;
  return {
    id: "STARTUP_EXECUTION_CHAIN",
    capabilities: ["execution"],
    title: "Startup activation with a possible command execution path",
    description:
      `Extension declares "onStartupFinished" and contains ${signal} ` +
      `in "${file}". Check whether activation reaches this code and which ` +
      "platform or runtime conditions are required.",
    severity: "high",
    category: "manifest",
    location: { file, line, column },
    metadata: {
      activationEvent: "onStartupFinished",
      executionKind: execution.kind,
      ...(textOnly ? { evidence: "text" } : {}),
      ...(execution.api !== undefined ? { api: execution.api } : {}),
      ...(execution.processImport ? { processImport: execution.processImport } : {}),
    },
  };
}

/** Each rule needs only the first matching site per pattern and file. */
export function checkExecutionPatterns(
  manifest: ManifestDeclarations,
  observations: readonly Observation[],
): Finding[] {
  const files = new Map<string, References>();
  const processImports = new Map<string, ImportObservation>();
  const truncatedImports = new Set<string>();
  for (const item of observations) {
    if (
      item.kind === "execution-reference" ||
      (item.kind === "process-execution" && item.api.startsWith("child_process."))
    ) {
      const file = item.location.file;
      const references = files.get(file) ?? {};
      if (item.kind === "execution-reference") {
        references[item.pattern] ??= item;
        if (
          item.pattern === "process" &&
          item.callLike === true &&
          item.matched !== "child_process"
        ) {
          references.callLike ??= item;
        }
      } else references.processCall ??= item;
      files.set(file, references);
    } else if (item.kind === "import-reference" && isProcessImport(item.specifier)) {
      const { file } = item.location;
      if (!processImports.has(file)) processImports.set(file, item);
    } else if (item.kind === "limit-exceeded" && item.observationKind === "import-reference") {
      truncatedImports.add(item.location.file);
    }
  }

  const findings: Finding[] = [];
  const startsOnStartup = manifest.activationEvents?.includes("onStartupFinished") === true;
  let task: StartupExecution | undefined;
  let processCall: StartupExecution | undefined;
  let directCall: StartupExecution | undefined;
  let textReference: StartupExecution | undefined;
  for (const [filename, references] of files) {
    findings.push(...hiddenTaskFindings(references), ...githubExecutionFindings(references));
    if (!startsOnStartup) continue;
    if (launchesTask(references) && references.executeTask) {
      task ??= { kind: "task", location: references.executeTask.location };
    }
    const processImport = processImports.get(filename);
    if (processImport && references.processCall) {
      const { location, api } = references.processCall;
      processCall ??= { kind: "process", location, api, processImport };
    } else if (processImport && references.callLike) {
      // Some compiler helpers hide the binding. Keep the existing direct-call
      // heuristic, but never expand it to a closing parenthesis or a bare import.
      directCall ??= {
        kind: "process",
        location: references.callLike.location,
        processImport,
      };
    } else if (!processImport && !truncatedImports.has(filename) && references.process) {
      textReference ??= { kind: "process", location: references.process.location };
    }
  }
  const startup = task ?? processCall ?? directCall ?? textReference;
  if (startup) findings.push(startupFinding(startup));
  return findings;
}
