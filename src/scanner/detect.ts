import { detectAST } from "#internal/scanner/checks/ast.js";
import { checkIocs } from "#internal/scanner/checks/ioc.js";
import { detectObfuscation } from "#internal/scanner/checks/obfuscation.js";
import {
  checkDependencyHeuristics,
  checkManifest,
  checkPackageIntel,
} from "#internal/scanner/checks/package.js";
import { checkTelemetry } from "#internal/scanner/checks/telemetry.js";
import {
  createRepositoryCheck,
  type RepositoryCheck,
} from "#internal/scanner/checks/repository.js";
import { checkExecutionPatterns } from "#internal/scanner/checks/execution.js";
import {
  loadPackageIntel,
  loadIocData,
  loadTelemetryServices,
} from "#internal/scanner/loaders/zoo.js";
import type { Evidence, ModuleInput } from "#internal/scanner/extract.js";
import { prepareFindings } from "#internal/scanner/findings.js";
import {
  selectedFeatures,
  validateDetectionOptions,
  type DetectionOptions,
} from "#internal/scanner/options.js";
import { buildReport, type ModuleResults } from "#internal/scanner/report.js";
import type { Finding, IntelMode, ScanResult } from "#internal/scanner/types.js";

/** Saved JSON must distinguish missing evidence from valid empty observations. */
function requireEvidence(evidence: Partial<Evidence>): void {
  const { coverage } = evidence;
  if (
    !evidence.extension ||
    !evidence.manifest ||
    !evidence.filesExamined ||
    !Array.isArray(evidence.archiveWarnings) ||
    !Array.isArray(evidence.observations) ||
    !Array.isArray(evidence.inputs) ||
    !Array.isArray(coverage?.completedModules) ||
    !Array.isArray(coverage.incompleteModules) ||
    !Array.isArray(coverage.warnings)
  ) {
    throw new Error("Missing detector inputs. Extract features again.");
  }
}

async function runIocs(evidence: Evidence, intel: IntelMode): Promise<Finding[]> {
  return checkIocs(evidence, intel === "local" ? await loadIocData() : undefined);
}

/** Run only the IOC module against saved evidence or a live extraction. */
export async function detectIocs(
  evidence: Evidence,
  intel: IntelMode = "local",
): Promise<Finding[]> {
  requireEvidence(evidence);
  if (!evidence.coverage.completedModules.includes("ioc")) {
    throw new Error("IOC extraction was skipped or incomplete");
  }
  validateDetectionOptions({ intel });
  return prepareFindings(await runIocs(evidence, intel), "low");
}

type Check = ModuleInput | { name: "manifest" | "execution" | "deps" | "ioc" };

function hasPayload(input: Partial<ModuleInput>): boolean {
  if (!input.name) return false;
  switch (input.name) {
    case "ast":
      return Array.isArray(input.scripts);
    case "intel":
      return Array.isArray(input.errors);
    case "obfuscation":
      return Array.isArray(input.execution);
    case "repository":
      return Array.isArray(input.warnings);
    case "telemetry":
      return Array.isArray(input.data?.files) && Array.isArray(input.data.optOutReferences);
  }
}

/** Check the whole selection before loading any datasets or contacting GitHub. */
function prepareChecks(evidence: Evidence, options: DetectionOptions): Check[] {
  requireEvidence(evidence);
  const { inputs, coverage } = evidence;
  const checks: Check[] = [];
  for (const name of selectedFeatures(options, coverage)) {
    if (name === "intel" && options.intel === "none") continue;
    if (name === "manifest" || name === "execution" || name === "deps" || name === "ioc") {
      checks.push({ name });
      continue;
    }
    const input = inputs.find((item) => item.name === name);
    if (!input || !hasPayload(input))
      throw new Error(`Missing saved inputs for ${name}. Extract features again.`);
    checks.push(input);
  }
  return checks;
}

export async function runFeatureChecks(
  evidence: Evidence,
  options: DetectionOptions,
  repositoryCheck?: RepositoryCheck,
): Promise<ModuleResults> {
  const checks = prepareChecks(evidence, options);
  const { manifest, observations } = evidence;
  const imports = checks.some(({ name }) => name === "deps" || name === "intel")
    ? observations.filter((item) => item.kind === "import-reference")
    : [];
  const results: ModuleResults = {};
  for (const input of checks) {
    const before = performance.now();
    let findings: Finding[];
    let warnings: string[] = [];
    switch (input.name) {
      case "manifest":
        findings = checkManifest(manifest, observations);
        break;
      case "execution":
        findings = checkExecutionPatterns(manifest, observations);
        break;
      case "deps":
        findings = checkDependencyHeuristics(manifest, imports);
        break;
      case "intel":
        findings = checkPackageIntel(evidence, input.errors, await loadPackageIntel(), imports);
        break;
      case "obfuscation":
        findings = detectObfuscation(observations, input.execution);
        break;
      case "ast":
        findings = detectAST(input.scripts);
        break;
      case "ioc":
        findings = await runIocs(evidence, options.intel ?? "local");
        break;
      case "telemetry":
        findings = checkTelemetry(input.data, observations, await loadTelemetryServices());
        break;
      case "repository": {
        const check = repositoryCheck ?? createRepositoryCheck();
        ({ findings, warnings } = await check({
          observations: observations.filter((item) => item.kind === "repository-link"),
          warnings: input.warnings,
        }));
        break;
      }
    }
    results[input.name] = { findings, warnings, duration: performance.now() - before };
  }
  return results;
}

/** Apply rules to extracted features. This step does not access the loaded files. */
export async function detectFromFeatures(
  extraction: Evidence,
  options: DetectionOptions = {},
): Promise<ScanResult> {
  validateDetectionOptions(options);
  return buildReport(extraction, await runFeatureChecks(extraction, options), options);
}
