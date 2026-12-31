import type { Evidence } from "#internal/scanner/extract.js";
import { coverageFor } from "#internal/scanner/options.js";
import { archiveWarningsToFindings, prepareFindings } from "#internal/scanner/findings.js";
import { MODULE_NAMES } from "#internal/scanner/types.js";
import type {
  CheckResult,
  CheckSummary,
  ModuleName,
  ModuleTimings,
  ScanOptions,
  ScanResult,
} from "#internal/scanner/types.js";

export type ModuleResults = Partial<Record<ModuleName, CheckResult & { duration: number }>>;

const SCAN_MODULES: Record<
  ModuleName,
  Pick<CheckSummary, "name" | "description" | "rulesApplied">
> = {
  repository: {
    name: "Repository",
    description: "Opt-in source repository accessibility and empty-repository checks",
  },
  manifest: {
    name: "Manifest",
    description: "Activation events, contribution shape, extension permissions",
  },
  execution: {
    name: "Execution",
    description: "Runtime command, task, and startup execution patterns",
  },
  deps: { name: "Deps", description: "Dependency typosquatting and npm lifecycle scripts" },
  intel: {
    name: "Intel",
    description: "Blocklist and known malicious dependency intelligence",
  },
  obfuscation: {
    name: "Obfuscation",
    description: "Entropy and Unicode analysis",
    rulesApplied: 8,
  },
  ast: { name: "AST", description: "Structural code analysis", rulesApplied: 7 },
  ioc: {
    name: "IOC",
    description: "File hashes, domains, IPs, GitHub accounts and wallets",
  },
  yara: { name: "YARA", description: "YARA-X signature matching" },
  telemetry: { name: "Telemetry", description: "Analytics and data collection detection" },
};

/** Report every module in scanner order, including skipped checks and checks with no findings. */
export function buildReport(
  extraction: Evidence,
  results: ModuleResults,
  options: Partial<Pick<ScanOptions, "severity" | "intel" | "profile">>,
  load = 0,
): ScanResult {
  const { extension, manifest, observations, coverage, filesExamined } = extraction;
  const warnings = [...coverage.warnings];
  const timings: ModuleTimings = { total: 0, ...extraction.timings, load };
  timings.total += load;
  const findings = archiveWarningsToFindings(extraction.archiveWarnings);
  const inventory: CheckSummary[] = [];
  const ran: ModuleName[] = [];
  const incomplete: ModuleName[] = [];
  for (const name of MODULE_NAMES) {
    const summary = SCAN_MODULES[name];
    const result = results[name];
    if (!result) {
      inventory.push({ name: summary.name, description: summary.description, status: "skipped" });
      continue;
    }
    timings[name] = (timings[name] ?? 0) + result.duration;
    timings.total += result.duration;
    for (const finding of result.findings) findings.push(finding);
    for (const warning of result.warnings) if (!warnings.includes(warning)) warnings.push(warning);
    ran.push(name);
    const complete = !coverage.incompleteModules.includes(name) && result.warnings.length === 0;
    if (!complete) incomplete.push(name);
    const count = filesExamined[name];
    inventory.push({
      ...summary,
      status: complete ? "completed" : "incomplete",
      ...(count === undefined ? {} : { filesExamined: count }),
      ...(complete ? {} : { skipReason: result.warnings.join("; ") || "See extraction warnings" }),
    });
  }
  return {
    extension,
    manifest,
    findings: prepareFindings(findings, options.severity ?? "low"),
    observations,
    inventory,
    metadata: {
      scannedAt: new Date().toISOString(),
      scanDuration: Math.round(timings.total),
      coverage: coverageFor(ran, incomplete, warnings),
      intel: options.intel ?? "local",
      ...(options.profile === true ? { timings } : {}),
    },
  };
}
