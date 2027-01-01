import { INTEL_MODES, MODULE_NAMES, OUTPUT_FORMATS, SEVERITIES } from "#internal/scanner/types.js";
import { validateObservationLimits } from "#internal/scanner/observation-limits.js";
import type {
  CoverageMetadata,
  ModuleName,
  ObservationLimits,
  OutputFormat,
  ScanOptions,
  Severity,
} from "#internal/scanner/types.js";

export type FeatureModule = Exclude<ModuleName, "yara">;
export interface ModuleOptions {
  /** Omit to use the default checks. An empty list selects no features. */
  modules?: FeatureModule[];
  checkRepository?: boolean;
  observationLimits?: ObservationLimits;
}
type Selection = Pick<ScanOptions, "modules" | "checkRepository" | "requireYara">;
export type DetectionOptions = Omit<ModuleOptions, "observationLimits"> &
  Partial<Pick<ScanOptions, "severity" | "profile" | "intel">>;

function isOutputFormat(value: unknown): value is OutputFormat {
  return typeof value === "string" && OUTPUT_FORMATS.includes(value as OutputFormat);
}

function isSeverity(value: unknown): value is Severity {
  return typeof value === "string" && SEVERITIES.includes(value as Severity);
}

function isIntelMode(value: unknown): value is NonNullable<ScanOptions["intel"]> {
  return (
    typeof value === "string" && INTEL_MODES.includes(value as NonNullable<ScanOptions["intel"]>)
  );
}

export function validateScanOptions(options: ScanOptions): void {
  if (!isOutputFormat(options.output)) {
    throw new Error(
      `Invalid output format: ${String(options.output)}. Valid formats: ${OUTPUT_FORMATS.join(", ")}`,
    );
  }

  validateSettings(options, true);
  validateObservationLimits(options.observationLimits);
  if (options.modules?.length !== 0) validateSelection(options);
}

export function validateDetectionOptions(options: DetectionOptions): void {
  validateSettings(options, false);
  validateModuleOptions(options);
}

function validateSettings(
  options: Partial<Pick<ScanOptions, "severity" | "intel">>,
  requireSeverity: boolean,
): void {
  if ((requireSeverity || options.severity !== undefined) && !isSeverity(options.severity)) {
    throw new Error(
      `Invalid severity: ${String(options.severity)}. Valid severities: ${SEVERITIES.join(", ")}`,
    );
  }

  if (options.intel !== undefined && !isIntelMode(options.intel)) {
    throw new Error(
      `Invalid intel mode: ${String(options.intel)}. Valid modes: ${INTEL_MODES.join(", ")}`,
    );
  }
}

export function validateModuleOptions(
  options: Selection & Pick<ScanOptions, "observationLimits">,
): void {
  validateObservationLimits(options.observationLimits);
  if (options.modules?.includes("yara") === true || options.requireYara === true) {
    throw new Error(
      "YARA requires the loaded extension. Use scanYara(pkg) or scanExtension(path, options).",
    );
  }
  validateSelection(options);
}

function validateSelection(options: Selection): void {
  if (options.modules === undefined) return;
  const invalid = options.modules.filter((name) => !MODULE_NAMES.includes(name));
  if (invalid.length > 0) {
    throw new Error(
      `Invalid module(s): ${invalid.join(", ")}. Valid modules: ${MODULE_NAMES.join(", ")}`,
    );
  }
  const requirements = [
    { enabled: options.checkRepository, module: "repository", flag: "--check-repository" },
    { enabled: options.requireYara, module: "yara", flag: "--require-yara" },
  ] as const;
  for (const requirement of requirements) {
    if (requirement.enabled === true && !options.modules.includes(requirement.module)) {
      throw new Error(
        `${requirement.flag} cannot be used when the module filter excludes ${requirement.module}`,
      );
    }
  }
}

const DEFAULT_MODULES = MODULE_NAMES.filter((name) => name !== "repository");
const FEATURE_MODULES = MODULE_NAMES.filter((name) => name !== "yara");

/** Repository checks must be opted into explicitly at detection time as well. */
export function selectedModules(options: Selection): readonly ModuleName[] {
  return options.modules ?? (options.checkRepository === true ? MODULE_NAMES : DEFAULT_MODULES);
}

/** Select once in scanner order. Replay defaults to available checks and rejects missing requests. */
export function selectedFeatures(
  options: ModuleOptions,
  coverage?: CoverageMetadata,
): FeatureModule[] {
  const selected = selectedModules(options);
  return FEATURE_MODULES.filter((name) => {
    if (!selected.includes(name)) return false;
    if (
      !coverage ||
      coverage.completedModules.includes(name) ||
      coverage.incompleteModules.includes(name)
    ) {
      return true;
    }
    if (options.modules || name === "repository")
      throw new Error(`Module ${name} was not extracted`);
    return false;
  });
}

export function coverageFor(
  ran: ModuleName[],
  incompleteModules: ModuleName[],
  warnings: string[],
): CoverageMetadata {
  return {
    degraded: warnings.length > 0,
    warnings,
    completedModules: ran.filter((name) => !incompleteModules.includes(name)),
    incompleteModules,
    skippedModules: MODULE_NAMES.filter((name) => !ran.includes(name)),
  };
}
