import { extractAST, type Script } from "#internal/scanner/extractors/ast.js";
import {
  extractDependencies,
  type DependencyEvidence,
} from "#internal/scanner/extractors/dependencies.js";
import { extractExecution } from "#internal/scanner/extractors/execution.js";
import {
  extractTelemetry,
  type TelemetryEvidence,
} from "#internal/scanner/extractors/telemetry.js";
import {
  extractObfuscation,
  type ExecutionSpans,
} from "#internal/scanner/extractors/obfuscation.js";
import { extractImports } from "#internal/scanner/extractors/imports.js";
import { extractHashes } from "#internal/scanner/extractors/hashes.js";
import { extractIocs } from "#internal/scanner/extractors/ioc.js";
import { extractManifest, manifestDeclarations } from "#internal/scanner/extractors/manifest.js";
import { nativeCoverageWarnings } from "#internal/scanner/native.js";
import {
  createObservationLimiter,
  type TakeObservation,
} from "#internal/scanner/observation-limits.js";
import {
  coverageFor,
  selectedFeatures,
  type FeatureModule,
  type ModuleOptions,
  validateModuleOptions,
} from "#internal/scanner/options.js";
import { extractRepository } from "#internal/scanner/extractors/repository.js";
import type {
  ArchiveWarning,
  CoverageMetadata,
  LimitExceededObservation,
  ManifestDeclarations,
  ModuleName,
  ModuleTimings,
  Observation,
  ScanResult,
  VsixContents,
  VsixManifest,
} from "#internal/scanner/types.js";
import { extensionId, isProcessImport } from "#internal/scanner/utils.js";

/** Only facts that are not already in observations or the saved manifest. */
export type ModuleInput =
  | { name: "ast"; scripts: Script[] }
  | { name: "intel"; errors: DependencyEvidence["errors"] }
  | { name: "telemetry"; data: TelemetryEvidence }
  | { name: "repository"; warnings: string[] }
  | { name: "obfuscation"; execution: ExecutionSpans[] };

/** All selected feature checks can run on saved evidence without the original source. */
export interface Evidence {
  readonly extension: ScanResult["extension"];
  readonly manifest: ManifestDeclarations;
  readonly observations: Observation[];
  readonly coverage: CoverageMetadata;
  readonly archiveWarnings: ArchiveWarning[];
  readonly filesExamined: Partial<Record<ModuleName, number>>;
  readonly inputs: ModuleInput[];
  readonly timings?: ModuleTimings;
}

export interface Extraction extends Evidence {
  readonly timings: ModuleTimings;
  toJSON(): Evidence;
}

function extensionMetadata(manifest: VsixManifest): ScanResult["extension"] {
  return {
    id: extensionId(manifest),
    name: manifest.displayName ?? manifest.name,
    version: manifest.version,
    ...(manifest.publisher === undefined ? {} : { publisher: manifest.publisher }),
  };
}

const IMPORT_USERS: readonly FeatureModule[] = [
  "deps",
  "intel",
  "execution",
  "obfuscation",
  "telemetry",
];

/** Collect selected facts from a loaded package without running detectors or reading datasets. */
export function extractFeatures(contents: VsixContents, options: ModuleOptions = {}): Extraction {
  validateModuleOptions(options);
  const start = performance.now();
  const timings: ModuleTimings = { load: 0, total: 0 };
  const filesExamined: Extraction["filesExamined"] = {};
  const inputs: ModuleInput[] = [];
  const warnings = nativeCoverageWarnings(contents);
  const archiveWarnings = contents.archiveWarnings ?? [];
  for (const warning of archiveWarnings) warnings.push(warning.message);
  const incomplete = new Set<FeatureModule>();
  const { manifest } = contents;
  let versionErrors: DependencyEvidence["errors"] | undefined;
  const selected = selectedFeatures(options);
  const observations: Observation[] = [];
  const overflows: LimitExceededObservation[] = [];
  const processFiles = new Set<string>();

  function limitFor(...consumers: FeatureModule[]): TakeObservation {
    return createObservationLimiter(options.observationLimits, (item) => {
      overflows.push(item);
      warnings.push(
        `Observation limit exceeded for ${item.observationKind} in ${JSON.stringify(item.location.file)}. Kept the first ${item.limit}.`,
      );
      for (const consumer of consumers) incomplete.add(consumer);
      if (item.observationKind === "process-execution" && processFiles.has(item.location.file)) {
        incomplete.add("execution");
      }
    });
  }

  // Large extensions can exceed the argument limit of push(...items).
  function record(items: Iterable<Observation>): void {
    for (const item of items) observations.push(item);
  }

  if (selected.some((name) => IMPORT_USERS.includes(name))) {
    const before = performance.now();
    for (const item of extractImports(contents, limitFor(...IMPORT_USERS))) {
      observations.push(item);
      if (selected.includes("execution") && isProcessImport(item.specifier)) {
        processFiles.add(item.location.file);
      }
    }
    timings["imports"] = performance.now() - before;
  }
  for (const name of selected) {
    const before = performance.now();
    switch (name) {
      case "ast": {
        const data = extractAST(contents, limitFor(name));
        filesExamined[name] = data.scripts.length;
        record(data.observations);
        if (data.warnings.length) incomplete.add(name);
        for (const script of data.scripts) {
          if (
            (script.recovery || script.failure !== undefined) &&
            processFiles.has(script.filename)
          ) {
            incomplete.add("execution");
          }
        }
        for (const warning of data.warnings) warnings.push(warning);
        inputs.push({ name, scripts: data.scripts });
        break;
      }
      case "deps":
      case "intel": {
        // Both modules report resolved versions. Only intel checks them against advisories.
        if (!versionErrors) {
          const dependencies = extractDependencies(contents, limitFor("deps", "intel"));
          versionErrors = dependencies.errors;
          record(dependencies.observations);
          for (const { file, error } of versionErrors) {
            warnings.push(`Dependency analysis incomplete for ${JSON.stringify(file)}: ${error}`);
          }
        }
        if (versionErrors.length) incomplete.add(name);
        if (name === "intel") inputs.push({ name, errors: versionErrors });
        break;
      }
      case "execution": {
        const data = extractExecution(contents, limitFor(name));
        record(data.observations);
        if (processFiles.size && !selected.includes("ast")) {
          const calls = extractAST(contents, limitFor(name), processFiles);
          record(calls.observations);
          if (calls.warnings.length) incomplete.add(name);
          for (const warning of calls.warnings) warnings.push(warning);
        }
        filesExamined[name] = data.filesExamined;
        break;
      }
      case "telemetry": {
        const { observations: references, ...data } = extractTelemetry(contents, limitFor(name));
        filesExamined[name] = data.files.length;
        record(references);
        inputs.push({ name, data });
        break;
      }
      case "repository": {
        const data = extractRepository(contents, limitFor(name));
        record(data.observations);
        if (data.warnings.length) incomplete.add(name);
        warnings.push(...data.warnings);
        inputs.push({ name, warnings: data.warnings });
        break;
      }
      case "ioc": {
        record(extractIocs(contents, limitFor(name)));
        break;
      }
      case "obfuscation": {
        const data = extractObfuscation(contents, limitFor(name));
        filesExamined[name] = data.filesExamined;
        record(data.observations);
        inputs.push({ name, execution: data.execution });
        break;
      }
      case "manifest":
        record(extractManifest(manifest));
        break;
    }
    timings[name] = performance.now() - before;
  }
  // Keep module observations visible in the CLI's limited preview.
  const hashStart = performance.now();
  record(extractHashes(contents));
  record(overflows);
  timings["hashes"] = performance.now() - hashStart;
  timings.total = performance.now() - start;
  const evidence: Evidence = {
    extension: extensionMetadata(manifest),
    manifest: manifestDeclarations(manifest),
    observations,
    coverage: coverageFor(
      selected,
      selected.filter((name) => incomplete.has(name)),
      warnings,
    ),
    archiveWarnings,
    filesExamined,
    inputs,
  };
  return {
    ...evidence,
    timings,
    toJSON: () => evidence,
  };
}
