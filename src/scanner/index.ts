/** Side-effect-free scanner entry point shared by the CLI and local callers. */
export { loadExtension } from "#internal/scanner/vsix.js";
export { scanYara } from "#internal/scanner/checks/yara.js";
export { scanExtension } from "#internal/scanner/scan.js";
export { extractFeatures, type Evidence, type Extraction } from "#internal/scanner/extract.js";
export type { ObfuscationMeasurements } from "#internal/scanner/extractors/obfuscation-measurements.js";
export { detectFromFeatures, detectIocs } from "#internal/scanner/detect.js";
export {
  validateScanOptions,
  type DetectionOptions,
  type FeatureModule,
  type ModuleOptions,
} from "#internal/scanner/options.js";
export { MODULE_NAMES } from "#internal/scanner/types.js";
export { DEFAULT_OBSERVATION_LIMITS } from "#internal/scanner/observation-limits.js";
export type {
  BatchScanResult,
  CheckSummary,
  CheckResult,
  CoverageMetadata,
  ExecutionObservation,
  FeatureKind,
  Finding,
  ImportObservation,
  FileHashObservation,
  IocObservation,
  LimitExceededObservation,
  ManifestDeclarations,
  ManifestObservation,
  ModuleName,
  ModuleTimings,
  Observation,
  ObservationKind,
  ObservationLimits,
  RepositoryObservation,
  ScanOptions,
  ScanResult,
  Severity,
  SourceObservation,
  TelemetryFieldObservation,
  UnicodeMatch,
  UnicodeObservation,
  UrlObservation,
  VsixContents,
} from "#internal/scanner/types.js";
export type { BatchScanCallbacks, BatchScanOptions } from "#internal/scanner/batch.js";
export { findVsixFiles, scanDirectory, scanPaths } from "#internal/scanner/batch.js";
