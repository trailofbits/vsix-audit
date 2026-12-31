export type Severity = "low" | "medium" | "high" | "critical";

export const SEVERITIES = ["low", "medium", "high", "critical"] as const;

export type OutputFormat = "text" | "json" | "sarif";

export const OUTPUT_FORMATS = ["text", "json", "sarif"] as const;

export type Registry = "marketplace" | "openvsx" | "cursor";

export const MODULE_NAMES = [
  "manifest",
  "execution",
  "deps",
  "intel",
  "obfuscation",
  "ast",
  "ioc",
  "yara",
  "telemetry",
  "repository",
] as const;
export type ModuleName = (typeof MODULE_NAMES)[number];

export type IntelMode = "local" | "none";

export const INTEL_MODES = ["local", "none"] as const;

export interface ModuleTimings {
  load: number;
  total: number;
  [module: string]: number;
}

export interface ScanOptions {
  output: OutputFormat;
  severity: Severity;
  modules?: ModuleName[];
  /** Override the number of observations retained per kind in each file. */
  observationLimits?: ObservationLimits;
  profile?: boolean;
  strict?: boolean;
  requireYara?: boolean;
  intel?: IntelMode;
  /** Verify declared source repositories over GitHub's API; disabled by default. */
  checkRepository?: boolean;
}

export interface FindingMetadata {
  matched?: string | undefined;
  matches?: YaraStringMatch[];
  totalMatches?: number;
  legitimateUses?: string[] | undefined;
  redFlags?: string[] | undefined;
  [key: string]: unknown;
}

export interface YaraStringMatch {
  identifier: string;
  offset: number;
  /** YARA-X's escaped excerpt, limited to 120 characters. */
  match: string;
}

export const CAPABILITY_NAMES = [
  "network",
  "execution",
  "fileAccess",
  "credentials",
  "obfuscation",
] as const;
export type Capability = (typeof CAPABILITY_NAMES)[number];

export type SourceObservationKind =
  | "network-request"
  | "network-client"
  | "file-read"
  | "file-write"
  | "process-execution"
  | "code-execution"
  | "module-load"
  | "credential-access"
  | "dynamic-call";

/** Statically available argument values; unresolved expressions are never evaluated. */
export type ObservedValue =
  | { kind: "literal"; value: string | number | boolean | null }
  | { kind: "array"; items: ObservedValue[] }
  | { kind: "object"; properties: Record<string, ObservedValue> }
  | { kind: "unresolved"; expression: string };

/** A source observation describes syntax, without asserting reachability or maliciousness. */
export interface SourceObservation {
  kind: SourceObservationKind;
  capability: Capability;
  api: string;
  evidence: "call" | "import";
  arguments: ObservedValue[];
  /** Source excerpt, limited to 200 UTF-16 code units; the location retains the full span. */
  snippet: string;
  location: {
    file: string;
    /** One-based lines and UTF-16 columns, with an exclusive end. */
    line: number;
    column: number;
    endLine: number;
    endColumn: number;
    /** Zero-based UTF-16 offsets into the original source, with an exclusive end. */
    start: number;
    end: number;
  };
}

/** Declarations in the root package.json, independent of whether their files are present. */
export type ManifestObservation =
  | {
      kind: "theme-contributions";
      themes: number;
      iconThemes: number;
      location: { file: "package.json"; pointer: "/contributes" };
    }
  | {
      kind: "node-entry-point";
      path: string;
      location: { file: "package.json"; pointer: "/main" };
    }
  | {
      kind: "web-entry-point";
      path: string;
      location: { file: "package.json"; pointer: "/browser" };
    };

/** A version recorded in an npm lockfile or in a bundled package's own manifest. */
export interface DependencyObservation {
  kind: "dependency-version";
  name: string;
  version: string;
  source:
    | "package-lock"
    | "npm-shrinkwrap"
    | "package-lock-v1"
    | "npm-shrinkwrap-v1"
    | "bundled-node-module";
  location: { file: string; pointer: string };
}

/** One-based line and column, zero-based UTF-16 offsets with an exclusive end. */
export interface TextMatchLocation {
  file: string;
  line: number;
  column: number;
  start: number;
  end: number;
}

/** Literal module reference found in source text, independently of AST parsing. */
export interface ImportObservation {
  kind: "import-reference";
  syntax: "import" | "require" | "dynamic-import";
  specifier: string;
  /** Root package name for bare npm specifiers, including scoped subpaths. */
  packageName?: string;
  location: TextMatchLocation;
}

/** A text match alone does not establish that the referenced operation runs. */
export interface ExecutionObservation {
  kind: "execution-reference";
  pattern:
    | "executeTask"
    | "newTask"
    | "shellExecution"
    | "process"
    | "presentation"
    | "npm"
    | "github"
    | "commit";
  matched: string;
  location: TextMatchLocation;
  /** For process names, whether the text that follows looks like a normal or optional call. */
  callLike?: boolean;
  github?: { repo: string; ref: string };
}

/** Raw HTTP(S) text match. The URL may be invalid or appear in a comment. */
export interface UrlObservation {
  kind: "url-reference";
  url: string;
  location: TextMatchLocation;
}

/** A field name in script text. Its presence alone says nothing about transmission. */
export interface TelemetryFieldObservation {
  kind: "telemetry-field";
  field: string;
  matched: string;
  /** First occurrence of this exact spelling in the file. */
  location: TextMatchLocation;
  /** All start offsets, including the first, in UTF-16 code units. */
  offsets: number[];
}

export interface RepositoryObservation {
  kind: "repository-link";
  value: string;
  location: { file: string; field: string };
}

export interface FileHashObservation {
  kind: "file-hash";
  sha256: string;
  size: number;
  location: { file: string };
}

type IocLocation =
  | { file: string; line: number; column: number }
  | { file: string; byteOffset: number };

/** Text candidates are syntactic matches, independent of any intelligence list. */
export type IocObservation =
  | FileHashObservation
  | {
      kind: "domain-candidate" | "ip-candidate";
      value: string;
      /** Repetitions on one line share the position of the first match. */
      count: number;
      location: IocLocation;
    }
  | { kind: "github-account"; value: string; matched: string; location: IocLocation }
  | {
      kind: "wallet-candidate";
      value: string;
      currency: string;
      /** Inside a long Base64 run, a certificate body or an npm lockfile integrity digest. */
      encoded: boolean;
      location: { file: string; line: number; column: number };
    };

/** Character offset is zero-based in UTF-16. Lines and columns start at one. */
export interface UnicodeMatch {
  index: number;
  line: number;
  column: number;
  matched: string;
  context: string;
}

export interface UnicodeSummary {
  count: number;
  /** First five candidate code points and context of the first match. */
  codePoints: string[];
  snippet: string;
  location: { file: string; line: number; column: number };
}

export interface UnicodeObservation extends UnicodeSummary {
  kind: "unicode";
  pattern:
    | "zero-width"
    | "variation-selector"
    | "bidi"
    | "ascii-escape"
    | "homoglyph"
    | "invisible";
  /** All non-exempt variation selectors or bidi controls of this pattern in this file. */
  occurrences?: UnicodeMatch[];
}

export interface EntropyObservation {
  kind: "entropy";
  regions: number;
  first: number;
  peak: number;
  location: { file: string; line: number };
}

type FeatureObservation =
  | ManifestObservation
  | ImportObservation
  | IocObservation
  | UnicodeObservation
  | EntropyObservation
  | SourceObservation
  | DependencyObservation
  | ExecutionObservation
  | UrlObservation
  | TelemetryFieldObservation
  | RepositoryObservation;

export type FeatureKind = FeatureObservation["kind"];
export type ObservationLimits = Partial<Record<FeatureKind, number>>;

/** Once per file and kind, when the first additional observation is omitted. */
export interface LimitExceededObservation {
  kind: "limit-exceeded";
  observationKind: FeatureKind;
  limit: number;
  location: { file: string };
}

export type Observation = FeatureObservation | LimitExceededObservation;
export type ObservationKind = Observation["kind"];

/** Validated declarations from the root package.json, independent of check selection. */
export const MANIFEST_FIELDS = [
  "main",
  "browser",
  "activationEvents",
  "extensionDependencies",
  "dependencies",
  "devDependencies",
  "scripts",
] as const;
export type ManifestDeclarations = Pick<VsixManifest, (typeof MANIFEST_FIELDS)[number]>;

export interface Finding {
  readonly id: string;
  readonly title: string;
  readonly description: string;
  readonly severity: Severity;
  readonly category: string;
  readonly capabilities?: readonly Capability[];
  readonly location?: {
    readonly file: string;
    /** One-based line and UTF-16 column in text files. */
    readonly line?: number;
    readonly column?: number;
    /** Zero-based byte position, including for binary evidence. */
    readonly byteOffset?: number;
  };
  readonly metadata?: FindingMetadata;
}

export interface CheckResult {
  findings: Finding[];
  warnings: string[];
}

export interface CheckSummary {
  readonly name: string;
  readonly status: "completed" | "incomplete" | "skipped";
  readonly description: string;
  readonly filesExamined?: number;
  readonly rulesApplied?: number;
  readonly skipReason?: string;
}

export interface ScanResult {
  readonly extension: {
    readonly id: string;
    readonly name: string;
    readonly version: string;
    readonly publisher?: string;
  };
  readonly findings: Finding[];
  readonly manifest: ManifestDeclarations;
  /** Source facts retained independently of threat intelligence and severity filtering. */
  readonly observations: Observation[];
  /** One entry per module in MODULE_NAMES order, describing this detection run. */
  readonly inventory: CheckSummary[];
  metadata: {
    scannedAt: string;
    scanDuration: number;
    /** Absolute source directory for an installed-extension scan. */
    sourcePath?: string;
    registry?: Registry;
    intel?: IntelMode;
    timings?: ModuleTimings;
    coverage: CoverageMetadata;
  };
}

export interface CoverageMetadata {
  degraded: boolean;
  warnings: string[];
  completedModules: ModuleName[];
  incompleteModules: ModuleName[];
  skippedModules: ModuleName[];
}

export interface ArchiveWarning {
  id: string;
  title: string;
  message: string;
  severity: Severity;
  entryName: string;
  normalizedPath?: string;
  reason: string;
}

export interface ArtifactEntry {
  originalPath: string;
  path?: string;
  size: number;
  compressedSize?: number;
  uncompressedSize?: number;
  /** SHA-256 of the original bytes, cached on first feature extraction. */
  sha256?: string;
  skipped: boolean;
  skipReason?: string;
}

export interface PackageMetadata {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  scripts?: Record<string, string>;
}

export interface VsixManifest extends PackageMetadata {
  name: string;
  displayName?: string;
  publisher?: string;
  version: string;
  description?: string;
  main?: string;
  browser?: string;
  activationEvents?: string[];
  extensionDependencies?: string[];
  contributes?: {
    themes?: Array<{
      id?: string;
      label?: string;
      path?: string;
    }>;
    iconThemes?: Array<{
      id?: string;
      label?: string;
      path?: string;
    }>;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface VsixContents {
  manifest: VsixManifest;
  files: Map<string, Buffer>;
  basePath: string;
  archiveWarnings?: ArchiveWarning[];
  artifacts?: ArtifactEntry[];
  /** Pre-computed UTF-8 string contents, keyed by filename */
  stringContents?: Map<string, string>;
}

export interface BlocklistEntry {
  id: string;
  name: string;
  reason: string;
  campaign?: string;
  platform?: string;
  addedDate?: string;
  reference?: string;
}

export interface MaliciousNpmVersionAdvisory {
  name: string;
  affectedVersions: string[];
  advisory: string;
  reason: string;
  campaign?: string;
  references?: string[];
}

export type TelemetryCategory = "analytics" | "crash-reporting" | "apm";

export interface TelemetryServiceInfo {
  name: string;
  category: TelemetryCategory;
  domains: string[];
}

export interface PackageIntel {
  blocklist: BlocklistEntry[];
  maliciousNpmPackages: Set<string>;
  maliciousNpmVersions: Map<string, MaliciousNpmVersionAdvisory[]>;
}

export interface IocData {
  hashes: Set<string>;
  domains: Set<string>;
  ips: Set<string>;
  wallets: Set<string>;
  blockchainAllowlist: Set<string>;
  githubC2Accounts: Set<string>;
}

export interface ZooData extends PackageIntel, IocData {
  telemetryServices: Map<string, TelemetryServiceInfo>;
}

export interface BatchScanResult {
  results: ScanResult[];
  errors: Array<{ path: string; error: string }>;
  /** Searched stores and inventory scope for installed scans, including failed discovery. */
  discovery?: InstalledScanScope;
  summary: {
    totalFiles: number;
    scannedFiles: number;
    failedFiles: number;
    totalFindings: number;
    findingsBySeverity: Record<Severity, number>;
    scanDuration: number;
  };
}

export interface InstalledScanScope {
  roots: string[];
  scope: string;
}
