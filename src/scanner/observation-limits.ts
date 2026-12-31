import type {
  FeatureKind,
  LimitExceededObservation,
  ObservationLimits,
} from "#internal/scanner/types.js";

/** Per-file defaults calibrated on real extensions. */
export const DEFAULT_OBSERVATION_LIMITS = Object.freeze({
  "code-execution": 60,
  "credential-access": 100,
  "dependency-version": 1420,
  "domain-candidate": 841850,
  "dynamic-call": 120,
  entropy: 10,
  "execution-reference": 3170,
  "file-hash": 10,
  "file-read": 200,
  "file-write": 180,
  "github-account": 490,
  "import-reference": 6550,
  "ip-candidate": 3410,
  "module-load": 6320,
  "network-client": 20,
  "network-request": 50,
  "node-entry-point": 10,
  "process-execution": 256,
  "repository-link": 20,
  "telemetry-field": 210,
  "theme-contributions": 10,
  unicode: 30,
  "url-reference": 7530,
  "wallet-candidate": 2360,
  "web-entry-point": 10,
} satisfies Record<FeatureKind, number>);

export function validateObservationLimits(limits: unknown): void {
  if (limits === undefined) return;
  if (limits === null || typeof limits !== "object" || Array.isArray(limits))
    throw new Error("Expected observation limits keyed by observation kind");
  for (const [kind, value] of Object.entries(limits)) {
    if (!Object.hasOwn(DEFAULT_OBSERVATION_LIMITS, kind))
      throw new Error(`Unknown observation kind: ${kind}`);
    if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1)
      throw new Error(`Observation limit for ${kind} must be a positive safe integer`);
  }
}

export type TakeObservation = (kind: FeatureKind, file: string) => boolean;

/**
 * Count rows after grouping or deduplication. Singletons such as file hashes,
 * entry points and entropy summaries always fit a positive per-file limit.
 */
export function createObservationLimiter(
  overrides: ObservationLimits | undefined,
  onExceeded: (item: LimitExceededObservation) => void,
): TakeObservation {
  const counts = new Map<string, Partial<Record<FeatureKind, number>>>();
  return (kind, file) => {
    let perFile = counts.get(file);
    if (!perFile) {
      perFile = {};
      counts.set(file, perFile);
    }
    const limit = overrides?.[kind] ?? DEFAULT_OBSERVATION_LIMITS[kind];
    const count = perFile[kind] ?? 0;
    if (count > limit) return false;
    perFile[kind] = count + 1;
    if (count < limit) return true;
    onExceeded({ kind: "limit-exceeded", observationKind: kind, limit, location: { file } });
    return false;
  };
}
