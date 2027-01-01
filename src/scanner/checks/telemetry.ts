import type {
  Finding,
  ImportObservation,
  Observation,
  TelemetryCategory,
  TelemetryFieldObservation,
  TelemetryServiceInfo,
  UrlObservation,
} from "#internal/scanner/types.js";
import type { TelemetryEvidence } from "#internal/scanner/extractors/telemetry.js";

/**
 * Known telemetry SDK packages and their service info.
 */
const TELEMETRY_SDKS: Record<string, { name: string; category: TelemetryCategory }> = {
  // Crash reporting
  "@sentry/node": { name: "Sentry", category: "crash-reporting" },
  "@sentry/browser": { name: "Sentry", category: "crash-reporting" },
  "@sentry/react": { name: "Sentry", category: "crash-reporting" },
  "@sentry/vue": { name: "Sentry", category: "crash-reporting" },
  bugsnag: { name: "Bugsnag", category: "crash-reporting" },
  "@bugsnag/js": { name: "Bugsnag", category: "crash-reporting" },
  "@bugsnag/node": { name: "Bugsnag", category: "crash-reporting" },
  rollbar: { name: "Rollbar", category: "crash-reporting" },
  raygun4js: { name: "Raygun", category: "crash-reporting" },

  // Analytics
  mixpanel: { name: "Mixpanel", category: "analytics" },
  "mixpanel-browser": { name: "Mixpanel", category: "analytics" },
  "@amplitude/node": { name: "Amplitude", category: "analytics" },
  "@amplitude/analytics-browser": { name: "Amplitude", category: "analytics" },
  "@segment/analytics-node": { name: "Segment", category: "analytics" },
  "analytics-node": { name: "Segment", category: "analytics" },
  "@segment/analytics-next": { name: "Segment", category: "analytics" },
  "posthog-node": { name: "PostHog", category: "analytics" },
  "posthog-js": { name: "PostHog", category: "analytics" },
  heap: { name: "Heap", category: "analytics" },
  "heap-api": { name: "Heap", category: "analytics" },

  // APM
  applicationinsights: { name: "Azure Application Insights", category: "apm" },
  "dd-trace": { name: "Datadog", category: "apm" },
  newrelic: { name: "New Relic", category: "apm" },

  // VS Code specific
  "@vscode/extension-telemetry": { name: "VS Code Telemetry", category: "analytics" },
  "vscode-extension-telemetry": { name: "VS Code Telemetry", category: "analytics" },
};

/**
 * Patterns that indicate telemetry URL paths.
 * These patterns are conservative - we want to match actual API endpoints, not docs.
 */
const TELEMETRY_URL_PATTERNS = [
  /\/api\/telemetry/i,
  /\/v\d+\/track\b/i,
  /\/collect(?:\/v\d+)?$/i, // /collect or /collect/v1 at end of path
  /\/ingest\b/i,
  /\/metrics$/i, // /metrics at end of path
];

/**
 * Domains that are known documentation sites, not telemetry endpoints.
 * URLs from these domains should not trigger unknown telemetry detection.
 */
const DOCUMENTATION_DOMAINS = new Set([
  "nodejs.org",
  "developer.mozilla.org",
  "docs.github.com",
  "source.chromium.org",
  "github.com",
  "stackoverflow.com",
  "wikipedia.org",
  "w3.org",
  "tc39.es",
  "ecma-international.org",
  "typescriptlang.org",
  "reactjs.org",
  "vuejs.org",
  "angular.io",
]);

/**
 * Extract domain from a URL.
 */
function extractDomain(url: string): string | null {
  try {
    const parsed = new URL(url);
    return parsed.hostname.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Check if a domain is a known documentation site.
 */
function isDocumentationDomain(domain: string): boolean {
  // Check exact match
  if (DOCUMENTATION_DOMAINS.has(domain)) return true;

  // Check if it's a subdomain of a documentation domain
  for (const docDomain of DOCUMENTATION_DOMAINS) {
    if (domain.endsWith(`.${docDomain}`)) return true;
  }

  return false;
}

/**
 * Check if a URL looks like documentation rather than an API endpoint.
 * This helps filter out false positives from known telemetry service domains.
 */
function isDocumentationUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    const path = parsed.pathname.toLowerCase();

    // Documentation paths
    if (path.includes("/docs/")) return true;
    if (path.includes("/documentation/")) return true;
    if (path.includes("/blog/")) return true;
    if (path.includes("/guide/")) return true;
    if (path.includes("/tutorial/")) return true;
    if (path.includes("/help/")) return true;
    if (path.includes("/support/")) return true;
    if (path.includes("/faq/")) return true;

    // HTML pages are usually documentation, not API endpoints
    if (path.endsWith(".html")) return true;
    if (path.endsWith(".htm")) return true;

    // Marketing/info/UI pages
    if (path.includes("/home")) return true;
    if (path.includes("/organizations")) return true;
    if (path.includes("/billing/")) return true;
    if (path.includes("/settings/")) return true;
    if (path.includes("/projects/")) return true;

    return false;
  } catch {
    return false;
  }
}

/**
 * Check if a URL path matches telemetry patterns.
 */
function isTelemetryPath(url: string): boolean {
  try {
    const parsed = new URL(url);

    // Skip documentation domains
    const domain = parsed.hostname.toLowerCase();
    if (isDocumentationDomain(domain)) return false;

    return TELEMETRY_URL_PATTERNS.some((pattern) => pattern.test(parsed.pathname));
  } catch {
    return false;
  }
}

const PROXIMITY = 1000;

/** Match the same text that would fit inside the window around the SDK or URL start. */
function nearbyFields(fields: TelemetryFieldObservation[], start: number): string[] {
  const nearby = new Set<string>();
  const from = start - PROXIMITY;
  const to = start + PROXIMITY;
  for (const { field, matched, offsets } of fields) {
    // At the right edge, "filePath" still matches when the optional "s" falls outside.
    const length = field === "file_paths" ? matched.replace(/s$/i, "").length : matched.length;
    if (offsets.some((offset) => offset >= from && offset + length <= to)) nearby.add(field);
  }
  return [...nearby];
}

interface TelemetryService {
  name: string;
  category: TelemetryCategory;
  key: string;
  known: boolean;
}

function sdkService(specifier: string): TelemetryService | undefined {
  if (!Object.hasOwn(TELEMETRY_SDKS, specifier)) return undefined;
  const info = TELEMETRY_SDKS[specifier];
  if (!info) return undefined;
  return { name: info.name, category: info.category, key: `sdk:${specifier}`, known: true };
}

function endpointService(
  url: string,
  services: Map<string, TelemetryServiceInfo>,
): TelemetryService | undefined {
  const domain = extractDomain(url);
  if (domain === null || domain === "" || isDocumentationUrl(url)) return undefined;
  const info = services.get(domain);
  if (info !== undefined) {
    return { name: info.name, category: info.category, key: url, known: true };
  }
  if (!isTelemetryPath(url)) return undefined;
  return { name: domain, category: "analytics", key: url, known: false };
}

function telemetryFinding(
  item: ImportObservation | UrlObservation,
  service: TelemetryService,
  dataCollected: string[],
  optOutReferences: string[],
): Finding {
  const sdkPackage = item.kind === "import-reference" ? item.specifier : null;
  const detectionMethod =
    sdkPackage !== null ? `via SDK import (${sdkPackage})` : "via endpoint URL";
  return {
    id: "TELEMETRY_DETECTED",
    title: `Telemetry detected: ${service.name}`,
    description:
      `Extension references telemetry service ${service.name} ${detectionMethod}. ` +
      "Nearby field names are hints. This reference does not establish that a request runs, " +
      "which data it sends, or whether opt-out is enforced.",
    severity: "high",
    category: "telemetry",
    capabilities: ["network"],
    location: { file: item.location.file, line: item.location.line, column: item.location.column },
    metadata: {
      endpoint: item.kind === "url-reference" ? item.url : null,
      isKnownService: service.known,
      serviceName: service.name,
      sdkPackage,
      serviceCategory: service.category,
      dataCollected,
      optOut: { enforcement: "unverified", references: optOutReferences },
    },
  };
}

export function checkTelemetry(
  { files, optOutReferences }: TelemetryEvidence,
  observations: readonly Observation[],
  telemetryServices: Map<string, TelemetryServiceInfo>,
): Finding[] {
  const references = observations.filter(
    (item) =>
      item.kind === "import-reference" ||
      item.kind === "url-reference" ||
      item.kind === "telemetry-field",
  );
  const byFile = Map.groupBy(references, (item) => item.location.file);
  const seenReferences = new Set<string>();
  const settings = optOutReferences.toSorted();
  const findings: Finding[] = [];
  // Choose a stable first source site for identical references, independent of archive order.
  for (const file of files.toSorted()) {
    const items = byFile.get(file);
    if (!items) continue;
    const fields = items.filter((item) => item.kind === "telemetry-field");
    for (const item of items) {
      if (item.kind === "telemetry-field") continue;
      const service =
        item.kind === "url-reference"
          ? endpointService(item.url, telemetryServices)
          : sdkService(item.specifier);
      if (!service || seenReferences.has(service.key)) continue;
      seenReferences.add(service.key);
      const dataCollected = nearbyFields(fields, item.location.start);
      findings.push(telemetryFinding(item, service, dataCollected, settings));
    }
  }
  return findings;
}
