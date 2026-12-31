import { inspect } from "node:util";
import type { ArchiveWarning, Finding, Severity } from "#internal/scanner/types.js";

const SEVERITY_ORDER: Record<Severity, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

function filterBySeverity(findings: Finding[], minSeverity: Severity): Finding[] {
  const minLevel = SEVERITY_ORDER[minSeverity];
  return findings.filter((f) => SEVERITY_ORDER[f.severity] >= minLevel);
}

const FINGERPRINT_METADATA_KEYS = [
  "sha256",
  "domain",
  "ip",
  "wallet",
  "rule",
  "ruleFile",
  "command",
  "endpoint",
  "sdkPackage",
  "package",
  "version",
  "advisory",
  "script",
  "dependency",
  "blocklistEntry",
  "repo",
  "ref",
  "entryName",
  "normalizedPath",
  "matched",
  "codeSnippet",
];

function findingEvidenceFingerprint(finding: Finding): [string, string][] {
  const metadata = finding.metadata;
  if (!metadata) return [];

  const values: [string, string][] = [];
  for (const key of FINGERPRINT_METADATA_KEYS) {
    const value = metadata[key];
    if (value !== undefined && value !== null) {
      const evidence =
        typeof value === "string"
          ? value
          : inspect(value, {
              sorted: true,
              customInspect: false,
              depth: null,
              maxStringLength: null,
              maxArrayLength: null,
            });
      values.push([key, evidence]);
    }
  }

  return values;
}

function deduplicateFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const result: Finding[] = [];

  for (const finding of findings) {
    const key = JSON.stringify([
      finding.id,
      finding.location?.file ?? "",
      finding.location?.line ?? "",
      finding.location?.column ?? "",
      finding.location?.byteOffset ?? "",
      findingEvidenceFingerprint(finding),
    ]);
    if (!seen.has(key)) {
      seen.add(key);
      result.push(finding);
    }
  }

  return result;
}

function sortFindings(findings: Finding[]): Finding[] {
  return findings.sort((a, b) => {
    const severityDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (severityDiff !== 0) return severityDiff;
    return a.id.localeCompare(b.id);
  });
}

export function archiveWarningsToFindings(warnings: readonly ArchiveWarning[]): Finding[] {
  return warnings.map((warning) => ({
    id: warning.id,
    title: warning.title,
    description: warning.message,
    severity: warning.severity,
    category: "archive",
    location: {
      file: warning.normalizedPath ?? warning.entryName,
    },
    metadata: {
      entryName: warning.entryName,
      normalizedPath: warning.normalizedPath,
      reason: warning.reason,
    },
  }));
}

/** Filtering, deduplication and ranking apply only to findings. */
export function prepareFindings(findings: Finding[], severity: Severity): Finding[] {
  return sortFindings(filterBySeverity(deduplicateFindings(findings), severity));
}
