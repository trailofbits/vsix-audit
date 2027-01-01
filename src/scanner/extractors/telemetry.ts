import { JS_EXTENSIONS } from "#internal/scanner/constants.js";
import { extractUrls } from "#internal/scanner/extractors/urls.js";
import type { TakeObservation } from "#internal/scanner/observation-limits.js";
import type {
  TelemetryFieldObservation,
  VsixContents,
  VsixManifest,
  UrlObservation,
} from "#internal/scanner/types.js";
import { sourceFiles, type SourceFile } from "#internal/scanner/source-file.js";

export interface TelemetryEvidence {
  files: string[];
  optOutReferences: string[];
}

const FIELD_PATTERNS: Array<{ pattern: RegExp; field: string }> = [
  { pattern: /extension[_-]?version/gi, field: "extension_version" },
  { pattern: /vscode[_-]?version/gi, field: "vscode_version" },
  { pattern: /os[_-]?platform/gi, field: "os_platform" },
  { pattern: /os[_-]?version/gi, field: "os_version" },
  { pattern: /machine[_-]?id/gi, field: "machine_id" },
  { pattern: /session[_-]?id/gi, field: "session_id" },
  { pattern: /user[_-]?id/gi, field: "user_id" },
  { pattern: /workspace[_-]?info/gi, field: "workspace_info" },
  { pattern: /file[_-]?paths?/gi, field: "file_paths" },
  { pattern: /user[_-]?behavior/gi, field: "user_behavior" },
  { pattern: /language[_-]?id/gi, field: "language_id" },
  { pattern: /activation[_-]?event/gi, field: "activation_event" },
  { pattern: /command[_-]?id/gi, field: "command_id" },
  { pattern: /error[_-]?stack/gi, field: "error_stack" },
  { pattern: /performance[_-]?metrics/gi, field: "performance_metrics" },
];

/** Store each spelling once per file, including offsets far from any SDK or URL. */
function extractFields(script: SourceFile, take: TakeObservation): TelemetryFieldObservation[] {
  const { content } = script;
  const fields = new Map<string, TelemetryFieldObservation>();
  for (const { pattern, field } of FIELD_PATTERNS) {
    for (const match of content.matchAll(pattern)) {
      const matched = match[0];
      const existing = fields.get(matched);
      if (existing) {
        existing.offsets.push(match.index);
        continue;
      }
      if (!take("telemetry-field", script.filename)) continue;
      fields.set(matched, {
        kind: "telemetry-field",
        field,
        matched,
        location: script.location(match),
        offsets: [match.index],
      });
    }
  }
  return [...fields.values()];
}

function manifestTelemetrySettings(manifest: VsixManifest): string[] {
  const configuration = manifest.contributes?.["configuration"];
  const configurations: unknown[] = Array.isArray(configuration) ? configuration : [configuration];
  const settings: string[] = [];
  for (const item of configurations) {
    if (typeof item !== "object" || item === null || !("properties" in item)) continue;
    const properties = item.properties;
    if (typeof properties !== "object" || properties === null) continue;
    for (const key of Object.keys(properties)) {
      if (/telemetry|analytics|tracking/i.test(key)) settings.push(key);
    }
  }
  return settings;
}

export function extractTelemetry(
  contents: VsixContents,
  take: TakeObservation,
): TelemetryEvidence & {
  observations: (UrlObservation | TelemetryFieldObservation)[];
} {
  const files: string[] = [];
  const observations: (UrlObservation | TelemetryFieldObservation)[] = [];
  const references = new Set(manifestTelemetrySettings(contents.manifest));
  for (const script of sourceFiles(contents, JS_EXTENSIONS)) {
    const { content, filename } = script;
    files.push(filename);
    for (const url of extractUrls(script)) {
      if (!take(url.kind, filename)) break;
      observations.push(url);
    }
    for (const field of extractFields(script, take)) observations.push(field);
    if (/\bisTelemetryEnabled\b/.test(content)) references.add("isTelemetryEnabled");
    const settings = /(?:get|config\.get)\s*\(\s*["']([^"']*telemetry[^"']*)["']/gi;
    for (const match of content.matchAll(settings)) {
      if (match[1] !== undefined) references.add(match[1]);
    }
  }
  return { files, observations, optOutReferences: [...references] };
}
