import type { DependencyObservation, VsixContents } from "#internal/scanner/types.js";
import { getStringContent } from "#internal/scanner/source-file.js";
import type { TakeObservation } from "#internal/scanner/observation-limits.js";

export interface DependencyEvidence {
  observations: DependencyObservation[];
  errors: { file: string; error: string }[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function getStringField(record: Record<string, unknown>, field: string): string | null {
  const value = record[field];
  return typeof value === "string" ? value : null;
}

function isDevOnlyLockEntry(record: Record<string, unknown>): boolean {
  return record["dev"] === true || record["devOptional"] === true;
}

function packageNameFromNodeModulesPath(path: string): string | null {
  const marker = "node_modules/";
  const markerIndex = path.lastIndexOf(marker);
  if (markerIndex === -1) return null;

  const parts = path.slice(markerIndex + marker.length).split("/");
  const first = parts[0];
  if (first === undefined || first === "") return null;

  if (first.startsWith("@")) {
    const second = parts[1];
    return second !== undefined && second !== "" ? `${first}/${second}` : null;
  }

  return first;
}

function pointerToken(key: string): string {
  return key.replaceAll("~", "~0").replaceAll("/", "~1");
}

function readLockfile(
  file: string,
  lock: Record<string, unknown>,
  observations: DependencyObservation[],
  take?: TakeObservation,
): void {
  const shrinkwrap = file === "npm-shrinkwrap.json";
  const packages = lock["packages"];
  if (isRecord(packages)) {
    for (const [path, entry] of Object.entries(packages)) {
      if (!isRecord(entry) || isDevOnlyLockEntry(entry)) continue;
      const name = packageNameFromNodeModulesPath(path);
      const version = getStringField(entry, "version");
      if (name === null || name === "" || version === null || version === "") continue;
      if (take && !take("dependency-version", file)) return;
      observations.push({
        kind: "dependency-version",
        name,
        version,
        source: shrinkwrap ? "npm-shrinkwrap" : "package-lock",
        location: { file, pointer: `/packages/${pointerToken(path)}/version` },
      });
    }
  }

  // npm v1 represents nested installations as a tree. Ignore development-only subtrees.
  const pending = [{ parent: lock, pointer: "" }];
  for (const { parent, pointer } of pending) {
    const dependencies = parent["dependencies"];
    if (!isRecord(dependencies)) continue;
    for (const [name, entry] of Object.entries(dependencies)) {
      if (!isRecord(entry) || isDevOnlyLockEntry(entry)) continue;
      const path = `${pointer}/dependencies/${pointerToken(name)}`;
      const version = getStringField(entry, "version");
      if (version !== null && version !== "") {
        if (take && !take("dependency-version", file)) return;
        observations.push({
          kind: "dependency-version",
          name,
          version,
          source: shrinkwrap ? "npm-shrinkwrap-v1" : "package-lock-v1",
          location: { file, pointer: path + "/version" },
        });
      }
      if (isRecord(entry["dependencies"])) pending.push({ parent: entry, pointer: path });
    }
  }
}

/** Collect runtime version evidence regardless of whether an advisory exists. */
export function extractDependencies(
  contents: VsixContents,
  take?: TakeObservation,
): DependencyEvidence {
  const observations: DependencyObservation[] = [];
  const errors: DependencyEvidence["errors"] = [];
  for (const [file, buffer] of contents.files) {
    const lockfile = file === "package-lock.json" || file === "npm-shrinkwrap.json";
    const bundled = file.includes("node_modules/") && file.endsWith("/package.json");
    if (!lockfile && !bundled) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(getStringContent(contents, file, buffer));
    } catch (error) {
      errors.push({ file, error: error instanceof Error ? error.message : String(error) });
      continue;
    }
    if (!isRecord(parsed)) {
      errors.push({ file, error: "Expected a JSON object" });
    } else if (lockfile) {
      readLockfile(file, parsed, observations, take);
    } else {
      const name = getStringField(parsed, "name") ?? packageNameFromNodeModulesPath(file);
      const version = getStringField(parsed, "version");
      if (name !== null && name !== "" && version !== null && version !== "")
        observations.push({
          kind: "dependency-version",
          name,
          version,
          source: "bundled-node-module",
          location: { file, pointer: "/version" },
        });
    }
  }
  return { observations, errors };
}
