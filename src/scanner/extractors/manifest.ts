import {
  MANIFEST_FIELDS,
  type ManifestDeclarations,
  type ManifestObservation,
  type VsixManifest,
} from "#internal/scanner/types.js";

/** Preserve the same root declarations for every selection, including an empty selection. */
export function manifestDeclarations(manifest: VsixManifest): ManifestDeclarations {
  return Object.fromEntries(
    MANIFEST_FIELDS.filter((field) => manifest[field] !== undefined).map((field) => [
      field,
      manifest[field],
    ]),
  );
}

export function extractManifest(manifest: VsixManifest): ManifestObservation[] {
  const observations: ManifestObservation[] = [];
  const themes = manifest.contributes?.themes?.length ?? 0;
  const iconThemes = manifest.contributes?.iconThemes?.length ?? 0;
  if (themes > 0 || iconThemes > 0) {
    observations.push({
      kind: "theme-contributions",
      themes,
      iconThemes,
      location: { file: "package.json", pointer: "/contributes" },
    });
  }
  if (manifest.main !== undefined) {
    observations.push({
      kind: "node-entry-point",
      path: manifest.main,
      location: { file: "package.json", pointer: "/main" },
    });
  }
  if (manifest.browser !== undefined) {
    observations.push({
      kind: "web-entry-point",
      path: manifest.browser,
      location: { file: "package.json", pointer: "/browser" },
    });
  }
  return observations;
}
