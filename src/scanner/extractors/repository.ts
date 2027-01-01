import sax from "sax";
import { parseGitHubRepository } from "#internal/scanner/repository-links.js";
import type { TakeObservation } from "#internal/scanner/observation-limits.js";
import type { QualifiedTag, Tag } from "sax";
import type { RepositoryObservation, VsixContents } from "#internal/scanner/types.js";

interface RepositoryLink {
  value: string;
  file: string;
  field: string;
}

interface RepositoryLinks {
  links: RepositoryLink[];
  warnings: string[];
}

export interface RepositoryEvidence {
  observations: RepositoryObservation[];
  warnings: string[];
}

const SOURCE_FIELDS = new Set([
  "Microsoft.VisualStudio.Services.Links.Source",
  "Microsoft.VisualStudio.Services.Links.GitHub",
]);
const MAX_MANIFEST_BYTES = 1024 * 1024;

function packageRepository(contents: VsixContents): RepositoryLinks {
  const repository = contents.manifest["repository"];
  if (repository === undefined) return { links: [], warnings: [] };
  const value =
    typeof repository === "object" && repository !== null && "url" in repository
      ? repository.url
      : repository;
  if (typeof value !== "string" || value.trim() === "") {
    return {
      links: [],
      warnings: ["Cannot check package.json repository: provide a repository URL or {url} object."],
    };
  }
  return { links: [{ value, file: "package.json", field: "repository" }], warnings: [] };
}

function addVsixProperty(tag: Tag | QualifiedTag, links: RepositoryLink[], file: string): void {
  const id = tag.attributes["Id"];
  if (typeof id !== "string" || !SOURCE_FIELDS.has(id)) return;
  const value = tag.attributes["Value"];
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`source property ${id} must contain a URL`);
  }
  links.push({ value, file, field: id });
}

function vsixRepositoryLinks(file: string, buffer: Buffer): RepositoryLink[] {
  if (buffer.length > MAX_MANIFEST_BYTES) throw new Error("VSIX manifest exceeds 1 MiB limit");
  const options = { position: false, strictEntities: true };
  const xml = sax.parser(true, options);
  const path: string[] = [];
  const links: RepositoryLink[] = [];
  let root: string | undefined;
  xml.onerror = (error): never => {
    throw error;
  };
  xml.ondoctype = (): never => {
    throw new Error("DOCTYPE declarations are not supported");
  };
  xml.onopentag = (tag): void => {
    if (path.length === 32) throw new Error("VSIX manifest exceeds 32 nested elements");
    path.push(tag.name.split(":").at(-1) ?? "");
    root ??= path[0];
    if (path.join("/") !== "PackageManifest/Metadata/Properties/Property") return;
    addVsixProperty(tag, links, file);
  };
  xml.onclosetag = (): void => {
    path.pop();
  };
  xml.write(buffer.toString("utf8")).close();
  if (root !== "PackageManifest") throw new Error("VSIX metadata requires a PackageManifest root");
  return links;
}

/** Read source links from the extension's root package and VSIX metadata without network access. */
export function collectRepositoryLinks(contents: VsixContents): RepositoryLinks {
  const result = packageRepository(contents);
  const manifest = [...contents.files].find(
    ([file]) => file.toLowerCase() === "extension.vsixmanifest",
  );
  if (manifest === undefined) {
    const skipped = contents.artifacts?.some(
      (entry) =>
        entry.skipped &&
        (entry.path ?? entry.originalPath).toLowerCase() === "extension.vsixmanifest",
    );
    if (skipped === true) {
      result.warnings.push(
        "Cannot check source links: VSIX metadata was skipped. Inspect the archive.",
      );
    }
    return result;
  }
  const [file, buffer] = manifest;
  try {
    result.links.push(...vsixRepositoryLinks(file, buffer));
  } catch (error) {
    const reason = error instanceof Error ? error.message : "invalid XML";
    result.warnings.push(`Cannot check ${file} source links: ${reason}. Inspect the metadata.`);
  }
  return result;
}

/** Keep normalized GitHub links and diagnostics without retaining raw URLs or credentials. */
export function extractRepository(
  contents: VsixContents,
  take?: TakeObservation,
): RepositoryEvidence {
  const { links, warnings } = collectRepositoryLinks(contents);
  const observations: RepositoryObservation[] = [];
  for (const { value, file, field } of links) {
    const repo = parseGitHubRepository(value);
    if (repo === null) {
      const warning = `Cannot verify ${file} ${field}; check the GitHub link or inspect manually.`;
      if (!warnings.includes(warning)) warnings.push(warning);
      continue;
    }
    if (take && !take("repository-link", file)) continue;
    observations.push({ kind: "repository-link", value: repo.url, location: { file, field } });
  }
  return { observations, warnings };
}
