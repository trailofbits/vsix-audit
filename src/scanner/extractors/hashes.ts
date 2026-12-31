import type { ArtifactEntry, FileHashObservation, VsixContents } from "#internal/scanner/types.js";
import { computeSha256 } from "#internal/scanner/utils.js";

/** Record every loaded file once, regardless of which detectors will run. */
export function extractHashes(contents: VsixContents): FileHashObservation[] {
  const artifacts = new Map<string, ArtifactEntry>();
  for (const artifact of contents.artifacts ?? []) {
    if (!artifact.skipped && artifact.path !== undefined) artifacts.set(artifact.path, artifact);
  }
  return Array.from(contents.files, ([file, buffer]) => {
    const artifact = artifacts.get(file);
    const sha256 = artifact?.sha256 ?? computeSha256(buffer);
    if (artifact) artifact.sha256 = sha256;
    return { kind: "file-hash", sha256, size: buffer.length, location: { file } };
  });
}
