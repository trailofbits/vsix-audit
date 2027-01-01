/**
 * Shared utility functions for scanner checks.
 */

import { createHash } from "node:crypto";
import type { UnicodeMatch, UnicodeSummary, VsixManifest } from "#internal/scanner/types.js";

/** Identify extension packages, including research samples with no publisher metadata. */
export function extensionId(manifest: VsixManifest): string {
  return manifest.publisher === undefined
    ? manifest.name
    : `${manifest.publisher}.${manifest.name}`;
}

export function isProcessImport(specifier: string): boolean {
  return specifier === "child_process" || specifier === "node:child_process";
}

/** Trim split surrogate pairs at the edges of a UTF-16 preview without moving source offsets. */
export function sliceSnippet(text: string, start: number, end: number): string {
  const first = text.charCodeAt(start);
  const last = text.charCodeAt(end - 1);
  const left = first >= 0xdc00 && first <= 0xdfff ? start + 1 : start;
  const right = last >= 0xd800 && last <= 0xdbff ? end - 1 : end;
  return text.slice(left, right);
}

export const UNICODE_PREVIEW_SIZE = 5;

export function unicodeSummary(
  filename: string,
  matches: UnicodeMatch[],
  count = matches.length,
): UnicodeSummary | undefined {
  const first = matches[0];
  if (!first) return undefined;
  return {
    count,
    location: { file: filename, line: first.line, column: first.column },
    snippet: first.context,
    codePoints: matches.slice(0, UNICODE_PREVIEW_SIZE).map((m) =>
      Array.from(m.matched)
        .map((c) => `U+${c.codePointAt(0)?.toString(16).toUpperCase().padStart(4, "0")}`)
        .join(", "),
    ),
  };
}

export function computeSha256(content: Buffer): string {
  return createHash("sha256").update(content).digest("hex");
}
