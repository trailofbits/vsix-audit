import { isScannable } from "#internal/scanner/constants.js";
import type { TextMatchLocation, VsixContents } from "#internal/scanner/types.js";

export function getStringContent(contents: VsixContents, filename: string, buffer: Buffer): string {
  contents.stringContents ??= new Map();
  const cached = contents.stringContents.get(filename);
  if (cached !== undefined) {
    return cached;
  }

  const content = buffer.toString("utf8");
  contents.stringContents.set(filename, content);
  return content;
}

/** The line index lives only for the current file and is built on its first match. */
export class SourceFile {
  readonly content: string;
  private starts?: number[];

  constructor(
    contents: VsixContents,
    readonly filename: string,
    readonly buffer: Buffer,
  ) {
    this.content = getStringContent(contents, filename, buffer);
  }

  get lines(): number[] {
    if (this.starts) return this.starts;
    const starts = [0];
    for (let i = this.content.indexOf("\n"); i !== -1; i = this.content.indexOf("\n", i + 1)) {
      starts.push(i + 1);
    }
    this.starts = starts;
    return starts;
  }

  /** UTF-16 offsets are zero-based. Reported lines and columns are one-based. */
  position(offset: number): { line: number; column: number } {
    const lines = this.lines;
    let low = 0;
    let high = lines.length - 1;
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      const start = lines[mid];
      if (start !== undefined && start <= offset) low = mid;
      else high = mid - 1;
    }
    return { line: low + 1, column: offset - (lines[low] ?? 0) + 1 };
  }

  location(match: RegExpExecArray): TextMatchLocation {
    const start = match.index;
    return { file: this.filename, ...this.position(start), start, end: start + match[0].length };
  }
}

export function* sourceFiles(
  contents: VsixContents,
  extensions: Set<string>,
): Generator<SourceFile> {
  for (const [filename, buffer] of contents.files) {
    if (isScannable(filename, extensions)) yield new SourceFile(contents, filename, buffer);
  }
}
