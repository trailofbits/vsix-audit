import { findLtrRangeOffsets } from "#internal/scanner/extractors/bidi-ranges.js";
import type { TakeObservation } from "#internal/scanner/observation-limits.js";
import { isBundledCode } from "#internal/scanner/bundler.js";
import {
  isScannable,
  SCANNABLE_EXTENSIONS_PATTERN,
  SCANNABLE_EXTENSIONS_UNICODE,
} from "#internal/scanner/constants.js";
import type {
  EntropyObservation,
  UnicodeMatch,
  UnicodeObservation,
  VsixContents,
} from "#internal/scanner/types.js";
import {
  scanCyrillicHomoglyphRuns,
  type SourceChar,
} from "#internal/scanner/extractors/homoglyph.js";
import { sourceFiles, type SourceFile } from "#internal/scanner/source-file.js";
import { sliceSnippet, UNICODE_PREVIEW_SIZE, unicodeSummary } from "#internal/scanner/utils.js";

/**
 * Calculate Shannon entropy of a string.
 * Higher entropy indicates more randomness, often a sign of obfuscation.
 * Normal code: ~4.5 bits/char, obfuscated: >5.5
 */
function shannonEntropy(str: string): number {
  if (str.length === 0) return 0;

  const freq: Record<string, number> = {};
  for (const char of str) {
    freq[char] = (freq[char] ?? 0) + 1;
  }

  let entropy = 0;
  const len = str.length;
  for (const count of Object.values(freq)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }

  return entropy;
}

/**
 * Find high-entropy regions in code (potential obfuscation).
 * Uses a sliding window approach.
 */
function findHighEntropyRegions(
  content: string,
  windowSize = 200,
  threshold = 5.5,
): { start: number; end: number; entropy: number }[] {
  const regions: { start: number; end: number; entropy: number }[] = [];
  const step = 50;

  for (let i = 0; i < content.length - windowSize; i += step) {
    const window = content.slice(i, i + windowSize);

    // Skip whitespace-heavy regions
    const nonWhitespace = window.replace(/\s/g, "");
    if (nonWhitespace.length < windowSize * 0.3) continue;

    const entropy = shannonEntropy(nonWhitespace);
    if (entropy > threshold) {
      // Merge with previous region if overlapping
      const last = regions.at(-1);
      if (last && i < last.end + step) {
        last.end = i + windowSize;
        last.entropy = Math.max(last.entropy, entropy);
      } else {
        regions.push({ start: i, end: i + windowSize, entropy });
      }
    }
  }

  return regions;
}

function unicodeMatch(
  source: SourceFile,
  { sourceStart: index, decoded: matched, sourceLength: length }: SourceChar,
): UnicodeMatch {
  const { content } = source;
  const start = Math.max(0, index - 20);
  const end = Math.min(content.length, index + length + 20);
  let ctx = sliceSnippet(content, start, end);
  if (start > 0) ctx = "..." + ctx;
  if (end < content.length) ctx = ctx + "...";
  const context = sliceSnippet(ctx.replace(/[\n\r]/g, "\\n"), 0, 80);
  return { index, ...source.position(index), matched, context };
}

// Zero-width characters: U+200B-200D, U+FEFF
const ZERO_WIDTH_REGEX = /[\u200B-\u200D\uFEFF]/g;

// Variation selectors: U+FE00-FE0F (GlassWorm technique)
const VARIATION_SELECTOR_REGEX = /[\uFE00-\uFE0F]/g;

// Bidirectional overrides: U+202A-202E (Trojan Source attack)
const BIDI_OVERRIDE_REGEX = /[\u202A-\u202E]/g;

// Unicode escapes for ASCII: \u00XX where XX is 20-7E (printable ASCII)
const UNICODE_ASCII_ESCAPE_REGEX = /\\u00[2-7][0-9a-fA-F]/g;

// Additional invisible/confusable characters
const OTHER_INVISIBLE_REGEX =
  /(?:\u00AD|\u034F|\u115F|\u1160|\u17B4|\u17B5|\u180E|[\u2060-\u2064]|[\u206A-\u206F])/g;

function* unicodeMatches(
  source: SourceFile,
  regex: RegExp,
  excludedOffsets?: ReadonlySet<number>,
): Generator<SourceChar> {
  const { content } = source;
  for (const match of content.matchAll(regex)) {
    if (excludedOffsets?.has(match.index) === true) continue;
    if (isTextPresentationControl(content, match.index, match[0])) continue;
    yield { sourceStart: match.index, decoded: match[0], sourceLength: match[0].length };
  }
}

function* homoglyphs(content: string): Generator<SourceChar> {
  for (const run of scanCyrillicHomoglyphRuns(content)) yield run.firstHomoglyph;
}

function isEmojiSelector(content: string, index: number, matched: string): boolean {
  const before = content.slice(Math.max(0, index - 2), index);
  const base = Array.from(before).at(-1) ?? "";
  // Emoji includes ASCII keycap bases; only complete emoji strings receive exemptions.
  // Text-style selectors share their presentation bases with emoji-style selectors.
  if (/^\p{Basic_Emoji}$/v.test(`${base}\ufe0f`)) return true;
  const keycap = base + matched + content.slice(index + 1, index + 2);
  return matched === "\ufe0f" && /^\p{Emoji_Keycap_Sequence}$/v.test(keycap);
}

function isTextPresentationControl(content: string, index: number, matched: string): boolean {
  const before = content.slice(Math.max(0, index - 2), index);
  if (matched === "\ufe0e" || matched === "\ufe0f") return isEmojiSelector(content, index, matched);
  if (matched !== "\u200c" && matched !== "\u200d") return false;
  return (
    /\p{Script=Arabic}$/u.test(before) &&
    /^\p{Script=Arabic}/u.test(content.slice(index + 1, index + 3))
  );
}

// Keep "new Function" separate so an overlapping "Function(" is also recorded.
const EXECUTION_PATTERNS = [
  /(?:eval|Function|exec|spawn|execSync|atob)\s*\(|child_process|Buffer\.from/gi,
  /\.\s*(?:call|apply)\s*\(/g,
  /new\s+Function/gi,
];

export interface ExecutionSpans {
  file: string;
  /** Zero-based UTF-16 offsets with an exclusive end. */
  spans: [start: number, end: number][];
}

function executionSpans(content: string): ExecutionSpans["spans"] {
  const spans: ExecutionSpans["spans"] = [];
  for (const pattern of EXECUTION_PATTERNS) {
    for (const match of content.matchAll(pattern)) {
      spans.push([match.index, match.index + match[0].length]);
    }
  }
  return spans.sort(([a], [b]) => a - b);
}

/** Summarize candidate characters even when a file falls below a rule's count threshold. */
export function extractObfuscation(
  contents: VsixContents,
  take?: TakeObservation,
): {
  observations: (UnicodeObservation | EntropyObservation)[];
  execution: ExecutionSpans[];
  filesExamined: number;
} {
  const observations: (UnicodeObservation | EntropyObservation)[] = [];
  const execution: ExecutionSpans[] = [];
  let filesExamined = 0;
  for (const source of sourceFiles(contents, SCANNABLE_EXTENSIONS_UNICODE)) {
    filesExamined++;
    const { filename, content, buffer } = source;
    if (isScannable(filename, SCANNABLE_EXTENSIONS_PATTERN) && !isBundledCode(content)) {
      const regions = findHighEntropyRegions(content);
      const first = regions[0];
      if (first)
        observations.push({
          kind: "entropy",
          regions: regions.length,
          first: first.entropy,
          peak: regions.reduce((peak, region) => Math.max(peak, region.entropy), 0),
          location: { file: filename, line: source.position(first.start).line },
        });
    }
    const rangeOffsets = findLtrRangeOffsets(buffer, filename, content);
    function record(
      pattern: UnicodeObservation["pattern"],
      candidates: Iterable<SourceChar>,
    ): number {
      const keepAll = pattern === "variation-selector" || pattern === "bidi";
      const matches: UnicodeMatch[] = [];
      let count = 0;
      for (const char of candidates) {
        if (count === 0 && take && !take("unicode", filename)) return 0;
        count++;
        if (keepAll || count <= UNICODE_PREVIEW_SIZE) matches.push(unicodeMatch(source, char));
      }
      const summary = unicodeSummary(filename, matches, count);
      if (!summary) return 0;
      const item: UnicodeObservation = { kind: "unicode", pattern, ...summary };
      if (keepAll) item.occurrences = matches;
      observations.push(item);
      return count;
    }
    record("zero-width", unicodeMatches(source, ZERO_WIDTH_REGEX));
    const selectors = record(
      "variation-selector",
      unicodeMatches(source, VARIATION_SELECTOR_REGEX),
    );
    const bidi = record("bidi", unicodeMatches(source, BIDI_OVERRIDE_REGEX, rangeOffsets));
    record("ascii-escape", unicodeMatches(source, UNICODE_ASCII_ESCAPE_REGEX));
    record("homoglyph", homoglyphs(content));
    record("invisible", unicodeMatches(source, OTHER_INVISIBLE_REGEX));
    if (selectors || bidi) {
      const spans = executionSpans(content);
      if (spans.length) execution.push({ file: filename, spans });
    }
  }
  return { observations, execution, filesExamined };
}
