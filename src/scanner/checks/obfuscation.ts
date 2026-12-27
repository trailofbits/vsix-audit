import { findLtrRangeOffsets } from "#internal/scanner/checks/bidi-ranges.js";
import { isBundledCode } from "#internal/scanner/bundler.js";
import {
  isScannable,
  SCANNABLE_EXTENSIONS_PATTERN,
  SCANNABLE_EXTENSIONS_UNICODE,
} from "#internal/scanner/constants.js";
import type { Finding, Severity, VsixContents } from "#internal/scanner/types.js";
import { detectCyrillicHomoglyphs } from "#internal/scanner/checks/homoglyph.js";
import type { UnicodeMatch } from "#internal/scanner/checks/homoglyph.js";
import {
  computeLineStarts,
  findLineNumberByIndex,
  getStringContent,
  offsetToColumn,
  offsetToLine,
} from "#internal/scanner/utils.js";

/**
 * Obfuscation detection module.
 *
 * This module handles detection that requires TypeScript precision:
 * - Shannon entropy calculation (YARA can't compute entropy)
 * - Unicode codepoint detection (precise ranges, i18n awareness)
 *
 * Pattern-based obfuscation (hex vars, fromCharCode, etc.) is handled by YARA rules
 * in zoo/signatures/yara/obfuscation_patterns.yar
 */

// --- Type Definitions ---

interface EntropyMatch {
  index: number;
  matched: string;
  score: number;
}

interface UnicodeRule {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  detect: (content: string, filename: string, rangeOffsets: ReadonlySet<number>) => UnicodeMatch[];
}

// ============================================================================
// SHARED UTILITIES
// ============================================================================

// ============================================================================
// ENTROPY ANALYSIS
// ============================================================================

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

function checkEntropy(contents: VsixContents): Finding[] {
  const findings: Finding[] = [];
  const seenFindings = new Set<string>();

  for (const [filename, buffer] of contents.files) {
    if (!isScannable(filename, SCANNABLE_EXTENSIONS_PATTERN)) continue;

    const content = getStringContent(contents, filename, buffer);

    // Skip bundled code - minification naturally increases entropy
    if (isBundledCode(content)) continue;

    const regions = findHighEntropyRegions(content);
    if (regions.length === 0) continue;

    const key = `OBFUSCATION_HIGH_ENTROPY:${filename}`;
    if (seenFindings.has(key)) continue;
    seenFindings.add(key);

    const firstRegion = regions[0];
    if (!firstRegion) continue;

    const matches: EntropyMatch[] = regions.map((region) => ({
      index: region.start,
      matched: `Entropy: ${region.entropy.toFixed(2)} bits/char`,
      score: Math.min(90, Math.floor(region.entropy * 15)),
    }));

    findings.push({
      id: "OBFUSCATION_HIGH_ENTROPY",
      title: "High entropy code region",
      description:
        "Code region has unusually high Shannon entropy (randomness). This often indicates obfuscated or encoded content.",
      severity: "medium",
      category: "obfuscation",
      capabilities: ["obfuscation"],
      location: {
        file: filename,
        line: findLineNumberByIndex(content, firstRegion.start),
      },
      metadata: {
        matchCount: matches.length,
        matched: matches[0]?.matched,
        obfuscationScore: Math.max(...matches.map((m) => m.score)),
        legitimateUses: ["Compressed data", "Base64 content", "Hash strings"],
        redFlags: ["Near eval/Function", "Large continuous regions"],
      },
    });
  }

  return findings;
}

// ============================================================================
// UNICODE HIDING DETECTION
// ============================================================================

function findLineAndColumn(index: number, lineStarts: number[]): { line: number; column: number } {
  const line = offsetToLine(index, lineStarts);
  const column = offsetToColumn(index, lineStarts) + 1;
  return { line, column };
}

function getContext(content: string, index: number, length: number): string {
  const start = Math.max(0, index - 20);
  const end = Math.min(content.length, index + length + 20);
  let ctx = content.slice(start, end);
  if (start > 0) ctx = "..." + ctx;
  if (end < content.length) ctx = ctx + "...";
  return ctx.replace(/[\n\r]/g, "\\n").slice(0, 80);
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

function detectUnicodePattern(
  content: string,
  regex: RegExp,
  minMatches = 1,
  excludedOffsets?: ReadonlySet<number>,
): UnicodeMatch[] {
  const matches: UnicodeMatch[] = [];
  const r = new RegExp(regex.source, regex.flags);
  const starts = computeLineStarts(content);
  let match: RegExpExecArray | null;

  while ((match = r.exec(content)) !== null) {
    if (excludedOffsets?.has(match.index) === true) continue;
    if (isTextPresentationControl(content, match.index, match[0])) continue;
    const { line, column } = findLineAndColumn(match.index, starts);
    matches.push({
      index: match.index,
      line,
      column,
      matched: match[0],
      context: getContext(content, match.index, match[0].length),
    });
  }

  return matches.length >= minMatches ? matches : [];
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

/**
 * Check if invisible characters are in proximity to execution patterns.
 */
function hasExecutionInProximity(
  content: string,
  invisibleIndex: number,
  proximityChars = 200,
): boolean {
  const start = Math.max(0, invisibleIndex - proximityChars);
  const end = Math.min(content.length, invisibleIndex + proximityChars);
  const region = content.slice(start, end);

  const execPatterns = [
    /eval\s*\(/i,
    /Function\s*\(/i,
    /exec\s*\(/i,
    /spawn\s*\(/i,
    /execSync\s*\(/i,
    /child_process/i,
    /\.\s*call\s*\(/,
    /\.\s*apply\s*\(/,
    /new\s+Function/i,
    /atob\s*\(/i,
    /Buffer\.from/i,
  ];
  return execPatterns.some((p) => p.test(region));
}

const UNICODE_RULES: UnicodeRule[] = [
  {
    id: "ZERO_WIDTH_CHARS",
    title: "Zero-width characters detected",
    description:
      "File contains zero-width Unicode characters (U+200B-200D, U+FEFF). These invisible characters can hide malicious code or be used for steganography.",
    severity: "high",
    detect: (content): UnicodeMatch[] => {
      return detectUnicodePattern(content, ZERO_WIDTH_REGEX, 3);
    },
  },
  {
    id: "VARIATION_SELECTOR",
    title: "Unicode variation selectors detected (GlassWorm technique)",
    description:
      "File contains many Unicode variation selectors (U+FE00-FE0F). GlassWorm malware uses these to hide executable code.",
    severity: "critical",
    detect: (content): UnicodeMatch[] => {
      // GlassWorm uses hundreds of variation selectors; 50 is well above normal emoji use
      return detectUnicodePattern(content, VARIATION_SELECTOR_REGEX, 50);
    },
  },
  {
    id: "BIDI_OVERRIDE",
    title: "Bidirectional text override detected (Trojan Source)",
    description:
      "File contains Unicode bidirectional override characters (U+202A-202E). This is the Trojan Source attack technique.",
    severity: "critical",
    detect: (content, _filename, rangeOffsets): UnicodeMatch[] => {
      return detectUnicodePattern(content, BIDI_OVERRIDE_REGEX, 1, rangeOffsets);
    },
  },
  {
    id: "UNICODE_ASCII_ESCAPE",
    title: "Unicode escape sequences for ASCII characters",
    description:
      "File uses Unicode escape sequences (\\u00XX) for normal ASCII characters. This is a common obfuscation technique.",
    severity: "medium",
    detect: (content) => detectUnicodePattern(content, UNICODE_ASCII_ESCAPE_REGEX, 5),
  },
  {
    id: "CYRILLIC_HOMOGLYPH",
    title: "Cyrillic homoglyph characters detected",
    description:
      "File contains a token with Cyrillic look-alike characters: either mixed into Latin text (e.g., 'gооgle') or forming a domain label entirely from Cyrillic look-alikes (e.g., 'раураӏ.com'). Pure Cyrillic words outside domain-spoof contexts are not flagged.",
    severity: "high",
    detect: (content): UnicodeMatch[] => {
      return detectCyrillicHomoglyphs(content);
    },
  },
  {
    id: "OTHER_INVISIBLE_CHARS",
    title: "Other invisible Unicode characters detected",
    description:
      "File contains invisible Unicode characters (soft hyphens, combining marks, format controls).",
    severity: "medium",
    detect: (content) => detectUnicodePattern(content, OTHER_INVISIBLE_REGEX, 3),
  },
  {
    id: "INVISIBLE_CODE_EXECUTION",
    title: "Invisible characters near code execution",
    description:
      "File contains many invisible Unicode characters in proximity to code execution functions. Strong indicator of hidden malicious code.",
    severity: "critical",
    detect: (content, _filename, rangeOffsets): UnicodeMatch[] => {
      const suspiciousInvisible = new RegExp(
        `${VARIATION_SELECTOR_REGEX.source}|${BIDI_OVERRIDE_REGEX.source}`,
        "g",
      );
      const matches = detectUnicodePattern(content, suspiciousInvisible, 5, rangeOffsets);

      return matches.filter((match) => hasExecutionInProximity(content, match.index));
    },
  },
];

function checkUnicodeHiding(contents: VsixContents): Finding[] {
  const findings: Finding[] = [];
  const seenFindings = new Set<string>();

  for (const [filename, buffer] of contents.files) {
    if (!isScannable(filename, SCANNABLE_EXTENSIONS_UNICODE)) continue;

    const content = getStringContent(contents, filename, buffer);
    const rangeOffsets = findLtrRangeOffsets(buffer, filename);
    for (const rule of UNICODE_RULES) {
      const matches = rule.detect(content, filename, rangeOffsets);
      if (matches.length === 0) continue;

      const key = `${rule.id}:${filename}`;
      if (seenFindings.has(key)) continue;
      seenFindings.add(key);

      const firstMatch = matches[0];
      if (!firstMatch) continue;

      findings.push({
        id: rule.id,
        title: rule.title,
        description: rule.description,
        severity: rule.severity,
        category: "obfuscation",
        capabilities: ["obfuscation"],
        location: {
          file: filename,
          line: firstMatch.line,
          column: firstMatch.column,
        },
        metadata: {
          matchCount: matches.length,
          firstMatch: firstMatch.context,
          codePoints: matches.slice(0, 5).map((m) =>
            Array.from(m.matched)
              .map((c) => `U+${c.codePointAt(0)?.toString(16).toUpperCase().padStart(4, "0")}`)
              .join(", "),
          ),
        },
      });
    }
  }

  return findings;
}

// ============================================================================
// MAIN EXPORT
// ============================================================================

export function checkObfuscation(contents: VsixContents): Finding[] {
  const findings: Finding[] = [];

  // Check entropy in code files (1 rule - YARA can't calculate entropy)
  findings.push(...checkEntropy(contents));

  // Check Unicode hiding in all text files (7 rules)
  findings.push(...checkUnicodeHiding(contents));

  return findings;
}
