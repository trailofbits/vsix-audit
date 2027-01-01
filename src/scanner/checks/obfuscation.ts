import { isProcessImport, unicodeSummary } from "#internal/scanner/utils.js";
import type { ExecutionSpans } from "#internal/scanner/extractors/obfuscation.js";
import type {
  EntropyObservation,
  Finding,
  Severity,
  UnicodeObservation,
  ImportObservation,
  Observation,
  UnicodeMatch,
  UnicodeSummary,
} from "#internal/scanner/types.js";

interface UnicodeRule {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  minimum: number;
}

function entropyFinding(item: EntropyObservation): Finding {
  return {
    id: "OBFUSCATION_HIGH_ENTROPY",
    title: "High entropy code region",
    description:
      "Code region has unusually high Shannon entropy (randomness). This often indicates obfuscated or encoded content.",
    severity: "medium",
    category: "obfuscation",
    capabilities: ["obfuscation"],
    location: item.location,
    metadata: {
      matchCount: item.regions,
      matched: `Entropy: ${item.first.toFixed(2)} bits/char`,
      obfuscationScore: Math.min(90, Math.floor(item.peak * 15)),
      legitimateUses: ["Compressed data", "Base64 content", "Hash strings"],
      redFlags: ["Near eval/Function", "Large continuous regions"],
    },
  };
}

const UNICODE_RULES: Record<UnicodeObservation["pattern"] | "proximity", UnicodeRule> = {
  "zero-width": {
    id: "ZERO_WIDTH_CHARS",
    title: "Zero-width characters detected",
    description:
      "File contains zero-width Unicode characters (U+200B-200D, U+FEFF). These invisible characters can hide malicious code or be used for steganography.",
    severity: "high",
    minimum: 3,
  },
  "variation-selector": {
    id: "VARIATION_SELECTOR",
    title: "Unicode variation selectors detected (GlassWorm technique)",
    description:
      "File contains many Unicode variation selectors (U+FE00-FE0F). GlassWorm malware uses these to hide executable code.",
    severity: "critical",
    minimum: 50,
  },
  bidi: {
    id: "BIDI_OVERRIDE",
    title: "Bidirectional text override detected (Trojan Source)",
    description:
      "File contains Unicode bidirectional override characters (U+202A-202E). This is the Trojan Source attack technique.",
    severity: "critical",
    minimum: 1,
  },
  "ascii-escape": {
    id: "UNICODE_ASCII_ESCAPE",
    title: "Unicode escape sequences for ASCII characters",
    description:
      "File uses Unicode escape sequences (\\u00XX) for normal ASCII characters. This is a common obfuscation technique.",
    severity: "medium",
    minimum: 5,
  },
  homoglyph: {
    id: "CYRILLIC_HOMOGLYPH",
    title: "Cyrillic homoglyph characters detected",
    description:
      "File contains a token with Cyrillic look-alike characters: either mixed into Latin text (e.g., 'gооgle') or forming a domain label entirely from Cyrillic look-alikes (e.g., 'раураӏ.com'). Pure Cyrillic words outside domain-spoof contexts are not flagged.",
    severity: "high",
    minimum: 1,
  },
  invisible: {
    id: "OTHER_INVISIBLE_CHARS",
    title: "Other invisible Unicode characters detected",
    description:
      "File contains invisible Unicode characters (soft hyphens, combining marks, format controls).",
    severity: "medium",
    minimum: 3,
  },
  proximity: {
    id: "INVISIBLE_CODE_EXECUTION",
    title: "Invisible characters near code execution",
    description:
      "File contains many invisible Unicode characters in proximity to code execution functions. Strong indicator of hidden malicious code.",
    severity: "critical",
    minimum: 5,
  },
};

function unicodeFinding(rule: UnicodeRule, item: UnicodeSummary): Finding {
  return {
    id: rule.id,
    title: rule.title,
    description: rule.description,
    severity: rule.severity,
    category: "obfuscation",
    capabilities: ["obfuscation"],
    location: item.location,
    metadata: { matchCount: item.count, firstMatch: item.snippet, codePoints: item.codePoints },
  };
}

const PROXIMITY_CHARS = 200;

interface ProximityCandidates extends ExecutionSpans {
  controls: UnicodeMatch[];
  imports: ImportObservation[];
}

function proximityFinding({
  file,
  spans,
  controls,
  imports,
}: ProximityCandidates): Finding | undefined {
  const rule = UNICODE_RULES.proximity;
  if (controls.length < rule.minimum) return undefined;

  // Walk both lists in source order. The entire execution match must fit in the window.
  controls.sort((a, b) => a.index - b.index);
  let cursor = 0;
  const nearby = controls.filter(({ index }) => {
    let span = spans[cursor];
    while (span && span[0] < index - PROXIMITY_CHARS) span = spans[++cursor];
    return span !== undefined && span[1] <= index + PROXIMITY_CHARS;
  });
  const first = nearby[0];
  const summary = unicodeSummary(file, nearby);
  if (!first || !summary) return undefined;

  const finding = unicodeFinding(rule, summary);
  const processImport = imports.find(
    ({ location }) =>
      location.start < first.index + PROXIMITY_CHARS &&
      location.end > first.index - PROXIMITY_CHARS,
  );
  return processImport ? { ...finding, metadata: { ...finding.metadata, processImport } } : finding;
}

export function detectObfuscation(
  observations: readonly Observation[],
  execution: ExecutionSpans[],
): Finding[] {
  const findings: Finding[] = [];
  const byFile = new Map<string, ProximityCandidates>();
  for (const entry of execution) {
    byFile.set(entry.file, { ...entry, controls: [], imports: [] });
  }
  for (const item of observations) {
    if (item.kind === "entropy") {
      findings.push(entropyFinding(item));
    } else if (item.kind === "unicode") {
      const rule = UNICODE_RULES[item.pattern];
      if (item.count >= rule.minimum) findings.push(unicodeFinding(rule, item));
      const candidates = byFile.get(item.location.file);
      if (candidates && item.occurrences) {
        for (const match of item.occurrences) candidates.controls.push(match);
      }
    } else if (item.kind === "import-reference" && isProcessImport(item.specifier)) {
      byFile.get(item.location.file)?.imports.push(item);
    }
  }
  for (const candidates of byFile.values()) {
    const finding = proximityFinding(candidates);
    if (finding) findings.push(finding);
  }
  return findings;
}
