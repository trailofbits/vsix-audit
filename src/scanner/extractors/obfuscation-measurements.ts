type Measure = (text: string) => number;

function count(pattern: RegExp): Measure {
  return (text) => {
    let total = 0;
    for (const _match of text.matchAll(pattern)) total++;
    return total;
  };
}

/** Maximum length of the first capture, measured in UTF-16 code units. */
function longest(pattern: RegExp): Measure {
  return (text) => {
    let longest = 0;
    for (const match of text.matchAll(pattern)) longest = Math.max(longest, match[1]?.length ?? 0);
    return longest;
  };
}

function longestHexEscapeRun(text: string): number {
  let longest = 0;
  let run = 0;
  let end = -1;
  for (const match of text.matchAll(/\\x[a-f0-9]{2}/gi)) {
    run = match.index === end ? run + 1 : 1;
    end = match.index + match[0].length;
    longest = Math.max(longest, run);
  }
  return longest;
}

// Count separators in source text, including comments and incomplete syntax, as the
// original rule did. A comma in nested syntax need not separate actual arguments.
function maxFromCharCodeCommas(text: string): number {
  let maximum = 0;
  for (const match of text.matchAll(/String\.fromCharCode\s*\(([^)]*)/gi)) {
    let commas = 0;
    for (const char of match[1] ?? "") if (char === ",") commas++;
    maximum = Math.max(maximum, commas);
  }
  return maximum;
}

// Add a numeric measurement here. Its name becomes part of the serialized type.
// Match text independently of parsing, even in scripts with no recorded calls.
const measurements = {
  hexVariableCount: count(/_0x[a-f0-9]+/gi),
  longestHexNameDigits: longest(/_0x([a-f0-9]+)/gi),
  longestHexEscapeRun,
  atobCallCount: count(/atob\s*\([^)]+\)/gi),
  maxFromCharCodeCommas,
  maxNumericFromCharCodeLength: longest(/String\.fromCharCode\s*\(([0-9,\s]+)\)/g),
  evalWithDecodingCount: count(/eval\s*\(\s*(?:atob|Buffer\.from)/g),
  arrayRotationCount: count(/\]\s*\[\s*['"]shift['"]\s*\]\s*\(\s*\)/g),
} satisfies Record<string, Measure>;

const entries = Object.entries(measurements);

export type ObfuscationMeasurements = Record<keyof typeof measurements, number>;

export function measureObfuscation(text: string): ObfuscationMeasurements {
  return Object.fromEntries(
    entries.map(([name, measure]) => [name, measure(text)]),
  ) as ObfuscationMeasurements;
}
