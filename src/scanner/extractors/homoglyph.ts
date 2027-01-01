export interface SourceChar {
  sourceStart: number;
  sourceLength: number;
  decoded: string;
}

export type HomoglyphRunKind = "mixed-script" | "all-lookalike-domain";

export interface HomoglyphRunMatch {
  kind: HomoglyphRunKind;
  firstHomoglyph: SourceChar;
  sourceStart: number;
  sourceEnd: number;
}

const CYRILLIC_TO_LATIN_HOMOGLYPHS: ReadonlyArray<readonly [string, string]> = [
  ["\u0430", "a"], // U+0430 CYRILLIC SMALL LETTER A
  ["\u0441", "c"], // U+0441 CYRILLIC SMALL LETTER ES
  ["\u0435", "e"], // U+0435 CYRILLIC SMALL LETTER IE
  ["\u0456", "i"], // U+0456 CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I
  ["\u04CF", "l"], // U+04CF CYRILLIC SMALL LETTER PALOCHKA
  ["\u043E", "o"], // U+043E CYRILLIC SMALL LETTER O
  ["\u0440", "p"], // U+0440 CYRILLIC SMALL LETTER ER
  ["\u0445", "x"], // U+0445 CYRILLIC SMALL LETTER HA
  ["\u0443", "y"], // U+0443 CYRILLIC SMALL LETTER U
  ["\u0410", "A"], // U+0410 CYRILLIC CAPITAL LETTER A
  ["\u0412", "B"], // U+0412 CYRILLIC CAPITAL LETTER VE
  ["\u0421", "C"], // U+0421 CYRILLIC CAPITAL LETTER ES
  ["\u0415", "E"], // U+0415 CYRILLIC CAPITAL LETTER IE
  ["\u041D", "H"], // U+041D CYRILLIC CAPITAL LETTER EN
  ["\u0406", "I"], // U+0406 CYRILLIC CAPITAL LETTER BYELORUSSIAN-UKRAINIAN I
  ["\u041A", "K"], // U+041A CYRILLIC CAPITAL LETTER KA
  ["\u041C", "M"], // U+041C CYRILLIC CAPITAL LETTER EM
  ["\u041E", "O"], // U+041E CYRILLIC CAPITAL LETTER O
  ["\u0420", "P"], // U+0420 CYRILLIC CAPITAL LETTER ER
  ["\u0422", "T"], // U+0422 CYRILLIC CAPITAL LETTER TE
  ["\u0425", "X"], // U+0425 CYRILLIC CAPITAL LETTER HA
];

const CYRILLIC_LOOKALIKE_SET = new Set(CYRILLIC_TO_LATIN_HOMOGLYPHS.map(([cyr]) => cyr));

function hasOddBackslashPrefix(content: string, index: number): boolean {
  let count = 0;
  for (let i = index - 1; i >= 0 && content[i] === "\\"; i--) {
    count += 1;
  }
  return count % 2 === 1;
}

function decodeSourceChar(content: string, index: number): SourceChar {
  if (
    content[index] === "\\" &&
    content[index + 1] === "u" &&
    !hasOddBackslashPrefix(content, index)
  ) {
    if (content[index + 2] === "{") {
      const hex = /^([0-9A-Fa-f]{1,6})\}/.exec(content.slice(index + 3, index + 10))?.[1];
      if (hex !== undefined) {
        const codePoint = parseInt(hex, 16);
        if (codePoint <= 0x10ffff) {
          return {
            sourceStart: index,
            sourceLength: hex.length + 4,
            decoded: String.fromCodePoint(codePoint),
          };
        }
      }
    } else {
      const hex = content.slice(index + 2, index + 6);
      if (/^[0-9A-Fa-f]{4}$/.test(hex)) {
        return {
          sourceStart: index,
          sourceLength: 6,
          decoded: String.fromCodePoint(parseInt(hex, 16)),
        };
      }
    }
  }

  const codePoint = content.codePointAt(index) ?? content.charCodeAt(index);
  const decoded = String.fromCodePoint(codePoint);
  return {
    sourceStart: index,
    sourceLength: decoded.length,
    decoded,
  };
}

function isDomainLabelContext(content: string, start: number, end: number): boolean {
  const before = content.slice(Math.max(0, start - 16), start);
  const after = content.slice(end, end + 64);
  return (
    /^\.[A-Za-z0-9-]{2,}\b/.test(after) && (start === 0 || /(?:^|[.:/@\s"'`(<[{])$/.test(before))
  );
}

/** Classify each token as it ends. Only the first lookalike needs a source span. */
export function* scanCyrillicHomoglyphRuns(content: string): Generator<HomoglyphRunMatch> {
  if (!/[\u0400-\u04ff]|\\u/.test(content)) return;
  let i = 0;
  while (i < content.length) {
    const sourceStart = i;
    let sourceEnd = i;
    let hasLatin = false;
    let letters = 0;
    let lookalikes = 0;
    let firstHomoglyph: SourceChar | undefined;
    while (i < content.length) {
      const char = decodeSourceChar(content, i);
      i += char.sourceLength;
      if (/[A-Za-z]/.test(char.decoded)) {
        hasLatin = true;
      } else if (CYRILLIC_LOOKALIKE_SET.has(char.decoded)) {
        firstHomoglyph ??= char;
        lookalikes++;
      } else if (!/[\u0400-\u04ff]/.test(char.decoded)) {
        break;
      }
      letters++;
      sourceEnd = i;
    }

    if (!firstHomoglyph) continue;
    if (hasLatin) {
      yield { kind: "mixed-script", firstHomoglyph, sourceStart, sourceEnd };
    } else if (
      letters >= 3 &&
      lookalikes === letters &&
      isDomainLabelContext(content, sourceStart, sourceEnd)
    ) {
      yield { kind: "all-lookalike-domain", firstHomoglyph, sourceStart, sourceEnd };
    }
  }
}
