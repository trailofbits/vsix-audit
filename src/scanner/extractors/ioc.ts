import { X509Certificate } from "node:crypto";
import { isScannable, SCANNABLE_EXTENSIONS_IOC } from "#internal/scanner/constants.js";
import type { IocObservation, VsixContents } from "#internal/scanner/types.js";
import { SourceFile } from "#internal/scanner/source-file.js";
import type { TakeObservation } from "#internal/scanner/observation-limits.js";
import { lockfileDigestRanges } from "./lockfile-integrity.js";
import roots from "./tlds.json" with { type: "json" };

const MAX_DOMAIN_LENGTH = 253;
const MAX_DOMAIN_LABEL_LENGTH = 63;
const DOMAIN_SUFFIXES = new Set([
  ...roots.tlds,
  // IANA special-use names outside the root zone.
  "alt",
  "example",
  "invalid",
  "local",
  "localhost",
  "onion",
  "test",
  // Private networks and alternative naming systems.
  "corp",
  "home",
  "internal",
  "intranet",
  "lan",
  "i2p",
  "bit",
  "eth",
]);

function isDomainChar(charCode: number): boolean {
  return (
    (charCode >= 48 && charCode <= 57) ||
    (charCode >= 65 && charCode <= 90) ||
    (charCode >= 97 && charCode <= 122) ||
    charCode === 45 ||
    charCode === 46
  );
}

function isAlphaNumeric(charCode: number): boolean {
  return (
    (charCode >= 48 && charCode <= 57) ||
    (charCode >= 65 && charCode <= 90) ||
    (charCode >= 97 && charCode <= 122)
  );
}

function trimDomainCandidate(candidate: string): string {
  let start = 0;
  let end = candidate.length;

  while (start < end && !isAlphaNumeric(candidate.charCodeAt(start))) {
    start++;
  }
  while (end > start && !isAlphaNumeric(candidate.charCodeAt(end - 1))) {
    end--;
  }

  return candidate.slice(start, end);
}

function isValidDomainCandidate(candidate: string): boolean {
  if (candidate.length > MAX_DOMAIN_LENGTH) return false;
  const dot = candidate.lastIndexOf(".");
  if (dot < 1 || !DOMAIN_SUFFIXES.has(candidate.slice(dot + 1))) return false;

  for (const label of candidate.split(".")) {
    if (label.length === 0 || label.length > MAX_DOMAIN_LABEL_LENGTH) {
      return false;
    }
    if (
      !isAlphaNumeric(label.charCodeAt(0)) ||
      !isAlphaNumeric(label.charCodeAt(label.length - 1))
    ) {
      return false;
    }
  }

  return true;
}

function* extractDomains(content: string): Generator<{ value: string; offset: number }> {
  let cursor = 0;

  while (cursor < content.length) {
    while (cursor < content.length && !isDomainChar(content.charCodeAt(cursor))) {
      cursor++;
    }

    const start = cursor;
    while (cursor < content.length && isDomainChar(content.charCodeAt(cursor))) {
      cursor++;
    }

    const original = content.slice(start, cursor);
    if (!original.includes(".")) continue;
    const trimmed = trimDomainCandidate(original);
    const candidate = trimmed.toLowerCase();
    if (isValidDomainCandidate(candidate)) {
      yield { value: candidate, offset: start + original.indexOf(trimmed) };
    }
  }
}

function* extractIps(content: string): Generator<{ value: string; offset: number }> {
  const ipPattern = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g;

  for (const match of content.matchAll(ipPattern)) {
    const ip = match[1];
    if (ip !== undefined && ip !== "" && isValidIp(ip)) {
      yield { value: ip, offset: match.index };
    }
  }
}

function isValidIp(ip: string): boolean {
  const parts = ip.split(".");
  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

// Match the more specific formats before the broad Solana pattern.
const WALLET_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
  // Bitcoin Legacy (P2PKH) - starts with 1
  { name: "BTC", pattern: /\b1[a-km-zA-HJ-NP-Z1-9]{25,34}\b/g },
  // Bitcoin SegWit (P2SH) - starts with 3
  { name: "BTC", pattern: /\b3[a-km-zA-HJ-NP-Z1-9]{25,34}\b/g },
  // Bitcoin Bech32 (Native SegWit) - starts with bc1
  { name: "BTC", pattern: /\bbc1[a-z0-9]{39,59}\b/g },
  // Ethereum - 0x + 40 hex chars
  { name: "ETH", pattern: /\b0x[a-fA-F0-9]{40}\b/g },
  // Monero - starts with 4 or 8, 95 chars
  { name: "XMR", pattern: /\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/g },
  // Solana - Base58, 32-44 chars (common range for pubkeys)
  // This is a broad pattern - checked last to avoid matching BTC addresses
  // Post-match validation is done via isLikelySolanaAddress()
  { name: "SOL", pattern: /\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g },
];

// A wallet-shaped match inside a long unbroken base64 run (an inlined WASM
// module, font or image) is a fragment of encoded data, not an address. A
// real address in a string literal, comment or URL ends the run at a quote,
// space, ":" or ".". Only up to MIN_BASE64_RUN characters are scanned, so a
// match inside a multi-megabyte blob stays cheap.
const MIN_BASE64_RUN = 1000;

// PEM certificates wrap Base64 at short line lengths, so the long-run filter
// cannot recognize wallet-shaped fragments in their encoded bodies.
const PEM_CERTIFICATE =
  /-----BEGIN CERTIFICATE-----\r?\n((?:[A-Za-z0-9+/=]+\r?\n)+)-----END CERTIFICATE-----/g;

function certificateBodyRanges(content: string): Array<{ start: number; end: number }> {
  const ranges: Array<{ start: number; end: number }> = [];
  for (const match of content.matchAll(PEM_CERTIFICATE)) {
    const body = match[1];
    if (body === undefined) continue;
    try {
      // A marker alone must not let an attacker hide a wallet from generic checks.
      const certificate = new X509Certificate(match[0]);
      if (!certificate.raw.equals(Buffer.from(body, "base64"))) continue;
    } catch {
      continue;
    }
    const start = match.index + match[0].indexOf("\n") + 1;
    ranges.push({ start, end: start + body.length });
  }
  return ranges;
}

function isBase64Char(charCode: number): boolean {
  const lowerCaseCode = charCode | 32;
  return (
    (charCode >= 48 && charCode <= 57) || // 0-9
    (lowerCaseCode >= 97 && lowerCaseCode <= 122) || // A-Z, a-z
    charCode === 43 || // +
    charCode === 47 || // /
    charCode === 61 // =
  );
}

/** Checks whether the match at [start, end) is part of a long Base64 run. */
export function isInsideLongBase64Run(content: string, start: number, end: number): boolean {
  let length = end - start;
  for (let i = start - 1; i >= 0 && length < MIN_BASE64_RUN; i--) {
    if (!isBase64Char(content.charCodeAt(i))) break;
    length++;
  }
  for (let i = end; i < content.length && length < MIN_BASE64_RUN; i++) {
    if (!isBase64Char(content.charCodeAt(i))) break;
    length++;
  }
  return length >= MIN_BASE64_RUN;
}

const GITHUB_PATTERNS = [
  /api\.github\.com\/repos\/([a-zA-Z0-9-]{1,39})\//g,
  /raw\.githubusercontent\.com\/([a-zA-Z0-9-]{1,39})\//g,
  /(?<!api\.)github\.com\/([a-zA-Z0-9-]{1,39})\//g,
];

type NetworkCandidate = Extract<IocObservation, { kind: "domain-candidate" | "ip-candidate" }>;
type TextPosition = { file: string; line: number; column: number };
type Position = (offset: number) => TextPosition | { file: string; byteOffset: number };

function collectNetwork(
  observations: IocObservation[],
  content: string,
  location: Position,
  take: TakeObservation,
): void {
  for (const kind of ["domain-candidate", "ip-candidate"] as const) {
    const matches = kind === "domain-candidate" ? extractDomains(content) : extractIps(content);
    const onLine = new Map<string, NetworkCandidate>();
    let line = 0;
    for (const { value, offset } of matches) {
      const position = location(offset);
      if ("byteOffset" in position) {
        if (!take(kind, position.file)) break;
        observations.push({ kind, value, location: position, count: 1 });
        continue;
      }
      if (line !== position.line) {
        onLine.clear();
        line = position.line;
      }
      const existing = onLine.get(value);
      if (existing) {
        existing.count++;
      } else if (take(kind, position.file)) {
        const item = { kind, value, location: position, count: 1 };
        onLine.set(value, item);
        observations.push(item);
      }
    }
  }

  // Keep the preferred URL form per account and file, as in the original check.
  const accounts = new Set<string>();
  for (const pattern of GITHUB_PATTERNS) {
    for (const match of content.matchAll(pattern)) {
      const value = match[1];
      if (value === undefined || accounts.has(value)) continue;
      const position = location(match.index);
      if (!take("github-account", position.file)) return;
      accounts.add(value);
      observations.push({
        kind: "github-account",
        value,
        location: position,
        matched: match[0],
      });
    }
  }
}

function collectWallets(
  observations: IocObservation[],
  source: SourceFile,
  take: TakeObservation,
): void {
  const { content, filename } = source;
  let ranges: Array<{ start: number; end: number }> | undefined;
  const seenOffsets = new Set<number>();
  for (const { name, pattern } of WALLET_PATTERNS) {
    let index = 0;
    for (const match of content.matchAll(pattern)) {
      const start = match.index;
      if (seenOffsets.has(start)) continue;
      if (!take("wallet-candidate", filename)) return;
      seenOffsets.add(start);
      // Both matches and encoded spans are in source order. Walk the spans
      // once per pattern, even for lockfiles with thousands of dependencies.
      ranges ??= [...certificateBodyRanges(content), ...lockfileDigestRanges(source)].sort(
        (a, b) => a.start - b.start,
      );
      let range = ranges[index];
      while (range !== undefined && range.end <= start) range = ranges[++index];
      const end = start + match[0].length;
      observations.push({
        kind: "wallet-candidate",
        value: match[0],
        currency: name,
        location: { file: filename, ...source.position(start) },
        encoded:
          (range !== undefined && start >= range.start && end <= range.end) ||
          isInsideLongBase64Run(content, start, end),
      });
    }
  }
}

/** Collect network and wallet candidates only when IOC checks are selected. */
export function extractIocs(
  contents: VsixContents,
  take: TakeObservation = () => true,
): IocObservation[] {
  const observations: IocObservation[] = [];
  for (const [file, buffer] of contents.files) {
    if (!isScannable(file, SCANNABLE_EXTENSIONS_IOC)) {
      // A one-to-one byte mapping keeps offsets accurate for non-UTF-8 files.
      collectNetwork(
        observations,
        buffer.toString("latin1"),
        (byteOffset) => ({
          file,
          byteOffset,
        }),
        take,
      );
      continue;
    }
    const source = new SourceFile(contents, file, buffer);
    const location = (offset: number): TextPosition => ({ file, ...source.position(offset) });
    collectNetwork(observations, source.content, location, take);
    collectWallets(observations, source, take);
  }
  return observations;
}
