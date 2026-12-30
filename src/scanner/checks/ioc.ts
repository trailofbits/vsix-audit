import { createHash, X509Certificate } from "node:crypto";
import { isScannable, SCANNABLE_EXTENSIONS_IOC } from "#internal/scanner/constants.js";
import type { Finding, VsixContents, ZooData } from "#internal/scanner/types.js";
import {
  computeLineStarts,
  extensionId,
  findLineNumberByIndex,
  getStringContent,
} from "#internal/scanner/utils.js";
import { computeSha256 } from "#internal/scanner/vsix.js";

const MAX_DOMAIN_LENGTH = 253;
const MAX_DOMAIN_LABEL_LENGTH = 63;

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
  if (candidate.length === 0 || candidate.length > MAX_DOMAIN_LENGTH || !candidate.includes(".")) {
    return false;
  }

  const labels = candidate.split(".");
  if (labels.length < 2) {
    return false;
  }

  for (const label of labels) {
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

function extractDomains(content: string): Array<{ value: string; offset: number }> {
  const matches: Array<{ value: string; offset: number }> = [];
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
      matches.push({ value: candidate, offset: start + original.indexOf(trimmed) });
    }
  }

  return matches;
}

function extractIps(content: string): Array<{ value: string; offset: number }> {
  const ipPattern = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g;
  const matches: Array<{ value: string; offset: number }> = [];

  for (const match of content.matchAll(ipPattern)) {
    const ip = match[1];
    if (ip !== undefined && ip !== "" && isValidIp(ip)) {
      matches.push({ value: ip, offset: match.index });
    }
  }

  return matches;
}

function isValidIp(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;

  for (const part of parts) {
    const num = parseInt(part, 10);
    if (isNaN(num) || num < 0 || num > 255) return false;
  }

  if (
    ip.startsWith("0.") ||
    ip.startsWith("10.") ||
    ip.startsWith("127.") ||
    ip.startsWith("169.254.") ||
    ip.startsWith("192.168.") ||
    ip === "255.255.255.255" ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
    /^(22[4-9]|2[3-5]\d)\./.test(ip)
  ) {
    return false;
  }

  return true;
}

export function checkHashes(contents: VsixContents, knownHashes: Set<string>): Finding[] {
  if (knownHashes.size === 0) return [];

  const findings: Finding[] = [];

  for (const [filename, buffer] of contents.files) {
    const hash = computeSha256(buffer);

    if (knownHashes.has(hash)) {
      findings.push({
        id: "KNOWN_MALWARE_HASH",
        title: "File matches known malware hash",
        description: `File "${filename}" has SHA256 hash ${hash} which is in the malware database`,
        severity: "critical",
        category: "ioc",
        location: {
          file: filename,
        },
        metadata: {
          sha256: hash,
        },
      });
    }
  }

  return findings;
}

function indicatorFile(
  contents: VsixContents,
  filename: string,
  buffer: Buffer,
): {
  content: string;
  location: (offset: number) => NonNullable<Finding["location"]>;
} {
  const textFile = isScannable(filename, SCANNABLE_EXTENSIONS_IOC);
  const content = textFile
    ? getStringContent(contents, filename, buffer)
    : buffer.toString("latin1");
  let lineStarts: number[] | undefined;
  return {
    content,
    location: (offset): NonNullable<Finding["location"]> => {
      if (!textFile) return { file: filename, byteOffset: offset };
      lineStarts ??= computeLineStarts(content);
      return { file: filename, line: findLineNumberByIndex(content, offset, lineStarts) };
    },
  };
}

export function checkDomains(contents: VsixContents, knownDomains: Set<string>): Finding[] {
  if (knownDomains.size === 0) return [];

  const findings: Finding[] = [];

  for (const [filename, buffer] of contents.files) {
    const { content, location } = indicatorFile(contents, filename, buffer);
    const foundDomains = extractDomains(content);

    for (const { value: domain, offset } of foundDomains) {
      if (knownDomains.has(domain)) {
        findings.push({
          id: "KNOWN_C2_DOMAIN",
          capabilities: ["network"],
          title: "Known C2 domain detected",
          description: `File "${filename}" contains known C2 domain: ${domain}`,
          severity: "critical",
          category: "ioc",
          location: location(offset),
          metadata: {
            domain,
          },
        });
      }
    }
  }

  return findings;
}

export function checkIps(contents: VsixContents, knownIps: Set<string>): Finding[] {
  if (knownIps.size === 0) return [];

  const findings: Finding[] = [];

  for (const [filename, buffer] of contents.files) {
    const { content, location } = indicatorFile(contents, filename, buffer);
    const foundIps = extractIps(content);

    for (const { value: ip, offset } of foundIps) {
      if (knownIps.has(ip)) {
        findings.push({
          id: "KNOWN_C2_IP",
          capabilities: ["network"],
          title: "Known C2 IP address detected",
          description: `File "${filename}" contains known C2 IP: ${ip}`,
          severity: "critical",
          category: "ioc",
          location: location(offset),
          metadata: {
            ip,
          },
        });
      }
    }
  }

  return findings;
}

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_INDEX = new Map<string, number>(
  Array.from(BASE58_ALPHABET).map((c, i): [string, number] => [c, i]),
);

function base58Decode(s: string): Uint8Array | null {
  let leadingOnes = 0;
  for (const c of s) {
    if (c === "1") leadingOnes++;
    else break;
  }

  let num = 0n;
  for (const c of s) {
    const idx = BASE58_INDEX.get(c);
    if (idx === undefined) return null;
    num = num * 58n + BigInt(idx);
  }

  // Accumulate bytes LSB-first to keep the loop linear; reverse on write.
  const lsbBytes: number[] = [];
  while (num > 0n) {
    lsbBytes.push(Number(num & 0xffn));
    num >>= 8n;
  }

  const result = new Uint8Array(leadingOnes + lsbBytes.length);
  let offset = result.length - 1;
  for (const byte of lsbBytes) {
    result[offset--] = byte;
  }
  return result;
}

/**
 * Validates a Bitcoin P2PKH/P2SH address by checking its Base58Check checksum
 * and mainnet version byte. Real addresses encode a 21-byte payload
 * (version + 20-byte hash) followed by the first 4 bytes of
 * SHA256(SHA256(payload)). Random Base58 substrings that happen to match the
 * regex will fail this check.
 */
export function isValidBitcoinAddress(address: string): boolean {
  // Legacy P2PKH/P2SH addresses encode to exactly 25 bytes, which in Base58
  // is 26–35 chars. Skip BigInt math for anything outside that range.
  if (address.length < 26 || address.length > 35) return false;

  const decoded = base58Decode(address);
  if (decoded?.length !== 25) return false;

  // Mainnet version byte: 0x00 = P2PKH ("1…"), 0x05 = P2SH ("3…").
  const version = decoded[0];
  if (version !== 0x00 && version !== 0x05) return false;

  const payload = decoded.subarray(0, 21);
  const checksum = decoded.subarray(21, 25);
  const hash1 = createHash("sha256").update(payload).digest();
  const hash2 = createHash("sha256").update(hash1).digest();

  return hash2.subarray(0, 4).equals(checksum);
}

function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const count of counts.values()) {
    const p = count / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

// Wallet patterns ordered from most specific to least specific.
// More specific patterns (BTC, ETH, XMR, XNO) are checked first to avoid
// the broad Solana Base58 pattern from matching them.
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
  // Nano - "nano_" (or legacy "xrb_") + 60 chars of Nano's base32 alphabet
  // (no 0, 2, l, v); the first character is 1 or 3
  { name: "XNO", pattern: /\b(?:nano|xrb)_[13][13-9a-km-uw-z]{59}\b/g },
  // Solana - Base58, 32-44 chars (common range for pubkeys)
  // This is a broad pattern - checked last to avoid matching BTC addresses
  // Post-match validation is done via isLikelySolanaAddress()
  { name: "SOL", pattern: /\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g },
];

/**
 * Validates whether a Base58 string is likely a real Solana address.
 *
 * Filters out:
 * - JS identifiers without digits or only trailing digits
 * - Git/SHA hashes (lowercase hex strings)
 * - Identifiers with clustered numbers (like "Sha256Thumbprint")
 *
 * Real SOL addresses have:
 * - Digits (1-9) distributed throughout
 * - Uppercase letters mixed in (not pure lowercase hex)
 */
export function isLikelySolanaAddress(candidate: string): boolean {
  // Reject pure lowercase hex strings (git hashes, checksums)
  // These match Base58 charset but are clearly not wallets
  if (/^[a-f0-9]+$/.test(candidate)) {
    return false;
  }

  // Must have at least 2 digits
  const digits = candidate.match(/[1-9]/g) ?? [];
  if (digits.length < 2) return false;

  // At least one digit must be in the first 75% of the string
  // This filters out JS identifiers with only trailing numbers like "Type2"
  const firstDigitIndex = candidate.search(/[1-9]/);
  if (firstDigitIndex >= candidate.length * 0.75) return false;

  // Require at least one uppercase letter
  // This filters out pure lowercase identifiers and hex strings
  // Real Base58 addresses use full alphanumeric range
  if (!/[A-HJ-NP-Z]/.test(candidate)) {
    return false;
  }

  // Real Ed25519 keys in Base58 span a wide character set; repeating
  // base64 garbage (e.g., "Li4uLi4u…", "4oCU4oCU…") uses 4–8 unique chars.
  const uniqueChars = new Set(candidate).size;
  if (uniqueChars < 16) return false;

  // This heuristic rejects identifier-like strings; it does not validate keys.
  if (shannonEntropy(candidate) < 4.5) return false;

  return true;
}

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

function isGenericWalletAddress(currency: string, wallet: string): boolean {
  if (currency === "SOL") return isLikelySolanaAddress(wallet);
  if (currency === "BTC" && wallet.slice(0, 3).toLowerCase() !== "bc1") {
    return isValidBitcoinAddress(wallet);
  }
  return true;
}

function isEncodedWalletData(
  content: string,
  start: number,
  end: number,
  certificates: Array<{ start: number; end: number }>,
): boolean {
  return (
    isInsideLongBase64Run(content, start, end) ||
    certificates.some((body) => start >= body.start && end <= body.end)
  );
}

function checkWalletsInFile(
  filename: string,
  content: string,
  knownWallets: Set<string>,
): Finding[] {
  const findings: Finding[] = [];
  const lineStarts = computeLineStarts(content);
  const seenWallets = new Set<string>();
  const certificateBodies = certificateBodyRanges(content);

  for (const { name, pattern } of WALLET_PATTERNS) {
    pattern.lastIndex = 0;

    for (const match of content.matchAll(pattern)) {
      const wallet = match[0];
      if (seenWallets.has(wallet)) continue;
      // Invalid BTC matches must not be reclassified by the broad Solana pattern.
      seenWallets.add(wallet);

      const isKnownMalicious = knownWallets.has(wallet);
      const start = match.index;
      if (!isKnownMalicious) {
        if (!isGenericWalletAddress(name, wallet)) continue;

        if (isEncodedWalletData(content, start, start + wallet.length, certificateBodies)) {
          // A later occurrence outside encoded data must remain eligible.
          seenWallets.delete(wallet);
          continue;
        }
      }

      const line = findLineNumberByIndex(content, start, lineStarts);

      if (isKnownMalicious) {
        findings.push({
          id: "KNOWN_MALWARE_WALLET",
          title: "Known malware wallet address detected",
          description:
            `File "${filename}" contains known malicious ${name} wallet: ${wallet}. ` +
            "This wallet is associated with malware campaigns.",
          severity: "critical",
          category: "ioc",
          location: { file: filename, line },
          metadata: { wallet, currency: name, knownMalicious: true },
        });
      } else {
        findings.push({
          id: "CRYPTO_WALLET_DETECTED",
          title: "Cryptocurrency wallet address detected",
          description:
            `File "${filename}" contains ${name} wallet address: ${wallet}. ` +
            "VS Code extensions should not contain wallet addresses.",
          severity: "high",
          category: "ioc",
          location: { file: filename, line },
          metadata: { wallet, currency: name, knownMalicious: false },
        });
      }
    }
  }

  return findings;
}

/** Reports wallet candidates in scannable files, except in allowlisted extensions. */
export function checkWallets(
  contents: VsixContents,
  knownWallets: Set<string>,
  blockchainAllowlist?: Set<string>,
): Finding[] {
  const id = extensionId(contents.manifest);
  if (blockchainAllowlist?.has(id) === true) return [];

  const findings: Finding[] = [];
  for (const [filename, buffer] of contents.files) {
    if (!isScannable(filename, SCANNABLE_EXTENSIONS_IOC)) continue;
    const content = getStringContent(contents, filename, buffer);
    findings.push(...checkWalletsInFile(filename, content, knownWallets));
  }
  return findings;
}

export function checkGithubC2(contents: VsixContents, githubC2Accounts: Set<string>): Finding[] {
  if (githubC2Accounts.size === 0) return [];

  const findings: Finding[] = [];

  for (const [filename, buffer] of contents.files) {
    const { content, location } = indicatorFile(contents, filename, buffer);

    for (const account of githubC2Accounts) {
      // Match GitHub API URLs or raw content URLs containing the username
      const patterns = [
        `api.github.com/repos/${account}/`,
        `raw.githubusercontent.com/${account}/`,
        `github.com/${account}/`,
      ];
      for (const pattern of patterns) {
        const idx = content.indexOf(pattern);
        if (idx === -1) continue;

        findings.push({
          id: "KNOWN_GITHUB_C2",
          capabilities: ["network"],
          title: "Known GitHub C2 account reference",
          description:
            `File "${filename}" references GitHub account ` +
            `"${account}" which is associated with malware C2. ` +
            "Malware uses GitHub repos to poll for commands.",
          severity: "critical",
          category: "ioc",
          location: location(idx),
          metadata: {
            account,
            matched: pattern,
          },
        });
        break; // One finding per account per file
      }
    }
  }

  return findings;
}

export function checkIocs(contents: VsixContents, zooData: ZooData): Finding[] {
  return [
    ...checkHashes(contents, zooData.hashes),
    ...checkDomains(contents, zooData.domains),
    ...checkIps(contents, zooData.ips),
    ...checkWallets(contents, zooData.wallets, zooData.blockchainAllowlist),
    ...checkGithubC2(contents, zooData.githubC2Accounts),
  ];
}
