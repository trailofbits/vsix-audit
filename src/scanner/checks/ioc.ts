import { createHash } from "node:crypto";
import type { Finding, IocData, Observation } from "#internal/scanner/types.js";

type Observations = readonly Observation[];

interface IocEvidence {
  readonly extension: { readonly id: string };
  readonly observations: Observations;
}

export function checkHashes(observations: Observations, knownHashes: Set<string>): Finding[] {
  if (knownHashes.size === 0) return [];

  const findings: Finding[] = [];

  for (const item of observations) {
    if (item.kind !== "file-hash") continue;
    const {
      sha256: hash,
      location: { file: filename },
    } = item;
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

/** Preserve the original finding locations and same-line deduplication. */
function findingLocation(
  location: { file: string; line: number } | { file: string; byteOffset: number },
): NonNullable<Finding["location"]> {
  return "line" in location ? { file: location.file, line: location.line } : location;
}

function isExcludedIp(ip: string): boolean {
  return (
    ip.startsWith("0.") ||
    ip.startsWith("10.") ||
    ip.startsWith("127.") ||
    ip.startsWith("169.254.") ||
    ip.startsWith("192.168.") ||
    ip === "255.255.255.255" ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
    /^(22[4-9]|2[3-5]\d)\./.test(ip)
  );
}

export function checkDomains(observations: Observations, knownDomains: Set<string>): Finding[] {
  if (knownDomains.size === 0) return [];

  const findings: Finding[] = [];

  for (const item of observations) {
    if (item.kind !== "domain-candidate") continue;
    const { value: domain, location } = item;
    if (!knownDomains.has(domain)) continue;
    const filename = location.file;
    findings.push({
      id: "KNOWN_C2_DOMAIN",
      capabilities: ["network"],
      title: "Known C2 domain detected",
      description: `File "${filename}" contains known C2 domain: ${domain}`,
      severity: "critical",
      category: "ioc",
      location: findingLocation(location),
      metadata: {
        domain,
      },
    });
  }
  return findings;
}

export function checkIps(observations: Observations, knownIps: Set<string>): Finding[] {
  if (knownIps.size === 0) return [];

  const findings: Finding[] = [];

  for (const item of observations) {
    if (item.kind !== "ip-candidate") continue;
    const { value: ip, location } = item;
    if (!knownIps.has(ip) || isExcludedIp(ip)) continue;
    const filename = location.file;
    findings.push({
      id: "KNOWN_C2_IP",
      capabilities: ["network"],
      title: "Known C2 IP address detected",
      description: `File "${filename}" contains known C2 IP: ${ip}`,
      severity: "critical",
      category: "ioc",
      location: findingLocation(location),
      metadata: {
        ip,
      },
    });
  }
  return findings;
}

export function checkGithubC2(
  observations: Observations,
  githubC2Accounts: Set<string>,
): Finding[] {
  if (githubC2Accounts.size === 0) return [];

  const findings: Finding[] = [];

  for (const item of observations) {
    if (item.kind !== "github-account") continue;
    const { value: account, location, matched: pattern } = item;
    if (!githubC2Accounts.has(account)) continue;
    const filename = location.file;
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
      location: findingLocation(location),
      metadata: {
        account,
        matched: pattern,
      },
    });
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

function isGenericWalletAddress(currency: string, wallet: string): boolean {
  if (currency === "SOL") return isLikelySolanaAddress(wallet);
  if (currency === "BTC" && wallet.slice(0, 3).toLowerCase() !== "bc1") {
    return isValidBitcoinAddress(wallet);
  }
  return true;
}

/** Keep generic filtering and intelligence precedence independent of candidate collection. */
export function checkWallets(
  { extension, observations }: IocEvidence,
  knownWallets: Set<string>,
  blockchainAllowlist?: Set<string>,
): Finding[] {
  if (blockchainAllowlist?.has(extension.id) === true) return [];
  const findings: Finding[] = [];
  const seen = new Set<string>();
  for (const item of observations) {
    if (item.kind !== "wallet-candidate") continue;
    const {
      value: wallet,
      currency: name,
      location: { file: filename, line },
    } = item;
    const key = filename + "\0" + wallet;
    if (seen.has(key)) continue;
    const isKnownMalicious = knownWallets.has(wallet);
    // A later occurrence outside encoded data must remain eligible.
    if (!isKnownMalicious && (item.encoded || !isGenericWalletAddress(name, wallet))) continue;
    seen.add(key);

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

  return findings;
}

/** Apply IOC rules to stored observations. No file buffers or source parsing are needed. */
export function checkIocs(evidence: IocEvidence, data?: IocData): Finding[] {
  if (!data) return checkWallets(evidence, new Set());
  const { observations } = evidence;
  return [
    ...checkHashes(observations, data.hashes),
    ...checkDomains(observations, data.domains),
    ...checkIps(observations, data.ips),
    ...checkWallets(evidence, data.wallets, data.blockchainAllowlist),
    ...checkGithubC2(observations, data.githubC2Accounts),
  ];
}
