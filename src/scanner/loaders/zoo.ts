import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type {
  BlocklistEntry,
  IocData,
  PackageIntel,
  MaliciousNpmVersionAdvisory,
  TelemetryCategory,
  TelemetryServiceInfo,
  ZooData,
} from "#internal/scanner/types.js";

/** Locate bundled detection data, with an explicit override for custom datasets. */
export function getZooRoot(): string {
  const override = process.env["VSIX_AUDIT_ZOO_PATH"];
  return override === undefined || override === ""
    ? join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "zoo")
    : override;
}

interface BlocklistFile {
  extensions: BlocklistEntry[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function expectStringField(
  record: Record<string, unknown>,
  field: string,
  context: string,
): string {
  const value = record[field];
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${context}: field "${field}" must be a non-empty string`);
  }
  return value;
}

function expectStringArrayField(
  record: Record<string, unknown>,
  field: string,
  context: string,
): string[] {
  const value = record[field];
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    !value.every((item): item is string => typeof item === "string" && item.length > 0)
  ) {
    throw new Error(`${context}: field "${field}" must be a non-empty string array`);
  }
  return value;
}

function defangDomain(domain: string): string {
  return domain.replace(/\[\.\]/g, ".");
}

/**
 * Generic IOC file parser.
 * @param content - Raw file content
 * @param extractor - Function to extract and validate a value from each line's first field
 * @returns Set of extracted values
 */
function parseIOCFile(content: string, extractor: (field: string) => string | null): Set<string> {
  const result = new Set<string>();

  for (const line of content.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const field = trimmed.split(/\s+/)[0];
    if (field !== undefined && field !== "") {
      const value = extractor(field);
      if (value !== null && value !== "") {
        result.add(value);
      }
    }
  }

  return result;
}

/**
 * Parse wallet file format: CURRENCY ADDRESS  # comment
 * Extracts the wallet address (second field) from each line.
 */
function parseWalletFile(content: string): Set<string> {
  const result = new Set<string>();

  for (const line of content.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    // Format: CURRENCY ADDRESS  # comment
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 2) {
      const address = parts[1];
      if (address !== undefined && address !== "" && !address.startsWith("#")) {
        result.add(address);
      }
    }
  }

  return result;
}

/**
 * Parse telemetry services file format: SERVICE_NAME  CATEGORY  DOMAIN1,DOMAIN2,...
 * Returns a map from domain to service info for fast lookup.
 */
function parseTelemetryServices(content: string): Map<string, TelemetryServiceInfo> {
  const result = new Map<string, TelemetryServiceInfo>();
  const validCategories = new Set<TelemetryCategory>(["analytics", "crash-reporting", "apm"]);

  for (const line of content.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    // Format: SERVICE_NAME  CATEGORY  DOMAIN1,DOMAIN2,...
    // Use regex to split on 2+ whitespace to handle multi-word service names
    const parts = trimmed.split(/\s{2,}/);
    if (parts.length < 3) continue;

    const name = parts[0];
    const category = parts[1] as TelemetryCategory;
    const domainsStr = parts[2];

    if (
      name === undefined ||
      name === "" ||
      !validCategories.has(category) ||
      domainsStr === undefined ||
      domainsStr === ""
    )
      continue;

    const domains = domainsStr.split(",").map((d) => d.trim().toLowerCase());
    const serviceInfo: TelemetryServiceInfo = { name, category, domains };

    // Map each domain to this service for fast lookup
    for (const domain of domains) {
      if (domain) {
        result.set(domain, serviceInfo);
      }
    }
  }

  return result;
}

function parseVersionAdvisory(
  entry: Record<string, unknown>,
  context: string,
): MaliciousNpmVersionAdvisory {
  const name = expectStringField(entry, "name", context).toLowerCase();
  const affectedVersions = expectStringArrayField(entry, "affectedVersions", context);
  const advisory: MaliciousNpmVersionAdvisory = {
    name,
    affectedVersions,
    advisory: expectStringField(entry, "advisory", context),
    reason: expectStringField(entry, "reason", context),
  };

  const campaign = entry["campaign"];
  if (campaign !== undefined) {
    if (typeof campaign !== "string" || campaign.length === 0) {
      throw new Error(`${context}: field "campaign" must be a non-empty string when present`);
    }
    advisory.campaign = campaign;
  }

  const references = entry["references"];
  if (references !== undefined) {
    if (
      !Array.isArray(references) ||
      !references.every((item): item is string => typeof item === "string" && item.length > 0)
    ) {
      throw new Error(`${context}: field "references" must be a string array when present`);
    }
    advisory.references = references;
  }

  return advisory;
}

function parseMaliciousNpmVersions(content: string): Map<string, MaliciousNpmVersionAdvisory[]> {
  const parsed = JSON.parse(content) as unknown;
  if (!isRecord(parsed)) {
    throw new Error("malicious-npm-versions.json must contain a JSON object");
  }

  const packages = parsed["packages"];
  if (!Array.isArray(packages)) {
    throw new Error('malicious-npm-versions.json field "packages" must be an array');
  }

  const result = new Map<string, MaliciousNpmVersionAdvisory[]>();
  for (const [index, entry] of packages.entries()) {
    const context = `malicious-npm-versions.json packages[${index}]`;
    if (!isRecord(entry)) {
      throw new Error(`${context} must be an object`);
    }

    const advisory = parseVersionAdvisory(entry, context);
    const name = advisory.name;

    const existing = result.get(name) ?? [];
    existing.push(advisory);
    result.set(name, existing);
  }

  return result;
}

/** Share concurrent reads per group and root. Failed reads can be retried. */
function cachedLoader<T>(read: (root: string) => Promise<T>): (root?: string) => Promise<T> {
  let cached: { root: string; result: Promise<T> } | undefined;
  return (root = getZooRoot()) => {
    if (cached?.root === root) return cached.result;
    const result = read(root).catch((error: unknown): never => {
      if (cached?.result === result) cached = undefined;
      throw error instanceof Error ? error : new Error(String(error), { cause: error });
    });
    cached = { root, result };
    return result;
  };
}

async function readDataset(root: string, path: string): Promise<string> {
  const file = join(root, path);
  try {
    return await readFile(file, "utf8");
  } catch (error) {
    throw new Error(
      `Cannot load detection dataset ${file}. Restore the file or fix VSIX_AUDIT_ZOO_PATH.`,
      { cause: error },
    );
  }
}

export const loadPackageIntel = cachedLoader<PackageIntel>(async (root) => {
  const [blocklist, packages, versions] = await Promise.all([
    readDataset(root, "blocklist/extensions.json"),
    readDataset(root, "iocs/malicious-npm.txt"),
    readDataset(root, "iocs/malicious-npm-versions.json"),
  ]);
  return {
    blocklist: (JSON.parse(blocklist) as BlocklistFile).extensions,
    maliciousNpmPackages: parseIOCFile(packages, (pkg) => pkg.toLowerCase()),
    maliciousNpmVersions: parseMaliciousNpmVersions(versions),
  };
});

export const loadIocData = cachedLoader<IocData>(async (root) => {
  const [hashes, domains, ips, wallets, allowlist, accounts] = await Promise.all([
    readDataset(root, "iocs/hashes.txt"),
    readDataset(root, "iocs/c2-domains.txt"),
    readDataset(root, "iocs/c2-ips.txt"),
    readDataset(root, "iocs/wallets.txt"),
    readDataset(root, "iocs/blockchain-extensions.txt"),
    readDataset(root, "iocs/github-c2.txt"),
  ]);
  return {
    hashes: parseIOCFile(hashes, (hash) =>
      /^[a-f0-9]{64}$/i.test(hash) ? hash.toLowerCase() : null,
    ),
    domains: parseIOCFile(domains, (domain) => defangDomain(domain).toLowerCase()),
    ips: parseIOCFile(ips, (ip) => ip.split(":")[0] ?? null),
    wallets: parseWalletFile(wallets),
    blockchainAllowlist: parseIOCFile(allowlist, (id) => id),
    githubC2Accounts: parseIOCFile(accounts, (user) => user.toLowerCase()),
  };
});

export const loadTelemetryServices = cachedLoader(async (root) =>
  parseTelemetryServices(await readDataset(root, "telemetry/known-services.txt")),
);

/** Load all groups for callers that explicitly need the entire dataset. */
export async function loadZooData(root = getZooRoot()): Promise<ZooData> {
  const [intel, iocs, telemetryServices] = await Promise.all([
    loadPackageIntel(root),
    loadIocData(root),
    loadTelemetryServices(root),
  ]);
  return { ...intel, ...iocs, telemetryServices };
}
