// Regenerate the offline snapshot from a local copy of IANA's ASCII TLD list.
import { readFile, writeFile } from "node:fs/promises";

const source = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt";
const path = process.argv[2];
if (!path) throw new Error(`Supply a local copy of ${source}`);
const [header = "", ...labels] = (await readFile(path, "utf8")).trim().split(/\r?\n/);
const version = /^# Version (\d+),/.exec(header)?.[1];
if (
  version === undefined ||
  !labels.includes("COM") ||
  !labels.includes("ARPA") ||
  labels.some((label) => !/^[A-Z](?:[A-Z0-9-]{0,61}[A-Z0-9])?$/.test(label)) ||
  new Set(labels).size !== labels.length
) {
  throw new Error("Invalid IANA TLD list");
}
const tlds = labels.map((label) => label.toLowerCase()).sort();
const output = new URL("../src/scanner/extractors/tlds.json", import.meta.url);
await writeFile(output, JSON.stringify({ source, version, tlds }, null, 2) + "\n");
