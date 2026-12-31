import { JSONParser, TokenType, type JsonTypes } from "@streamparser/json";
import type { SourceFile } from "#internal/scanner/source-file.js";

type Range = { start: number; end: number };
const MAX_LOCKFILE_BYTES = 16 * 1024 * 1024;
const MAX_LOCKFILE_DEPTH = 128;
const DIGEST_BYTES = new Map([
  ["sha1", 20],
  ["sha256", 32],
  ["sha384", 48],
  ["sha512", 64],
]);

function digestLength(value: string): number | undefined {
  if (value.length > 95) return undefined; // sha512- plus 88 Base64 characters
  const separator = value.indexOf("-");
  const size = DIGEST_BYTES.get(value.slice(0, separator));
  if (size === undefined) return undefined;
  const digest = value.slice(separator + 1);
  const bytes = Buffer.from(digest, "base64");
  // Node also accepts malformed padding, whitespace and URL-safe Base64.
  return bytes.length === size && bytes.toString("base64") === digest ? digest.length : undefined;
}

function isObject(value: unknown): value is JsonTypes.JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function* entries(lock: JsonTypes.JsonObject): Generator<JsonTypes.JsonObject> {
  const version = lock["lockfileVersion"];
  const packages = lock["packages"];
  if ((version === 2 || version === 3) && isObject(packages)) {
    for (const [path, entry] of Object.entries(packages)) {
      if (isObject(entry) && /(?:^|\/)node_modules\/(?:@[^/]+\/)?[^/]+$/.test(path)) yield entry;
    }
  }
  // npm v1 and the compatibility tree in v2 nest dependencies by package name.
  if (version !== 1 && version !== 2) return;
  const pending = [lock];
  for (const parent of pending) {
    const dependencies = parent["dependencies"];
    if (!isObject(dependencies)) continue;
    for (const [name, entry] of Object.entries(dependencies)) {
      if (!name || !isObject(entry)) continue;
      yield entry;
      if (isObject(entry["dependencies"])) pending.push(entry);
    }
  }
}

/** Source spans of literal npm integrity digests, in UTF-16 code units. */
export function lockfileDigestRanges(source: SourceFile): Range[] {
  if (!/(?:^|\/)(?:package-lock|npm-shrinkwrap)\.json$/.test(source.filename)) return [];
  // This optional classification must stay bounded even for hostile JSON.
  if (source.buffer.length > MAX_LOCKFILE_BYTES) return [];

  const parser = new JSONParser({ stringBufferSize: 4096 });
  let tokenOffset = 0;
  let depth = 0;
  parser.onToken = ({ token, offset }): void => {
    tokenOffset = offset;
    if (token === TokenType.LEFT_BRACE || token === TokenType.LEFT_BRACKET) depth++;
    if (token === TokenType.RIGHT_BRACE || token === TokenType.RIGHT_BRACKET) depth--;
    if (depth > MAX_LOCKFILE_DEPTH) throw new RangeError("Deeply nested lockfile");
  };

  // Associate each span with its owning object. Only entries reachable in the
  // finished document count, even if a later property overwrites an earlier one.
  let root: unknown;
  const spans = new WeakMap<object, Range>();
  let byteOffset = 0;
  let textOffset = 0;
  parser.onValue = ({ key, value, parent }): void => {
    if (parent === undefined) {
      root = value;
      return;
    }
    if (key !== "integrity") return;
    spans.delete(parent);
    if (typeof value !== "string") return;
    const length = digestLength(value);
    if (length === undefined) return;

    // The parser reports bytes. Advance once through each intervening segment
    // and require the exact unescaped token before trusting the source span.
    textOffset += source.buffer.toString("utf8", byteOffset, tokenOffset).length;
    byteOffset = tokenOffset;
    if (!source.content.startsWith(`"${value}"`, textOffset)) return;
    const end = textOffset + 1 + value.length;
    spans.set(parent, { start: end - length, end });
  };
  try {
    parser.write(source.buffer);
    if (!parser.isEnded) parser.end();
  } catch {
    // A malformed or truncated file must not suppress any generic detections.
    return [];
  }
  if (!isObject(root)) return [];
  const ranges: Range[] = [];
  for (const entry of entries(root)) {
    const version = entry["version"];
    const span = spans.get(entry);
    if (span && typeof version === "string" && version.length > 0) ranges.push(span);
  }
  return ranges;
}
