import type { UrlObservation } from "#internal/scanner/types.js";
import type { SourceFile } from "#internal/scanner/source-file.js";

const URL_PATTERN = /https?:\/\/[^\s"'`<>\])}]+/gi;

/** Yield HTTP(S) matches in source order. Detectors interpret the raw text. */
export function* extractUrls(script: SourceFile): Generator<UrlObservation> {
  for (const match of script.content.matchAll(URL_PATTERN)) {
    yield {
      kind: "url-reference",
      url: match[0],
      location: script.location(match),
    };
  }
}
