/** Recognize generated content for entropy analysis without trusting its filename. */
export function isBundledCode(content: string): boolean {
  const markers = [
    /__webpack_require__|__webpack_modules__|webpackChunk/,
    /__esm\s*=|__export\s*=|var __defProp\s*=/,
    /parcelRequire|__vite_ssr_import__|__vite_ssr_dynamic_import__/,
    /\bimport\.meta\.hot\b|\/\/# sourceMappingURL=/,
  ];
  if (markers.some((marker) => marker.test(content))) return true;
  if (/\(function \(exports/.test(content) && /Object\.defineProperty\(exports,/.test(content))
    return true;
  const lines = content.split("\n");
  return content.length / lines.length > 200 && lines.some((line) => line.length > 1000);
}
