import type { RepositoryCheck } from "#internal/scanner/checks/repository.js";
import { scanYara } from "#internal/scanner/checks/yara.js";
import { runFeatureChecks } from "#internal/scanner/detect.js";
import { extractFeatures } from "#internal/scanner/extract.js";
import { selectedModules, validateScanOptions } from "#internal/scanner/options.js";
import { buildReport } from "#internal/scanner/report.js";
import type { ScanOptions, ScanResult, VsixContents } from "#internal/scanner/types.js";
import { loadExtension } from "#internal/scanner/vsix.js";

/** CLI and batch scans share one package between feature analysis and YARA. */
export async function scanExtension(
  target: string | VsixContents,
  options: ScanOptions,
  repositoryCheck?: RepositoryCheck,
): Promise<ScanResult> {
  validateScanOptions(options);
  const start = performance.now();
  const contents = typeof target === "string" ? await loadExtension(target) : target;
  const load = typeof target === "string" ? performance.now() - start : 0;
  // The CLI has historically treated an empty filter as the default selection.
  const modules = selectedModules(
    options.modules?.length === 0 ? { checkRepository: options.checkRepository === true } : options,
  );
  const features = modules.filter((name) => name !== "yara");
  const extraction = extractFeatures(contents, {
    modules: features,
    ...(options.observationLimits && { observationLimits: options.observationLimits }),
  });
  const results = await runFeatureChecks(
    extraction,
    { modules: features, intel: options.intel ?? "local" },
    repositoryCheck,
  );
  if (modules.includes("yara")) {
    const before = performance.now();
    const result = await scanYara(contents);
    results.yara = { ...result, duration: performance.now() - before };
  }
  return buildReport(extraction, results, options, load);
}
