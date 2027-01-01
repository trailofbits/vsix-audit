# vsix-audit

Security scanner for VS Code extensions. Extracts source observations and security
findings so you can review extension behavior before installation or in a local editor store.

## Reviewing behavior

`vsix-audit info <extension> --verbose` summarizes source observations and detector
indicators separately. JSON scan reports include retained observations and any
[limit markers](#observation-limits) in `observations`.
SARIF reports retain them in each run's `properties.observations` without creating
security alerts for ordinary behavior.

```bash
vsix-audit scan ./extension --output json --no-threat-intel > report.json
jq '.observations[] | select(.kind == "network-request")' report.json
```

The CLI loads the extension once. Feature extraction records observations, then
detection applies rules to them. YARA scans the loaded file bytes independently.
The CLI combines the selected checks and filters findings by severity. The same
module selection yields the same observations with or without threat intelligence.

The loader sorts extension-relative paths once, in UTF-16 code unit order.
With the same files and module selection, observation order is independent of
directory traversal and ZIP entry order.

Every scan records the SHA-256 digest and size of each loaded file, so you can
compare files across versions. Only `ioc` checks hashes against known malware,
and only when threat intelligence is enabled. Archive and native-code warnings
apply to every scan.

Use `--module` to limit other extraction work. For example, `--module deps`
collects import references and resolved versions without parsing the AST.
Selecting both `deps` and `intel` collects the version inventory once.

JSON reports include the root `package.json` declarations in `manifest`, including
`main`, `browser`, `activationEvents`, `extensionDependencies`, `dependencies`,
`devDependencies`, and `scripts` when present. This also applies to an AST-only
scan. SARIF stores these declarations in `properties.manifest` on each run.

Use each observation's `kind` and `location` to decide what you can verify.
The [per-file limits](#observation-limits) apply to the following evidence.

| Module            | Evidence                                                                                           | How to verify it                                                                                                               |
| ----------------- | -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `manifest`        | `theme-contributions` with theme and icon theme counts, `node-entry-point` and `web-entry-point`   | Follow the JSON Pointer in `package.json`. A declared path alone cannot establish that the code runs.                          |
| `ast`             | Calls and imports, including the API and arguments                                                 | Inspect the file at the full source span.                                                                                      |
| `deps` or `intel` | `dependency-version` for npm runtime lock entries and bundled package metadata                     | Follow the JSON Pointer in `location.pointer` within `location.file`. A lock entry alone cannot prove the package was bundled. |
| `execution`       | Process names, resolved process calls, task presentation matches and first sites of other patterns | `callLike` describes text followed by `(` or `?.(`. Inspect `process-execution` for the resolved API and arguments.            |
| `telemetry`       | `url-reference` for every HTTP and HTTPS text match in JS and TS files                             | Inspect the surrounding code to see how the URL is used.                                                                       |
| `telemetry`       | `telemetry-field` for field names such as `machineId`, with all offsets per spelling               | Inspect each occurrence in the file. Offsets count UTF-16 code units from zero.                                                |
| `obfuscation`     | `unicode` counts, selector and bidi occurrences, and `entropy` region summaries                    | Inspect `occurrences` for individual controls and the first location for other patterns.                                       |
| Every scan        | `file-hash`                                                                                        | Verify the SHA-256 digest against the original file bytes.                                                                     |
| `ioc`             | `domain-candidate`, `ip-candidate`, `github-account` and `wallet-candidate`                        | Follow the source position or byte offset.                                                                                     |
| `repository`      | `repository-link` for supported GitHub declarations                                                | Check the named field in the indicated manifest.                                                                               |

Execution, obfuscation, telemetry, dependency and intelligence checks share one
text scan of JS and TS files. It records each non-relative literal import once,
including Node built-ins and VS Code. Each `import-reference` includes the
specifier, syntax (`import`, `require` or `dynamic-import`) and source span.
Each check decides which references matter. Dependency checks use the root
package name, so `@org/lib/tools` refers to `@org/lib`. An import can flag a
package missing from the manifest, but it cannot establish a version.

Text matches can occur in comments or strings and miss computed names. The same
site can also produce a separate AST `module-load` observation. Do not count
these as two calls. Relative paths remain visible to the AST module.

URL observations preserve the original text and source span of each retained occurrence,
including repeated URLs and documentation links. Telemetry detection decides
which URLs look like endpoints. A URL alone does not establish a network request.

Only AST observations carry an `api` field. The capability summary in `info` uses
these observations and lists detector indicators separately. Review reports before
sharing them because they can contain source excerpts, URLs and package scripts.

The AST module recognizes common Node filesystem and process APIs, network clients,
VS Code authentication APIs, code execution, and module loads. It resolves direct
ESM imports, CommonJS `require`, simple aliases, and lexical shadowing. Imports are
distinguished from calls. Computed arguments remain explicitly unresolved.

These are observations of source syntax. The scanner does not establish reachability
or recover every dynamic operation, cross-module flow, bundler wrapper, or mutated
alias. Literal values are bounded to 4,096 characters, collections to 64 entries, and
argument nesting to eight levels; larger values remain unresolved. Excerpts contain
up to 200 UTF-16 code units, and source spans identify the full original expressions.
Coverage diagnostics describe failed or incomplete checks. An empty observation
list does not establish that an extension lacks a capability.

## The Problem

VS Code extensions run with full trust and the same permissions as the editor itself. Malicious extensions have been found in both the official Microsoft marketplace and OpenVSX:

- **Credential theft** - SSH keys, browser cookies, password manager databases
- **Cryptocurrency theft** - Wallet files, clipboard hijacking for addresses
- **Source code exfiltration** - Stealing proprietary code via Discord webhooks
- **Cryptominers and RATs** - CoinIMP miners, ScreenConnect RATs, multi-stage loaders
- **Self-propagation** - GlassWorm spread by modifying installed extensions

## Detection Modules

The scanner runs nine detection modules by default. Add `--check-repository` for source
repository checks over GitHub's API. Select individual checks with `--module`, for
example `--module manifest,execution,deps,intel` for package and execution analysis.

### Manifest, execution, dependencies, and intelligence (`package.ts`, `execution.ts`)

Examines `package.json`, extension manifest behavior, runtime execution patterns, and
package-related threat intelligence.

| Check                  | What It Detects                                                                 | Severity        |
| ---------------------- | ------------------------------------------------------------------------------- | --------------- |
| Blocklist              | Extension ID matches known malicious extensions                                 | Critical        |
| Wildcard activation    | `activationEvents: ["*"]` - runs on every action                                | High            |
| Startup activation     | `onStartupFinished` - runs at VS Code launch                                    | Medium          |
| Theme with code        | A theme or icon theme declaration alongside a `main` or `browser` entry point   | High            |
| Malicious npm packages | Declared runtime dependencies or imports matching known malicious package names | Critical        |
| Malicious npm versions | Resolved/bundled dependency versions matching known compromised releases        | Critical        |
| Typosquatting          | Listed typo in a dependency or import, or a similar name in a declaration       | High/Medium     |
| Lifecycle scripts      | `preinstall`/`postinstall` scripts with suspicious patterns                     | Critical/Medium |
| Hidden task execution  | A task launch and a matching presentation setting in the same file              | High            |
| GitHub SHA execution   | `npx`/`npm exec` against `github:owner/repo#sha`                                | Critical        |
| Startup execution      | `onStartupFinished` paired with task/process launch behavior                    | High            |

Package intelligence separates malicious names from compromised releases.
An advisory for specific versions takes precedence over a name-only entry.
The scanner requires an exact affected version from a runtime npm lockfile
entry or a bundled package manifest. A source import or dependency range
alone cannot identify the installed release.

The typosquatting check flags explicitly listed spellings at high severity.
Edit distance alone produces a medium-severity hint for a declared dependency.
Undeclared imports remain available as observations.

The hidden-task check reports at most one finding per file. Inspect each
`presentation` reference to verify which task it affects. A setting such as
`focus = false` alone does not establish that the task is hidden.

The startup check requires an explicit `onStartupFinished` event. It reports
one site, preferring a VS Code task, then a resolved `child_process` call in
a file importing the module. The finding's `metadata.api` identifies that call.
The scanner recognizes aliases, wrapped calls such as `(0, cp.spawn)(args)`,
and calls through Node's `util.promisify` for `exec` and `execFile`. Execution
and AST share these observations. With execution alone, the scanner parses
only JS and TS files with a recorded process import.

If the binding is unresolved, `metadata.evidence: "text"` identifies a weaker
signal. In a file importing `child_process` or `node:child_process`, it requires
a call-shaped name such as `spawn(args)`. An import alone is insufficient.
In other files, a bare name can qualify. Text matches can include unrelated
methods such as `RegExp.exec`. Verify that activation reaches the cited code
and that any runtime conditions hold.

### Indicators of Compromise (`ioc.ts`)

Extraction collects candidates without loading threat intelligence. A dotted
JavaScript name can look like a domain. A wallet pattern can occur in encoded
data. Detection applies the filters, allowlists and local lists in `zoo/iocs/`
to these observations without reopening files.

Domain extraction checks the last label against a bundled [IANA TLD
snapshot](https://data.iana.org/TLD/tlds-alpha-by-domain.txt) before applying
the per-file limit. It also keeps the [special-use suffixes](https://www.iana.org/assignments/special-use-domain-names/)
`.alt`, `.example`, `.invalid`, `.local`, `.localhost`, `.onion` and `.test`,
plus `.corp`, `.home`, `.internal`, `.intranet`, `.lan`, `.i2p`, `.bit` and `.eth`.
The check is offline. Other private suffixes and newly delegated TLDs can
be missed. Replaying a saved scan with new threat intelligence cannot
recover omitted names. URL, network-call and IPv4 extraction are independent.

Maintainers can refresh the snapshot with
`node scripts/update-tlds.mjs /path/to/tlds-alpha-by-domain.txt` and rebuild.

Repeated domains and IPv4 addresses on one line share a count and the first
column. Binary matches retain individual byte offsets. Each GitHub account has
one reference per file. Wallet candidates carry `encoded: true` when the entire
match falls inside a long Base64 run, a certificate body or a recognized npm
lockfile integrity digest. Generic wallet detection skips those occurrences.
Known malicious wallets remain eligible, as do separate occurrences elsewhere.

In root or nested `package-lock.json` and `npm-shrinkwrap.json` files, extraction
checks versioned dependency entries in npm lockfile formats 1–3. The `integrity`
value must be a single literal SHA-1, SHA-256, SHA-384 or SHA-512 digest with
canonical Base64 and the expected byte length. This verifies the format only.
The scanner does not fetch or verify the dependency. Malformed files, files
over 16 MiB and JSON nested beyond 128 levels get no lockfile exemption.

| Check          | Detection Method                                                  | Severity                                   |
| -------------- | ----------------------------------------------------------------- | ------------------------------------------ |
| Malware hashes | SHA256 hash of files matches known samples                        | Critical                                   |
| C2 domains     | Domain extraction matched against blocklist                       | Critical                                   |
| C2 IPs         | Match IPv4 candidates against blocklist, excluding private ranges | Critical                                   |
| GitHub C2      | GitHub API/raw URLs referencing known C2 accounts                 | Critical                                   |
| Crypto wallets | BTC (legacy/SegWit/Bech32), ETH, Monero, Solana address patterns  | High, critical for known malicious wallets |

### AST Analysis (`ast.ts`)

OXC-based parsing to detect structural patterns that regex can't catch.

| Rule                       | What It Detects                                  | Severity |
| -------------------------- | ------------------------------------------------ | -------- |
| `AST_EVAL_DYNAMIC`         | `eval(variable)` - non-literal argument          | High     |
| `AST_FUNCTION_CONSTRUCTOR` | `new Function(string)` - runtime code generation | High     |
| `AST_DYNAMIC_REQUIRE`      | `require(variable)` - computed module loads      | Medium   |
| `AST_DYNAMIC_IMPORT`       | `import(variable)` - computed dynamic imports    | Medium   |
| `AST_PROCESS_BINDING`      | `process.binding()` - Node.js internals access   | High     |
| `AST_GLOBAL_THIS_EVAL`     | `globalThis.eval` - indirect eval access         | High     |

### Obfuscation Detection (`obfuscation.ts`)

Detects obfuscation techniques used to hide malicious intent.

| Rule                       | Detection Method                                                  | Severity |
| -------------------------- | ----------------------------------------------------------------- | -------- |
| `OBFUSCATION_HIGH_ENTROPY` | Shannon entropy >5.5 bits/char (200-char windows)                 | Medium   |
| `ZERO_WIDTH_CHARS`         | Zero-width spaces/joiners hiding code (U+200B-200D)               | High     |
| `VARIATION_SELECTOR`       | GlassWorm-style hidden data in variation selectors (U+FE00-FE0F)  | Critical |
| `BIDI_OVERRIDE`            | Trojan Source attacks using bidirectional overrides (U+202A-202E) | Critical |
| `UNICODE_ASCII_ESCAPE`     | `\u00XX` escapes for normal ASCII chars (obfuscation)             | Medium   |
| `CYRILLIC_HOMOGLYPH`       | Cyrillic letters that look like Latin (а/a, е/e, с/c)             | High     |
| `OTHER_INVISIBLE_CHARS`    | Soft hyphens, combining marks, format controls                    | Medium   |
| `INVISIBLE_CODE_EXECUTION` | Invisible chars near `eval`/`Function`/`exec`                     | Critical |

JavaScript obfuscation patterns (hex variables, `fromCharCode` arrays, eval+decode, packers) are now detected via YARA rules for better accuracy.

After excluding ordinary emoji presentation sequences and the U+202A cases below,
extraction retains every remaining variation selector and bidirectional control
in the ranges listed above. Each `occurrences` entry includes the character, a
zero-based UTF-16 index, one-based line and column, and a short excerpt.

Detection checks for at least five such characters in a file. To report
`INVISIBLE_CODE_EXECUTION`, at least one must have an execution pattern entirely
within 200 characters on either side. The finding counts only the nearby characters.

The Unicode check exempts U+202A only at validated range endpoints in regex literals and
at one known KaTeX lexer position in the exact Markdown All in One 3.6.3 source bundle.
The KaTeX exception requires the full source SHA-256 and character offset recorded in
`bidi-ranges.ts`; any source edit invalidates it. Other regex constructor strings remain
reportable. The [fixture provenance](src/scanner/checks/fixtures/README.md) documents the
verified artifact and offline regression fixture.

### YARA Rules (`yara.ts`)

External YARA-X engine for complex pattern matching. Rules loaded from `zoo/signatures/yara/`. Requires `yr` CLI (`brew install yara-x`).

| Rule File                     | Detects                                                        |
| ----------------------------- | -------------------------------------------------------------- |
| `blockchain_c2.yar`           | Solana RPC C2, memo parsing, blockchain-based command channels |
| `blockchain_c2_extended.yar`  | Ethereum smart contract C2 via ethers.js                       |
| `code_execution.yar`          | `eval`, `Function` constructor, `child_process` patterns       |
| `credential_harvesting.yar`   | NPM/GitHub/SSH credential theft, `.npmrc` access               |
| `crypto_wallet_targeting.yar` | MetaMask, Phantom, Exodus wallet extension targeting           |
| `data_exfiltration.yar`       | Discord webhooks, SSH key theft, browser data exfil            |
| `google_calendar_c2.yar`      | Google Calendar API abuse for C2 communication                 |
| `multi_stage_attacks.yar`     | Dropper chains, reverse shells, keylogger patterns             |
| `native_addon_loader.yar`     | Suspicious .node native addon loading patterns                 |
| `obfuscation_patterns.yar`    | Hex variables, `fromCharCode`, packed/encoded code             |
| `persistence_macos.yar`       | LaunchAgent persistence, Apple masquerading, Login Items       |
| `powershell_attacks.yar`      | Hidden windows, `-ExecutionPolicy Bypass`, AMSI evasion        |
| `rat_capabilities.yar`        | SOCKS proxy, VNC, remote command execution                     |
| `rmm_tool_delivery.yar`       | ScreenConnect, AnyDesk, TeamViewer delivery via extensions     |
| `self_propagation.yar`        | GlassWorm-style worm propagation via extension modification    |
| `unicode_stealth.yar`         | Invisible Unicode, variation selectors, homoglyphs             |

### Telemetry Detection (`telemetry.ts`)

Reports references to external analytics, crash-reporting, and application performance
monitoring services. Static references do not establish that a request executes.

| Check           | What It Detects                                                   | Severity |
| --------------- | ----------------------------------------------------------------- | -------- |
| SDK imports     | Known telemetry packages (Sentry, Mixpanel, PostHog, AppInsights) | High     |
| Endpoint URLs   | URLs matching known telemetry services from `zoo/telemetry/`      | High     |
| Telemetry paths | API paths like `/collect`, `/track`, `/ingest`, `/metrics`        | High     |

Each distinct endpoint URL or SDK package has its own finding. For repeated
references, the location and nearby fields come from the first site in filename
and source order. The observations retain repeated occurrences.

Extraction looks for field matches in scripts, even in files without telemetry
references. Each `telemetry-field` gives the first location and all start offsets
for one spelling in one file. Detection checks 1,000 characters on either side
of the start of an SDK import or endpoint URL in the same file. Nearby names
appear in `dataCollected` as hints. Proximity does not establish transmission
or change the finding severity.

The report records telemetry settings and `isTelemetryEnabled` references as hints.
It marks opt-out enforcement as unverified and retains the finding severity. A reference
in a comment, unused setting, or unrelated file cannot establish that telemetry respects
user preferences.

### Triage-Friendly Output

Every finding includes context to help quickly determine if it's a real threat:

- **Legitimate uses** - Why this pattern exists in benign extensions
- **Red flags** - What makes the same pattern suspicious in context
- **Severity** - Critical/high/medium/low based on risk and intent signals
- **Location** - File path and line number for the match

The goal is rich context for human/agent review, not just pass/fail.

## Installation

```sh
brew install yara-x
npm install -g @trailofbits/vsix-audit
```

Requires Node.js 24 or later and [YARA-X](https://github.com/VirusTotal/yara-x) for YARA rule scanning.

### Docker

The Docker image includes Node.js, YARA-X, and the bundled detection data. Images support
Linux amd64 and arm64 and run as the unprivileged `node` user (UID 1000).

Scan a local extension by mounting its directory read-only:

```sh
docker run --rm \
  --mount type=bind,src="$(pwd)",dst=/work,readonly \
  ghcr.io/trailofbits/vsix-audit:main scan ./extension.vsix
```

Scan a marketplace extension without a local mount:

```sh
docker run --rm ghcr.io/trailofbits/vsix-audit:main scan ms-python.python
```

To scan installed extensions, mount the host's extension store and pass its container path:

```sh
docker run --rm \
  --mount type=bind,src="$HOME/.vscode/extensions",dst=/extensions,readonly \
  ghcr.io/trailofbits/vsix-audit:main scan-installed --extensions-dir /extensions
```

All CLI options are available after the image name. Exit codes are preserved: `0` for no
findings, `1` for findings, and `2` for an error or required coverage failure. For example,
append `--output json --strict --require-yara` to produce JSON and require complete coverage.
For offline local scans, add Docker's `--network none` before the image name.

The `main` tag follows the default branch. Stable releases also publish `latest` and a
version tag, such as `0.4.0`; prereleases publish only their version tag.

Build and test the image locally:

```sh
docker build -t vsix-audit:test .
npm run test:docker
```

## Usage

### Commands

**Scan an extension for security issues:**

```sh
vsix-audit scan ./extension.vsix
vsix-audit scan publisher.extension-name
vsix-audit scan openvsx:publisher/extension-name
```

**Scan installed extensions:**

```sh
vsix-audit scan-installed
vsix-audit scan-installed --editor cursor
vsix-audit scan-installed --editor vscode --output json
vsix-audit scan-installed --extensions-dir ./portable/data/extensions --strict
```

`scan-installed` scans the default user extension stores for VS Code, VS Code Insiders,
and Cursor. It reads extension files directly without launching an editor or activating extensions.
Every version on disk is scanned, including disabled extensions and leftover versions.

| Editor          | Default store                   |
| --------------- | ------------------------------- |
| `vscode`        | `~/.vscode/extensions`          |
| `insiders`      | `~/.vscode-insiders/extensions` |
| `cursor`        | `~/.cursor/extensions`          |
| `all` (default) | All three stores that exist     |

On Windows, `~` means the current user's home directory, normally `%USERPROFILE%`.
Use `--extensions-dir <path>` for custom, portable, or remote extension stores mounted locally,
or for editor settings that this process cannot see. This option cannot be combined with `--editor`.
For VS Code and Insiders, discovery follows [VS Code's][vscode-extensions]
path precedence: `--extensions-dir`, `VSCODE_EXTENSIONS`, `VSCODE_PORTABLE` plus `/extensions`,
then the default store. Cursor uses its own default store unless `--extensions-dir` is given.
Directories reached through multiple symbolic links are scanned once.

The command accepts the output, severity, module, threat-intelligence, profiling, and coverage
options below, plus `--jobs <n>` (default: 4). JSON results include each directory in
`metadata.sourcePath`; SARIF findings use absolute file URIs to distinguish editor stores.
Text, JSON, and SARIF reports record the searched roots and the inventory scope. Discovery
does not identify the active profile or enumerate remote hosts. `--profile` reports scan
timings. It does not select a VS Code profile.
Missing default stores are skipped. An empty inventory, an unreadable store, or any failed
extension scan returns exit code `2`. Broken extension links and unreadable stores are retained
as errors while healthy targets continue scanning. Partial reports include both results and errors.

**Download an extension for offline analysis:**

```sh
vsix-audit download ms-python.python
vsix-audit download ms-python.python@2024.1.0 -o ./downloads
vsix-audit download openvsx:redhat/java
```

**Show extension metadata:**

```sh
vsix-audit info ./extension.vsix
vsix-audit info ./extension-folder
```

Displays: name, publisher, version, activation events, entry points, contributions, dependencies, file count, and size.

### Registry Prefixes

| Prefix         | Registry                       |
| -------------- | ------------------------------ |
| (none)         | VS Code Marketplace (default)  |
| `marketplace:` | VS Code Marketplace (explicit) |
| `openvsx:`     | Open VSX Registry              |
| `cursor:`      | Cursor Extension Marketplace   |

### Scan Options

| Option                             | Description                                                                      |
| ---------------------------------- | -------------------------------------------------------------------------------- |
| `-o, --output <format>`            | Output format: `text`, `json`, or `sarif` (default: `text`)                      |
| `-s, --severity <level>`           | Minimum severity to report: `low`, `medium`, `high`, `critical` (default: `low`) |
| `-m, --module <names>`             | Comma-separated detection modules to run                                         |
| `-r, --recursive`                  | Recursively scan all .vsix files in a directory                                  |
| `-j, --jobs <n>`                   | Number of parallel scans (default: 4, used with --recursive)                     |
| `--no-cache`                       | Bypass cache, download fresh                                                     |
| `--force`                          | Re-download even if cached                                                       |
| `--all-registries`                 | Scan from all registries (Marketplace + OpenVSX + Cursor)                        |
| `--threat-intel <mode>`            | Threat intelligence mode: `local` or `none` (default: `local`)                   |
| `--no-threat-intel`                | Disable threat-intelligence datasets while keeping generic detections            |
| `--observation-limit <kind=count>` | Override the per-file limit for one observation kind. Repeat for more kinds.     |
| `--strict`                         | Exit with an error if scan coverage is degraded                                  |
| `--require-yara`                   | Exit with an error if YARA scanning cannot run                                   |
| `--check-repository`               | Check declared GitHub source repositories over the network                       |

### Observation Limits

The scanner keeps the first N observations of each kind in each file, in the
order the extractor emits them. Some extractors visit patterns in groups.
Counts apply after grouping, so repeated occurrences of one domain on a text
line share one slot. Each file and kind has an independent limit.

On the next observation, the scanner adds one `limit-exceeded` record for that
file and kind. It also warns and marks the selected modules that rely on the
omitted evidence incomplete. Other kinds and files continue. For example, an
import limit can affect both dependency and telemetry checks. Detection can
miss evidence beyond the limit. Use `--strict` to exit with code 2 on overflow.

```bash
vsix-audit scan ./extension.vsix --output json \
  --observation-limit network-request=100 --observation-limit url-reference=500
```

```json
{
  "kind": "limit-exceeded",
  "observationKind": "network-request",
  "limit": 100,
  "location": { "file": "main.js" }
}
```

Use positive integer counts. The per-file default for `process-execution` is
256 observations. The other [defaults](src/scanner/observation-limits.ts)
are ten times the largest per-file count for each kind in a sample of ten
popular Open VSX extensions, with additional packages for kinds absent from
that sample. `extractFeatures` and `scanExtension` accept overrides such as
`{ observationLimits: { "network-request": 100 } }`. Raise the limit and
extract again to recover omitted rows. Replaying saved features preserves
the markers. The limits count observations, so they do not bound the size
of individual rows, other saved detector inputs or the full package.

### Repository Checks

```bash
vsix-audit scan publisher.extension-name --check-repository
vsix-audit scan ./extension.vsix --module repository
```

Repository checks read the root `package.json` repository field and the VSIX metadata
properties `Microsoft.VisualStudio.Services.Links.Source` and
`Microsoft.VisualStudio.Services.Links.GitHub`. They support GitHub web links, Git URLs,
and npm's GitHub shorthand. Extraction records normalized GitHub URLs and warnings for
unsupported or malformed declarations. Only a successful extraction with no declared
links can produce a missing-repository finding.

Replaying saved features requires explicit repository selection to contact GitHub.
Each new scan checks the current repository status. Default scans stay offline after
any requested extension download.

Missing links, inaccessible repositories or owners, and repositories with no commits
produce low-severity findings. A repository may be private, and source disclosure is
optional. These observations do not establish that an extension is malicious.

Timeouts, rate limits, malformed metadata, and unsupported hosts produce coverage warnings.
Use `--strict` to require a completed repository check. Set `GITHUB_TOKEN` to authenticate
GitHub API requests; its permissions determine which private repositories can be checked.
Requests have time and response-size limits, follow redirects within supported GitHub API
endpoints, and share bounded lookups within a batch. Rate-limited batches stop sending requests.

### Coverage Degradation

`vsix-audit` reports incomplete work in `metadata.coverage`, independently of the
minimum severity selected for findings. `completedModules` includes checks that
finished with zero matches. `incompleteModules` includes checks that ran but
could not finish, even if they retained partial observations. `skippedModules`
includes checks excluded by module selection or disabled settings.

The JSON `inventory` lists every module in scanner order. Each entry's `status`
replaces `enabled` and matches the corresponding coverage group (`completed`,
`incomplete` or `skipped`). Skipped entries omit file and rule counts.

Empty or invalid YARA rules, parser recovery errors, unreadable dependency metadata,
skipped input files, and missing entry points degrade coverage. `--require-yara`
returns exit code `2` when YARA coverage is incomplete.

Only selected checks load their datasets. Missing required data fails with an
error naming the file. `--no-threat-intel` skips package intelligence and IOC
lists while preserving generic wallet checks. Telemetry uses its own service
catalog and YARA uses its own rules when selected.

Directory scans include bundled dependencies and apply the archive entry-point and size
checks, including files inside `.git` directories. Symbolic links and special files inside
an extension are skipped with a coverage warning. The scanner reads extension contents without
executing them.

Known network indicators are checked regardless of filename or binary format. YARA retains
its script-oriented format filters and 10 MiB file limit. Native libraries, executables,
WebAssembly, and other recognized compiled formats produce coverage warnings because the
script analyzers cannot inspect their behavior. `--strict` fails on these limits even when
indicator checks find no threats. `--require-yara` also fails when YARA skips a compiled
format. Inspect these files with tools for their executable format.

SARIF retains coverage warnings as tool execution notifications and marks incomplete
invocations unsuccessful. YARA findings include up to 20 string excerpts and their byte
offsets in JSON and SARIF, plus the total match count. Text reports show the first five.
YARA output is streamed so repeated matches cannot exhaust an output buffer. The YARA process
has a 60-second deadline; timeouts produce a coverage failure while retaining completed records.
YARA text locations include one-based lines and UTF-16 columns. Binary evidence uses byte
offsets. Terminal reports escape controls in untrusted text; JSON and SARIF preserve the
original values through JSON escapes.

Generated and dependency paths receive the same detection checks. Unicode exceptions
use validated regex ranges, the pinned KaTeX occurrence, and local emoji or Arabic
joining context. Filenames cannot exempt directional controls.

Use `--strict` for production gating when an incomplete scan should fail closed. Use `--require-yara` when YARA coverage is mandatory in CI.

### Extension Cache

Downloaded extensions are cached for faster subsequent scans:

| Platform | Cache Location                                          |
| -------- | ------------------------------------------------------- |
| macOS    | `~/Library/Caches/vsix-audit/`                          |
| Linux    | `$XDG_CACHE_HOME/vsix-audit/` or `~/.cache/vsix-audit/` |

Extensions are organized by registry (`marketplace/`, `openvsx/`, `cursor/`).

Set `VSIX_AUDIT_CACHE_DIR` to override the cache location, which is useful for CI and sandboxed environments.

**Cache management commands:**

```sh
vsix-audit cache path              # Print cache directory
vsix-audit cache list [--json]     # List cached extensions
vsix-audit cache clear [pattern]   # Clear cache (optional glob pattern)
vsix-audit cache info <ext-id>     # Show cached versions
```

**Examples:**

```sh
# First scan downloads to cache
vsix-audit scan ms-python.python
# → Downloaded ~/.cache/vsix-audit/marketplace/ms-python.python-2024.1.0.vsix

# Second scan uses cache
vsix-audit scan ms-python.python
# → Using cached ~/.cache/vsix-audit/marketplace/ms-python.python-2024.1.0.vsix

# Force re-download
vsix-audit scan --force ms-python.python

# Bypass cache entirely
vsix-audit scan --no-cache ms-python.python

# Clear specific extensions
vsix-audit cache clear ms-python.*
```

`scan --no-cache` downloads to a temporary directory and removes it when the scan
finishes or fails. `download --no-cache` saves the VSIX to the current directory,
or to the directory selected with `--output`. Neither command reads or writes the
persistent cache in this mode. Use `scan --force` to download fresh and update the cache.
New downloads replace the destination after the transfer completes, so an interrupted
transfer preserves an existing file.

### Output Formats

**Text** (default) - Human-readable report for terminal output.

**JSON** - Machine-readable results for integration with other tools.

**SARIF** - Static Analysis Results Interchange Format for CI/CD integration.

### Exit Codes

| Code | Meaning           |
| ---- | ----------------- |
| 0    | No findings       |
| 1    | Findings detected |
| 2    | Error during scan |

In `--strict` mode, exit code `2` is also used for degraded scanner coverage. With `--require-yara`, exit code `2` is used when YARA scanning cannot run.

Batch scans return `2` if any target fails, even when other extensions scan successfully or
have findings. `--all-registries` uses the same JSON batch result and SARIF error reporting
as directory scans. Missing registry entries, download errors, and scan failures remain
visible alongside successful results.

## Threat Intelligence

The `zoo/` directory contains threat intelligence for detection:

| Directory         | Contents                                                                           |
| ----------------- | ---------------------------------------------------------------------------------- |
| `zoo/blocklist/`  | Known malicious extension IDs with campaign attribution                            |
| `zoo/iocs/`       | SHA256 hashes, C2 domains/IPs, crypto wallets, malicious npm packages and versions |
| `zoo/signatures/` | YARA rules for credential harvesting, RAT behavior, self-propagation               |
| `zoo/telemetry/`  | Known telemetry service domains (analytics, crash-reporting, APM)                  |

**IOCs sourced from:** GlassWorm, Evelyn, TigerJack, OctoRAT, WhiteCobra, Shiba, MUT-9332, FAMOUS CHOLLIMA, HardHatRAT, SnowShoNo, SleepyDuck, PokemonMiner, TheseVibesAreOff, SoliditySquatters, ReversingLabs-Dec2025

### Malware Samples (for development)

Malware samples are kept in [vsix-zoo](https://github.com/trailofbits/vsix-zoo).
The CI workflow pins the specimen revision and installs a checksum-verified YARA-X build.

```bash
# Clone the pinned sample revision used by CI
git clone https://github.com/trailofbits/vsix-zoo.git ../vsix-zoo
git -C ../vsix-zoo checkout 9216b078c2ec939a3ebb36dbd2c402d0f739b282

# Provision the benign corpus and run the required corpus tests (requires yr)
npm run corpus:download
VSIX_ZOO_PATH=../vsix-zoo/samples npm run test:corpus
```

### Benign False-Positive Corpus

Pinned benign extension metadata lives in `test-corpus/clean/manifest.json`. The VSIX files are downloaded locally and ignored by git.

```bash
# Download pinned clean corpus artifacts and verify SHA-256 hashes
npm run corpus:download

# Scan the local clean corpus
vsix-audit scan test-corpus/clean --recursive

# Generate a false-positive report
npm run corpus:report

# Fail on never-in-clean findings or unexpected coverage gaps
npm run corpus:check
```

## Development

```sh
git clone https://github.com/trailofbits/vsix-audit.git
cd vsix-audit
npm install
prek install   # pre-commit hooks
npm run check  # typecheck + type-aware lint + formatting + tests
npm run test:mutations  # verify behavior acceptance tests catch deliberate defects
```

Fast tests use deterministic fixtures without registry downloads. CLI tests compare
directory, VSIX, and installed scans, including an independently produced golden
archive. Corpus tests require every pinned artifact and analyzer; missing inputs
fail the run. The clean manifest records expected compiled-file coverage limits.

## License

AGPL-3.0

[vscode-extensions]: https://code.visualstudio.com/docs/configure/extensions/extension-marketplace
