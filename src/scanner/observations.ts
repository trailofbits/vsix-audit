import type { Node, Span } from "oxc-parser";
import { observedValue } from "#internal/scanner/observed-values.js";
import type { TakeObservation } from "#internal/scanner/observation-limits.js";
import type {
  Capability,
  SourceObservation,
  SourceObservationKind,
} from "#internal/scanner/types.js";
import type { SourceFile } from "#internal/scanner/source-file.js";
import { sliceSnippet } from "#internal/scanner/utils.js";

type Operation = { kind: SourceObservationKind; capability: Capability };
function apis(
  kind: SourceObservationKind,
  capability: Capability,
  bases: string[],
  methods: string[],
): Array<[string, Operation]> {
  return bases.flatMap((base) =>
    methods.map((method): [string, Operation] => [
      method === "" ? base : `${base}.${method}`,
      { kind, capability },
    ]),
  );
}

const FILE_MODULES = ["fs", "fs/promises", "fs.promises", "vscode.workspace.fs"];
const NETWORK_MODULES = ["http", "https", "net", "tls", "undici", "axios", "node-fetch"];
const OPERATIONS = new Map<string, Operation>([
  ...apis("network-request", "network", ["global"], ["fetch"]),
  ...apis("network-client", "network", ["global"], ["WebSocket", "EventSource", "XMLHttpRequest"]),
  ...apis("network-request", "network", NETWORK_MODULES, [
    "request",
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "fetch",
    "connect",
    "createConnection",
  ]),
  ...apis("network-request", "network", ["axios", "node-fetch"], [""]),
  ...apis("file-read", "fileAccess", FILE_MODULES, [
    "readFile",
    "readFileSync",
    "createReadStream",
    "readdir",
    "readdirSync",
    "readDirectory",
  ]),
  ...apis("file-write", "fileAccess", FILE_MODULES, [
    "writeFile",
    "writeFileSync",
    "appendFile",
    "appendFileSync",
    "createWriteStream",
    "unlink",
    "unlinkSync",
    "rm",
    "rmSync",
    "rename",
    "renameSync",
    "copyFile",
    "copyFileSync",
    "delete",
    "copy",
  ]),
  ...apis(
    "process-execution",
    "execution",
    ["child_process"],
    ["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"],
  ),
  ...apis("process-execution", "execution", ["vscode.window"], ["createTerminal"]),
  ...apis("process-execution", "execution", ["vscode.tasks"], ["executeTask"]),
  ...apis("code-execution", "execution", ["global"], ["eval", "Function"]),
  ...apis("code-execution", "execution", ["process"], ["binding", "_linkedBinding"]),
  ...apis("module-load", "execution", ["global"], ["require"]),
  ...apis(
    "credential-access",
    "credentials",
    ["keytar"],
    ["getPassword", "findPassword", "findCredentials", "setPassword", "deletePassword"],
  ),
  ...apis(
    "credential-access",
    "credentials",
    ["vscode.authentication"],
    ["getSession", "getAccounts"],
  ),
  ...apis("dynamic-call", "fileAccess", FILE_MODULES, ["*"]),
  ...apis("dynamic-call", "execution", ["child_process"], ["*"]),
  ...apis("dynamic-call", "network", NETWORK_MODULES, ["*"]),
]);

/** Collect source operations while visiting a single parsed file. */
export class ObservationCollector {
  readonly observations: SourceObservation[] = [];

  constructor(
    private readonly source: SourceFile,
    private readonly take?: TakeObservation,
  ) {}

  /** Record calls and imports with their original source spans; never evaluate fixture code. */
  visit(node: Node, api: string | null): void {
    if (node.type === "ImportDeclaration") {
      if (node.importKind !== "type") {
        this.add(node, "import", "import", { kind: "module-load", capability: "execution" }, [
          node.source,
        ]);
      }
      return;
    }
    if (node.type === "ImportExpression") {
      this.add(node, "import", "call", { kind: "module-load", capability: "execution" }, [
        node.source,
      ]);
      return;
    }
    if (node.type !== "CallExpression" && node.type !== "NewExpression") return;
    if (api === null) return;
    const operation = OPERATIONS.get(api);
    if (operation !== undefined) this.add(node, api, "call", operation, node.arguments);
  }

  private add(
    span: Span,
    api: string,
    evidence: SourceObservation["evidence"],
    operation: Operation,
    args: Node[],
  ): void {
    if (this.take && !this.take(operation.kind, this.source.filename)) return;
    const start = this.source.position(span.start);
    const end = this.source.position(span.end);
    this.observations.push({
      ...operation,
      api,
      evidence,
      arguments: args.map((arg) => observedValue(arg, this.source.content)),
      snippet: sliceSnippet(this.source.content, span.start, Math.min(span.end, span.start + 200)),
      location: {
        file: this.source.filename,
        line: start.line,
        column: start.column,
        endLine: end.line,
        endColumn: end.column,
        start: span.start,
        end: span.end,
      },
    });
  }
}
