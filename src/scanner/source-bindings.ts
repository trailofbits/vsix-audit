import { createTraversal } from "#internal/scanner/ast-visitor.js";
import { processExternal, webpackTable } from "#internal/scanner/webpack.js";
import type {
  BindingPattern,
  Function as FunctionNode,
  ArrowFunctionExpression,
  Node,
  Program,
  ParamPattern,
  VariableDeclaration,
} from "oxc-parser";

interface Binding {
  scope: Scope;
  source: string | Node | null;
  suffix: string;
  reassigned: boolean;
  processIds?: ReadonlySet<number>;
}

interface Scope {
  parent: Scope | null;
  functionScope: boolean;
  bindings: Map<string, Binding>;
}

const GLOBALS = new Set([
  "fetch",
  "eval",
  "Function",
  "require",
  "WebSocket",
  "EventSource",
  "XMLHttpRequest",
]);
const GLOBAL_OBJECTS = new Set(["globalThis", "window", "global", "self"]);

/** Return a statically named property, preserving computed names as unresolved. */
export function propertyName(node: Node, computed: boolean): string | null {
  if (!computed && node.type === "Identifier") return node.name;
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  return null;
}

/** Resolve lexical imports and aliases without assuming the identities of local methods. */
export class SourceBindings {
  /** The AST check reports a partial index as incomplete analysis, preserving earlier evidence. */
  failure: Error | undefined;
  private readonly scopes = new WeakMap<Node, Scope>();
  private readonly root: Scope = { parent: null, functionScope: true, bindings: new Map() };
  private current = this.root;
  private readonly overwritten = new Set<string>();
  private readonly loaders: Array<{ name: string; site: Node; loader: Binding }> = [];

  constructor(program: Program) {
    const writes: Array<{ node: Node; scope: Scope }> = [];
    try {
      SourceBindings.visit(program, { bindings: this, writes });
    } catch (error) {
      this.failure = error instanceof Error ? error : new Error(String(error));
    }
    for (const { node, scope } of writes) this.invalidate(node, scope);
    for (const { name, site, loader } of this.loaders) {
      const scope = this.scopes.get(site);
      if (!scope) continue;
      const binding = this.lookup(name, scope);
      if (binding && !binding.reassigned && !loader.reassigned) this.linkFactories(binding, loader);
    }
  }

  private static readonly visit = createTraversal<{
    bindings: SourceBindings;
    writes: Array<{ node: Node; scope: Scope }>;
  }>((active) => {
    const enter = (): void => {
      active().bindings.push(false);
    };
    const leave = (): void => {
      const { bindings } = active();
      bindings.current = bindings.current.parent ?? bindings.root;
    };
    const remember = (node: Node): void => {
      const { bindings } = active();
      bindings.scopes.set(node, bindings.current);
    };
    return {
      BlockStatement: enter,
      "BlockStatement:exit": leave,
      ForStatement: enter,
      "ForStatement:exit": leave,
      ForInStatement: enter,
      "ForInStatement:exit": leave,
      ForOfStatement: enter,
      "ForOfStatement:exit": leave,
      SwitchStatement: enter,
      "SwitchStatement:exit": leave,
      CatchClause: (node): void => {
        enter();
        const { bindings } = active();
        if (node.param !== null) bindings.declarePattern(node.param, null, bindings.current);
      },
      "CatchClause:exit": leave,
      FunctionDeclaration: (node): void => {
        const { bindings } = active();
        if (node.id !== null) bindings.declare(node.id.name, null, bindings.current);
        bindings.enterFunction(node);
      },
      "FunctionDeclaration:exit": leave,
      FunctionExpression: (node): void => {
        active().bindings.enterFunction(node);
      },
      "FunctionExpression:exit": leave,
      ArrowFunctionExpression: (node): void => {
        active().bindings.enterFunction(node);
      },
      "ArrowFunctionExpression:exit": leave,
      ClassDeclaration: (node): void => {
        const { bindings } = active();
        if (node.id !== null) bindings.declare(node.id.name, null, bindings.current);
        enter();
      },
      "ClassDeclaration:exit": leave,
      ClassExpression: (node): void => {
        enter();
        const { bindings } = active();
        if (node.id !== null) bindings.declare(node.id.name, null, bindings.current);
      },
      "ClassExpression:exit": leave,
      ImportDeclaration: (node): void => {
        const { bindings } = active();
        for (const specifier of node.specifiers) {
          const suffix =
            specifier.type === "ImportSpecifier"
              ? `.${propertyName(specifier.imported, false) ?? "*"}`
              : "";
          const typeOnly =
            node.importKind === "type" ||
            (specifier.type === "ImportSpecifier" && specifier.importKind === "type");
          const source = typeOnly ? null : node.source.value.replace(/^node:/, "");
          bindings.declare(specifier.local.name, source, bindings.current, suffix);
        }
      },
      VariableDeclaration: (node): void => {
        active().bindings.declareVariables(node);
      },
      CallExpression: (node): void => {
        remember(node.callee);
      },
      NewExpression: (node): void => {
        remember(node.callee);
      },
      MemberExpression: remember,
      ImportExpression: remember,
      AssignmentExpression: (node): void => {
        const { bindings, writes } = active();
        writes.push({ node: node.left, scope: bindings.current });
      },
      UpdateExpression: (node): void => {
        const { bindings, writes } = active();
        writes.push({ node: node.argument, scope: bindings.current });
      },
    };
  });

  private push(functionScope: boolean): void {
    this.current = { parent: this.current, functionScope, bindings: new Map() };
  }

  private enterFunction(node: FunctionNode | ArrowFunctionExpression): void {
    const outer = this.current;
    this.push(true);
    if (node.id !== null) {
      this.declare(node.id.name, null, this.current);
      const table = webpackTable(node);
      const loader = (node.type === "FunctionDeclaration" ? outer : this.current).bindings.get(
        node.id.name,
      );
      if (table && loader) this.loaders.push({ ...table, loader });
    }
    for (const param of node.params) this.declareParameter(param);
    if (node.params.length === 3) this.scopes.set(node, this.current);
  }

  /** Link numeric IDs only to the actual loader and the factory parameters it supplies. */
  private linkFactories(table: Binding, loader: Binding): void {
    const { source } = table;
    if (source === null || typeof source === "string" || source.type !== "ObjectExpression") return;
    const ids = new Set<number>();
    const parameters: Binding[] = [];
    for (const entry of source.properties) {
      if (
        entry.type !== "Property" ||
        entry.computed ||
        entry.key.type !== "Literal" ||
        typeof entry.key.value !== "number"
      )
        return;
      const factory = entry.value;
      const callee = processExternal(factory);
      if (callee && this.resolve(callee) === "global.require") ids.add(entry.key.value);
      else ids.delete(entry.key.value);
      if (factory.type !== "FunctionExpression" && factory.type !== "ArrowFunctionExpression")
        continue;
      const param = factory.params[2];
      if (param?.type !== "Identifier") continue;
      const binding = this.scopes.get(factory)?.bindings.get(param.name);
      if (binding) parameters.push(binding);
    }
    if (!ids.size) return;
    loader.processIds = ids;
    for (const parameter of parameters) parameter.processIds = ids;
  }

  private declareParameter(param: ParamPattern): void {
    if (param.type === "TSParameterProperty") {
      this.declarePattern(param.parameter, null, this.current);
    } else if (param.type === "RestElement") {
      this.declarePattern(param.argument, null, this.current);
    } else {
      this.declarePattern(param, null, this.current);
    }
  }

  private declareVariables(node: VariableDeclaration): void {
    let scope = this.current;
    if (node.kind === "var") {
      while (!scope.functionScope && scope.parent !== null) scope = scope.parent;
    }
    for (const declaration of node.declarations) {
      this.declarePattern(declaration.id, declaration.init, scope);
    }
  }

  private declare(name: string, source: string | Node | null, scope: Scope, suffix = ""): void {
    scope.bindings.set(name, { scope: this.current, source, suffix, reassigned: false });
  }

  private declarePattern(pattern: BindingPattern, source: Node | null, scope: Scope): void {
    if (pattern.type === "Identifier") {
      this.declare(pattern.name, source, scope);
    } else if (pattern.type === "AssignmentPattern") {
      this.declarePattern(pattern.left, null, scope);
    } else if (pattern.type === "ObjectPattern") {
      this.declareObject(pattern, source, scope);
    } else {
      for (const element of pattern.elements) {
        if (element === null) continue;
        this.declarePattern(
          element.type === "RestElement" ? element.argument : element,
          null,
          scope,
        );
      }
    }
  }

  private declareObject(
    pattern: Extract<BindingPattern, { type: "ObjectPattern" }>,
    source: Node | null,
    scope: Scope,
  ): void {
    for (const property of pattern.properties) {
      if (property.type === "RestElement") {
        this.declarePattern(property.argument, null, scope);
      } else if (property.value.type === "Identifier") {
        const name = propertyName(property.key, property.computed);
        this.declare(property.value.name, name === null ? null : source, scope, `.${name ?? "*"}`);
      } else {
        this.declarePattern(property.value, null, scope);
      }
    }
  }

  private lookup(name: string, scope: Scope): Binding | undefined {
    let current: Scope | null = scope;
    while (current !== null) {
      const binding = current.bindings.get(name);
      if (binding !== undefined) return binding;
      current = current.parent;
    }
    return undefined;
  }

  private invalidate(node: Node, scope: Scope): void {
    if (node.type === "Identifier") {
      const binding = this.lookup(node.name, scope);
      if (binding !== undefined) binding.reassigned = true;
      else if (GLOBALS.has(node.name)) this.overwritten.add(`global.${node.name}`);
    }
    if (node.type === "MemberExpression") {
      const api = this.resolveAt(node, scope, new Set());
      if (api !== null) this.overwritten.add(api);
    }
    this.invalidatePattern(node, scope);
  }

  private invalidatePattern(node: Node, scope: Scope): void {
    if (node.type === "ObjectPattern") {
      for (const property of node.properties) {
        this.invalidate(
          property.type === "RestElement" ? property.argument : property.value,
          scope,
        );
      }
    } else if (node.type === "ArrayPattern") {
      for (const item of node.elements.filter((element) => element !== null)) {
        this.invalidate(item, scope);
      }
    } else if (node.type === "AssignmentPattern") {
      this.invalidate(node.left, scope);
    } else if (node.type === "RestElement") {
      this.invalidate(node.argument, scope);
    }
  }

  /** Resolve an expression at its lexical scope; null means its identity is unknown. */
  resolve(node: Node): string | null {
    const api = this.resolveAt(node, this.scopes.get(node) ?? this.root, new Set());
    if (api === null) return null;
    for (const path of this.overwritten) {
      if (api === path || api.startsWith(`${path}.`)) return null;
    }
    return api;
  }

  private resolveAt(node: Node, scope: Scope, seen: Set<Binding>): string | null {
    if (node.type === "Identifier") return this.resolveIdentifier(node.name, scope, seen);
    if (node.type === "MemberExpression") return this.resolveMember(node, scope, seen);
    if (node.type === "CallExpression") return this.resolveCall(node, scope, seen);
    // Transpilers use (0, mod.method)(...) to call without a receiver.
    if (node.type === "SequenceExpression" && node.expressions.length === 2) {
      const [prefix, target] = node.expressions;
      if (prefix?.type === "Literal" && prefix.value === 0 && target) {
        return this.resolveAt(target, scope, seen);
      }
    }
    if (
      node.type === "ParenthesizedExpression" ||
      node.type === "ChainExpression" ||
      node.type === "TSAsExpression" ||
      node.type === "TSNonNullExpression"
    ) {
      return this.resolveAt(node.expression, scope, seen);
    }
    return null;
  }

  private resolveMember(
    node: Extract<Node, { type: "MemberExpression" }>,
    scope: Scope,
    seen: Set<Binding>,
  ): string | null {
    const base = this.resolveAt(node.object, scope, seen);
    const property = propertyName(node.property, node.computed) ?? "*";
    if (base === "global" && property === "process") return "process";
    return base === null ? null : `${base}.${property}`;
  }

  private resolveCall(
    node: Extract<Node, { type: "CallExpression" }>,
    scope: Scope,
    seen: Set<Binding>,
  ): string | null {
    const source = node.arguments[0];
    if (
      node.callee.type === "Identifier" &&
      node.arguments.length === 1 &&
      source?.type === "Literal" &&
      typeof source.value === "number"
    ) {
      const loader = this.lookup(node.callee.name, scope);
      if (loader?.processIds?.has(source.value) === true && !loader.reassigned)
        return "child_process";
    }
    const callee = this.resolveAt(node.callee, scope, seen);
    // The returned function is a launch site only when it is itself called.
    if (callee === "util.promisify" && source && node.arguments.length === 1) {
      if (this.overwritten.has("util.promisify")) return null;
      const api = this.resolveAt(source, scope, seen);
      return api === "child_process.exec" || api === "child_process.execFile" ? api : null;
    }
    if (callee !== "global.require") return null;
    return source?.type === "Literal" && typeof source.value === "string"
      ? source.value.replace(/^node:/, "")
      : null;
  }

  private resolveIdentifier(name: string, scope: Scope, seen: Set<Binding>): string | null {
    const binding = this.lookup(name, scope);
    if (binding === undefined) return this.globalApi(name);
    if (binding.reassigned || seen.has(binding) || seen.size >= 32) return null;
    seen.add(binding);
    const source = binding.source;
    if (source === null) return null;
    if (typeof source === "string") return source + binding.suffix;
    const base = this.resolveAt(source, binding.scope, seen);
    return base === null ? null : base + binding.suffix;
  }

  private globalApi(name: string): string | null {
    if (GLOBAL_OBJECTS.has(name)) return "global";
    if (GLOBALS.has(name)) return `global.${name}`;
    return name === "process" ? "process" : null;
  }
}
