import type { Function as FunctionNode, Node } from "oxc-parser";
import { isProcessImport } from "#internal/scanner/utils.js";

function isExports(node: Node | undefined, name: string): boolean {
  return (
    node?.type === "MemberExpression" &&
    !node.computed &&
    node.object.type === "Identifier" &&
    node.object.name === name &&
    node.property.type === "Identifier" &&
    node.property.name === "exports"
  );
}

/**
 * Recognize the loader by its dispatch, even with minified identifiers.
 * return factories[id].call(m.exports, m, m.exports, load), m.exports
 */
export function webpackTable(node: FunctionNode): { name: string; site: Node } | undefined {
  const [id] = node.params;
  if (!node.id || node.params.length !== 1 || id?.type !== "Identifier") return;
  const last = node.body?.body.at(-1);
  if (last?.type !== "ReturnStatement" || last.argument?.type !== "SequenceExpression") return;
  const [dispatch, result] = last.argument.expressions;
  if (last.argument.expressions.length !== 2 || dispatch?.type !== "CallExpression") return;
  const { callee, arguments: args } = dispatch;
  if (
    callee.type !== "MemberExpression" ||
    callee.computed ||
    callee.property.type !== "Identifier" ||
    callee.property.name !== "call" ||
    args.length !== 4 ||
    args[1]?.type !== "Identifier" ||
    args[3]?.type !== "Identifier" ||
    args[3].name !== node.id.name ||
    !isExports(args[0], args[1].name) ||
    !isExports(args[2], args[1].name) ||
    !isExports(result, args[1].name)
  )
    return;
  const factory = callee.object;
  if (
    factory.type === "MemberExpression" &&
    factory.computed &&
    factory.property.type === "Identifier" &&
    factory.property.name === id.name &&
    factory.object.type === "Identifier"
  )
    return { name: factory.object.name, site: factory };
}

/** Only accept a single direct export of the built-in, optionally after "use strict". */
export function processExternal(factory: Node): Node | undefined {
  if (factory.type !== "FunctionExpression" && factory.type !== "ArrowFunctionExpression") return;
  const [module] = factory.params;
  if (module?.type !== "Identifier" || factory.body?.type !== "BlockStatement") return;
  const { body } = factory.body;
  const first = body[0];
  const strict = first?.type === "ExpressionStatement" && first.directive === "use strict";
  if (body.length !== (strict ? 2 : 1)) return;
  const statement = body.at(-1);
  if (statement?.type !== "ExpressionStatement") return;
  const assignment = statement.expression;
  if (
    assignment.type !== "AssignmentExpression" ||
    assignment.operator !== "=" ||
    !isExports(assignment.left, module.name)
  )
    return;
  const call = assignment.right;
  if (call.type !== "CallExpression" || call.arguments.length !== 1) return;
  const [arg] = call.arguments;
  if (arg?.type === "Literal" && typeof arg.value === "string" && isProcessImport(arg.value)) {
    return call.callee;
  }
}
