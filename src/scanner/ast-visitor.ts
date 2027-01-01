import { Visitor, type Program, type VisitorObject } from "oxc-parser";

/**
 * oxc-parser 0.155 caches compiled callbacks. Reuse one visitor per traversal
 * so those callbacks never capture a particular file or its syntax tree.
 */
export function createTraversal<State extends object>(
  handlers: (current: () => State) => VisitorObject,
): (program: Program, state: State) => void {
  let visitor: Visitor | undefined;
  let active: State | undefined;
  function current(): State {
    if (active === undefined) throw new Error("No active AST traversal");
    return active;
  }

  return (program, state) => {
    visitor ??= new Visitor(handlers(current));
    // Oxc visits synchronously. Restore the caller even on a nested walk or exception.
    const previous = active;
    active = state;
    try {
      visitor.visit(program);
    } finally {
      active = previous;
    }
  };
}
