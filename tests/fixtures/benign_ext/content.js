// Comments mentioning eval("x") and https://evil.example/payload must be ignored by AST analysis.
export function greet(name) {
  return `Hello, ${name}!`;
}
