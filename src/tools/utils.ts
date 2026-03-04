export function makeTextResult(text: string) {
  return { content: [{ type: 'text' as const, text }] };
}

export function makeErrorResult(err: unknown) {
  const message = err instanceof Error ? err.message : String(err);
  return { content: [{ type: 'text' as const, text: `ERROR: ${message}` }], isError: true };
}
