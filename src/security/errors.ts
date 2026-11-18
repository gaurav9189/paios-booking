export class SafeError extends Error { constructor(readonly code: string) { super(code); } }
export function httpStatus(e: unknown): number | undefined {
  const x = e as { code?: unknown; response?: { status?: number } } | null;
  return x?.response?.status ?? (typeof x?.code === 'number' ? x.code : undefined);
}
export function safeMessage(e: unknown): string {
  if (e instanceof SafeError) return e.code;
  if (e instanceof Error && /^[A-Z][A-Z0-9_]+(?:: [a-zA-Z0-9 .;,'/()=<>-]+)?$/.test(e.message)) return e.message;
  const status = httpStatus(e);
  return status ? `EXTERNAL_API_ERROR_${status}: operation not verified` : 'OPERATION_FAILED: no success claimed; inspect local status or reconnect';
}
