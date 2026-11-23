import { createHash, createHmac, generateKeyPairSync, randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { z } from 'zod';
import type { Vault } from '../security/vault.js';
import { SafeError } from '../security/errors.js';
import type { State } from '../state.js';
import { DL_API } from './david-lloyd-api.js';

const credentialsSchema = z.object({ clientId: z.string().uuid(), publicKey: z.string().min(12),
  secretKeyBase64: z.string().min(1), expiresAt: z.number().finite().positive(), sessionId: z.string().uuid().optional(),
  issuedAt: z.number().finite().positive().optional() });
export type SigningCredentials = z.infer<typeof credentialsSchema>;

/** Only the key issued to this independent client; never Android-owned credentials. */
export async function loadSigningCredentials(vault: Vault) {
  const result = credentialsSchema.safeParse(await vault.get('david-lloyd-own-signing-key'));
  if (!result.success) throw new SafeError('DL_OWN_SIGNING_KEY_REQUIRED');
  return result.data;
}

/** Refresh short-lived own credentials before a transaction; never repeat unknown issuance. */
export async function ensureSigningCredentials(vault: Vault, state: State, http: typeof fetch = fetch, now = Date.now()) {
  if (state.get<{ phase: string }>('own-signing-key-provisioning-v2')?.phase === 'unknown') {
    throw new SafeError('DL_SIGNING_PROVISION_RECONCILIATION_REQUIRED');
  }
  const old = credentialsSchema.safeParse(await vault.get('david-lloyd-own-signing-key'));
  if (old.success && old.data.sessionId && old.data.issuedAt && old.data.issuedAt > now - 300000 &&
    old.data.expiresAt > now + 300000) return old.data;
  return provisionOwnSigningCredentials(vault, state, http);
}

/** Match native endpoint auth: key provisioning has no member-token annotation. */
export async function provisionOwnSigningCredentials(vault: Vault, state: State, http: typeof fetch = fetch) {
  return state.locked('own-signing-key-provisioning', async () => {
    const prior = state.get<{ phase: string }>('own-signing-key-provisioning-v2');
    if (prior?.phase === 'unknown') throw new SafeError('DL_SIGNING_PROVISION_RECONCILIATION_REQUIRED');
    const old = credentialsSchema.safeParse(await vault.get('david-lloyd-own-signing-key'));
    const clientId = old.success ? old.data.clientId : randomUUID();
    const sessionId = old.success ? old.data.sessionId ?? randomUUID() : randomUUID();
    const issuedAt = Date.now();
    const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const publicKey = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const privateKey = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    await vault.set('david-lloyd-own-signing-pending', { clientId, sessionId, privateKey, publicKey });
    state.set('own-signing-key-provisioning-v2', { phase: 'unknown', at: new Date().toISOString() });
    let response: Response;
    try {
      response = await http(`${DL_API}/hmac/key`, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(20000),
        headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'X-Device-ID': clientId,
          'X-Session-Id': sessionId, 'X-Request-Id': randomUUID() }, body: JSON.stringify({ publicKey }) });
    } catch { throw new SafeError('DL_SIGNING_PROVISION_UNKNOWN'); }
    if (!response.ok) {
      state.set('own-signing-key-provisioning-v2', { phase: 'declined', status: response.status });
      await vault.delete('david-lloyd-own-signing-pending');
      throw new SafeError(`DL_SIGNING_PROVISION_HTTP_${response.status}`);
    }
    let raw: unknown;
    try { raw = await response.json(); } catch { throw new SafeError('DL_SIGNING_PROVISION_RESPONSE_INVALID'); }
    const result = z.object({ key: z.string().min(1), expirationTimestamp: z.union([z.number(), z.string()]) }).safeParse(raw);
    if (!result.success) throw new SafeError('DL_SIGNING_PROVISION_RESPONSE_INVALID');
    await vault.set('david-lloyd-own-signing-pending', { clientId, sessionId, privateKey, publicKey,
      encryptedServerKey: result.data.key, expirationTimestamp: result.data.expirationTimestamp });
    const n = Number(result.data.expirationTimestamp);
    const expiresAt = Number.isFinite(n) ? n * (n > 1e12 ? 1 : 1000) : Date.parse(String(result.data.expirationTimestamp));
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now() + 30000) throw new SafeError('DL_SIGNING_PROVISION_EXPIRY_INVALID');
    const secret = await unwrapOwnSigningKey(privateKey, result.data.key);
    try {
      const credentials: SigningCredentials = { clientId, sessionId, publicKey, secretKeyBase64: secret.toString('base64'), expiresAt, issuedAt };
      await vault.set('david-lloyd-own-signing-key', credentials);
      await vault.delete('david-lloyd-own-signing-pending');
      state.set('own-signing-key-provisioning-v2', { phase: 'issued', status: response.status,
        at: new Date().toISOString(), expiresAt: new Date(expiresAt).toISOString(), memberTokenSent: false,
        appCheckSent: false, ownClientIdentity: true, ownRsaKeyPair: true, sessionMetadataSent: true });
      return credentials;
    } finally { secret.fill(0); }
  });
}

/** Normal authenticated new-client registration, followed by the native non-mutating identity check. */
export async function registerOwnClient(credentials: SigningCredentials, accessToken: string, state: State,
  http: typeof fetch = fetch, options: { recoverDeviceMismatch?: boolean; identityOnly?: boolean } = {}) {
  if (!accessToken || /[\r\n]/.test(accessToken)) throw new SafeError('DL_TOKEN_INVALID');
  return state.locked('own-client-registration', async () => {
    const recordKey = 'david-lloyd-own-client-registration';
    const prior = state.get<{ phase: string; codes?: string[] }>(recordKey);
    if (prior?.phase === 'unknown') throw new SafeError('DL_CLIENT_REGISTRATION_RECONCILIATION_REQUIRED');
    // A diagnostic check must never become a new login, even when recovery was also requested.
    if (options.identityOnly && prior?.phase !== 'registered') throw new SafeError('DL_CLIENT_IDENTITY_CHECK_REQUIRES_REGISTERED_CLIENT');
    if (prior?.phase === 'declined') {
      if (options.recoverDeviceMismatch !== true || !prior.codes?.includes('device_mismatch')) throw new SafeError('DL_CLIENT_REGISTRATION_REAUTHORISATION_REQUIRED');
      const historyKey = `${recordKey}-history`;
      state.set(historyKey, [...(state.get<unknown[]>(historyKey) ?? []), { previous: prior, explicitlyReauthorisedAt: new Date().toISOString() }]);
    }
    const calls: { isNewLogin: boolean; status: number | 'unknown' }[] = [];
    for (const isNewLogin of prior?.phase === 'registered' ? [false] : [true, false]) {
      const body = JSON.stringify({ isNewLogin });
      const headers = signingHeaders(credentials, 'POST', '/register-device', body);
      if (isNewLogin) state.set(recordKey, { phase: 'unknown', at: new Date().toISOString() });
      let response: Response;
      try {
        response = await http(`${DL_API}/register-device`, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(20000),
          headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'X-Auth-Token': accessToken, ...headers }, body });
      } catch { calls.push({ isNewLogin, status: 'unknown' }); throw new SafeError('DL_CLIENT_REGISTRATION_UNKNOWN'); }
      calls.push({ isNewLogin, status: response.status });
      if (!response.ok) {
        let codes: string[] = [];
        try { const raw = await response.json() as { errors?: { code?: string }[] }; codes = raw.errors?.flatMap(e =>
          typeof e.code === 'string' && /^[a-zA-Z0-9_-]{1,90}$/.test(e.code) ? [e.code] : []) ?? []; } catch {}
        state.set(recordKey, { phase: 'declined', at: new Date().toISOString(), calls, codes });
        throw new SafeError(`DL_CLIENT_REGISTRATION_HTTP_${response.status}`);
      }
      await response.body?.cancel();
      if (isNewLogin) state.set(recordKey, { phase: 'registered', at: new Date().toISOString(), calls });
    }
    const evidence = { phase: 'registered', at: new Date().toISOString(), ownClientIdentity: true,
      existingAppDeviceIdCopied: false, nativeIdentityCheckPassed: true, calls };
    state.set(recordKey, evidence); return evidence;
  });
}

export function signingHeaders(credentials: SigningCredentials, method: string, path: string,
  body = '', now = Date.now()): Record<string, string> {
  if (!credentialsSchema.safeParse(credentials).success) throw new SafeError('DL_SIGNING_CREDENTIALS_INVALID');
  if (now + 30000 >= credentials.expiresAt) throw new SafeError('DL_SIGNING_KEY_EXPIRED');
  // Refresh near transaction start; advertised server expiries varied during the live investigation.
  if (credentials.issuedAt && now - credentials.issuedAt >= 600000) throw new SafeError('DL_SIGNING_KEY_STALE');
  if (!/^(GET|POST|PUT)$/.test(method) || !path.startsWith('/') || path.startsWith('//') || /[\r\n#]/.test(path)) {
    throw new SafeError('DL_SIGNING_INPUT_INVALID');
  }
  const timestamp = String(Math.floor(now / 1000));
  const fields = [method, path, 'application/json'];
  if (body.length) fields.push(createHash('md5').update(body, 'utf8').digest('hex'));
  fields.push(credentials.clientId, timestamp);
  const secret = Buffer.from(credentials.secretKeyBase64, 'base64');
  if (!secret.length || secret.toString('base64') !== credentials.secretKeyBase64) throw new SafeError('DL_SIGNING_KEY_INVALID');
  try {
    const signature = createHmac('sha256', secret).update(fields.join('\n'), 'utf8').digest('base64');
    // Native protocol uses the FIRST 12 characters of SPKI DER base64 as its key identifier.
    return { 'X-Device-Id': credentials.clientId, 'X-Timestamp': timestamp,
      ...(credentials.sessionId ? { 'X-Session-Id': credentials.sessionId, 'X-Request-Id': randomUUID() } : {}),
      'X-Signature': `v1 ${credentials.publicKey.slice(0, 12)}:${signature}` };
  } finally { secret.fill(0); }
}

/** Android OAEP uses SHA-256 with MGF1 SHA-1; Node's default OAEP MGF differs. Keys stay on pipes. */
export async function unwrapOwnSigningKey(privateKeyPem: string, encryptedKeyBase64: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    // Node uses a socket for fd 3 on Linux. Bash process substitution gives OpenSSL a pipe it can reopen.
    const child = spawn('bash', [
      '-c', 'exec openssl pkeyutl -decrypt -inkey <(cat <&3) "$@"', 'openssl',
      '-pkeyopt', 'rsa_padding_mode:oaep', '-pkeyopt', 'rsa_oaep_md:sha256', '-pkeyopt', 'rsa_mgf1_md:sha1'],
    { stdio: ['pipe', 'pipe', 'ignore', 'pipe'] });
    const chunks: Buffer[] = [];
    child.stdout!.on('data', (chunk: Buffer) => chunks.push(chunk));
    child.on('error', () => reject(new SafeError('DL_OWN_KEY_UNWRAP_FAILED')));
    child.on('close', code => {
      const result = Buffer.concat(chunks); chunks.forEach(c => c.fill(0));
      if (code !== 0 || !result.length) { result.fill(0); reject(new SafeError('DL_OWN_KEY_UNWRAP_FAILED')); }
      else resolve(result);
    });
    child.stdin!.on('error', () => {});
    const keyPipe = child.stdio[3] as import('node:stream').Writable;
    keyPipe.on('error', () => {}); keyPipe.end(privateKeyPem);
    child.stdin!.end(Buffer.from(encryptedKeyBase64, 'base64'));
  });
}
