import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { z } from 'zod';
import { SafeError } from '../security/errors.js';
import type { Vault } from '../security/vault.js';

// Public registration from official app 153.0.0. This is not a client secret.
export const DL_OIDC = Object.freeze({
  issuer: 'https://digitalmanager.davidlloyd.co.uk/oauth2/default',
  authn: 'https://davidlloyd.okta.com/api/v1/authn',
  clientId: '0oa3n4dj2s9UuXIRt417',
  redirectUri: 'uk.co.davidlloyd.mobile-app:/login',
  scopes: 'openid profile offline_access',
  audience: 'api://default',
});
export const DL_TOKEN_KEY = 'david-lloyd-tokens';
export const dlTokensSchema = z.object({
  accessToken: z.string().min(1).max(20000), refreshToken: z.string().min(1).max(20000).optional(),
  expiresAt: z.number().int().positive(), obtainedAt: z.number().int().positive(),
}).strict();
export type DlTokens = z.infer<typeof dlTokensSchema>;
type Http = typeof fetch;

/** No automatic retries or redirects, including credential/token POSTs. Never surface response bodies. */
async function request(http: Http, url: string, init: RequestInit = {}) {
  try {
    return await http(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(20000) });
  } catch { throw new SafeError('DL_AUTH_NETWORK_FAILED'); }
}
async function json(response: Response): Promise<unknown> {
  try { return await response.json(); } catch { throw new SafeError('DL_AUTH_RESPONSE_INVALID'); }
}
function parsed<T>(schema: z.ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value);
  if (!result.success) throw new SafeError('DL_AUTH_RESPONSE_INVALID');
  return result.data;
}
const tokenResponse = z.object({
  token_type: z.literal('Bearer'), access_token: z.string().min(1).max(20000),
  refresh_token: z.string().min(1).max(20000).optional(), id_token: z.string().min(1).max(20000).optional(),
  expires_in: z.number().int().positive(),
});

async function signingKeys(http: Http) {
  const discovery = await request(http, `${DL_OIDC.issuer}/.well-known/openid-configuration`);
  if (discovery.status !== 200) throw new SafeError('DL_OIDC_DISCOVERY_FAILED');
  const metadata = parsed(z.object({ issuer: z.literal(DL_OIDC.issuer),
    jwks_uri: z.literal(`${DL_OIDC.issuer}/v1/keys`),
    authorization_endpoint: z.literal(`${DL_OIDC.issuer}/v1/authorize`),
    token_endpoint: z.literal(`${DL_OIDC.issuer}/v1/token`),
  }), await json(discovery));
  const response = await request(http, metadata.jwks_uri);
  if (response.status !== 200) throw new SafeError('DL_OIDC_KEYS_FAILED');
  return parsed(z.object({ keys: z.array(z.object({
    kid: z.string(), kty: z.literal('RSA'), alg: z.literal('RS256'), use: z.literal('sig'),
    n: z.string(), e: z.string(),
  })).max(20) }), await json(response)).keys;
}
type SigningKeys = Awaited<ReturnType<typeof signingKeys>>;
export function validateDlJwt(token: string, keys: SigningKeys, kind: 'access' | 'id', now: number, nonce?: string) {
  try {
    const parts = token.split('.');
    if (parts.length !== 3 || parts.some(p => !/^[a-zA-Z0-9_-]+$/.test(p))) throw new Error();
    const header = parsed(z.object({ alg: z.literal('RS256'), kid: z.string() }),
      JSON.parse(Buffer.from(parts[0]!, 'base64url').toString()));
    const key = keys.find(k => k.kid === header.kid);
    if (!key || !verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`),
      createPublicKey({ key, format: 'jwk' }), Buffer.from(parts[2]!, 'base64url'))) throw new Error();
    const claims = parsed(z.object({ iss: z.literal(DL_OIDC.issuer), aud: z.string(),
      exp: z.number().int(), iat: z.number().int(), sub: z.string().min(1),
      cid: z.string().optional(), nonce: z.string().optional(), scp: z.array(z.string()).optional(),
    }), JSON.parse(Buffer.from(parts[1]!, 'base64url').toString()));
    if (claims.exp * 1000 <= now || claims.iat * 1000 > now + 60000 ||
      claims.aud !== (kind === 'access' ? DL_OIDC.audience : DL_OIDC.clientId)) throw new Error();
    if (kind === 'access' && (claims.cid !== DL_OIDC.clientId || !claims.scp?.includes('openid'))) throw new Error();
    if (kind === 'id' && (!nonce || claims.nonce !== nonce)) throw new Error();
    return { expiresAt: claims.exp * 1000 };
  } catch { throw new SafeError('DL_TOKEN_VALIDATION_FAILED'); }
}

export async function loginDavidLloyd(credentials: { username: string; password: string }, vault: Vault,
  http: Http = fetch, now = Date.now(), verify?: (tokens: DlTokens) => Promise<void>): Promise<{ stored: true; refreshAvailable: boolean; expiresAt: string }> {
  if (!credentials.username.trim() || !credentials.password || credentials.username.length > 320 ||
    credentials.password.length > 4096) throw new SafeError('DL_CREDENTIALS_INVALID');
  const primary = await request(http, DL_OIDC.authn, { method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(credentials),
  });
  if (primary.status !== 200) throw new SafeError(`DL_PRIMARY_AUTH_HTTP_${primary.status}`);
  const transaction = parsed(z.object({ status: z.string(), sessionToken: z.string().optional() }), await json(primary));
  if (transaction.status !== 'SUCCESS' || !transaction.sessionToken) {
    if (transaction.status.startsWith('MFA_')) throw new SafeError('DL_MFA_REQUIRED');
    throw new SafeError('DL_AUTH_INTERACTION_REQUIRED');
  }
  const verifier = randomBytes(32).toString('base64url');
  const state = randomBytes(32).toString('base64url');
  const nonce = randomBytes(32).toString('base64url');
  const query = new URLSearchParams({ client_id: DL_OIDC.clientId, redirect_uri: DL_OIDC.redirectUri,
    response_type: 'code', response_mode: 'query', scope: DL_OIDC.scopes, state, nonce,
    code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256',
    sessionToken: transaction.sessionToken, prompt: 'none',
  });
  const authorization = await request(http, `${DL_OIDC.issuer}/v1/authorize?${query}`);
  const location = authorization.headers.get('location');
  if (authorization.status !== 302 || !location) throw new SafeError('DL_AUTHORIZATION_INTERACTION_REQUIRED');
  let callback: URL;
  try { callback = new URL(location); } catch { throw new SafeError('DL_AUTH_CALLBACK_INVALID'); }
  // Process our own transaction's registered redirect in memory; no OS scheme takeover or app-session extraction.
  if (`${callback.protocol}${callback.pathname}` !== DL_OIDC.redirectUri || callback.host || callback.hash ||
    callback.searchParams.getAll('state').length !== 1 || callback.searchParams.get('state') !== state ||
    callback.searchParams.has('error') || callback.searchParams.getAll('code').length !== 1) {
    throw new SafeError('DL_AUTH_CALLBACK_INVALID');
  }
  const code = callback.searchParams.get('code');
  if (!code) throw new SafeError('DL_AUTH_CALLBACK_INVALID');
  const token = await request(http, `${DL_OIDC.issuer}/v1/token`, { method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: new URLSearchParams({ client_id: DL_OIDC.clientId, grant_type: 'authorization_code',
      redirect_uri: DL_OIDC.redirectUri, code_verifier: verifier, code, nonce }),
  });
  if (token.status !== 200) throw new SafeError(`DL_TOKEN_HTTP_${token.status}`);
  const result = parsed(tokenResponse, await json(token));
  if (!result.id_token) throw new SafeError('DL_ID_TOKEN_MISSING');
  const keys = await signingKeys(http);
  validateDlJwt(result.id_token, keys, 'id', now, nonce);
  const access = validateDlJwt(result.access_token, keys, 'access', now);
  const tokens: DlTokens = { accessToken: result.access_token, refreshToken: result.refresh_token,
    expiresAt: Math.min(access.expiresAt, now + result.expires_in * 1000), obtainedAt: now };
  await verify?.(tokens);
  await vault.set(DL_TOKEN_KEY, tokens);
  return { stored: true, refreshAvailable: !!tokens.refreshToken, expiresAt: new Date(tokens.expiresAt).toISOString() };
}

/** An explicitly supplied cloud variable encodes the phone in its name and the password in its value. */
export async function loginDavidLloydFromEnvironment(env: NodeJS.ProcessEnv, vault: Vault,
  verify: (tokens: DlTokens) => Promise<void>, http: Http = fetch, now = Date.now()) {
  const keys = Object.keys(env).filter(key => /^_[1-9]\d{6,14}$/.test(key));
  if (keys.length !== 1) throw new SafeError('DL_CLOUD_LOGIN_REQUIRES_ONE_PHONE_BINDING');
  const key = keys[0]!;
  const password = env[key];
  if (!password) throw new SafeError('DL_CLOUD_LOGIN_PASSWORD_MISSING');
  return loginDavidLloyd({ username: `+${key.slice(1)}`, password }, vault, http, now, verify);
}

export async function loadDavidLloydTokens(vault: Vault, http: Http = fetch, now = Date.now(), forceRefresh = false): Promise<DlTokens | undefined> {
  const stored = await vault.get(DL_TOKEN_KEY);
  if (stored === undefined) return undefined;
  const tokens = parsed(dlTokensSchema, stored);
  if (!forceRefresh && tokens.expiresAt > now + 60000) return tokens;
  if (!tokens.refreshToken) throw new SafeError('DL_REAUTHENTICATION_REQUIRED');
  const response = await request(http, `${DL_OIDC.issuer}/v1/token`, { method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: new URLSearchParams({ client_id: DL_OIDC.clientId, grant_type: 'refresh_token',
      refresh_token: tokens.refreshToken, scope: DL_OIDC.scopes }),
  });
  if (response.status !== 200) throw new SafeError(`DL_REFRESH_HTTP_${response.status}`);
  const result = parsed(tokenResponse, await json(response));
  const access = validateDlJwt(result.access_token, await signingKeys(http), 'access', now);
  const refreshed: DlTokens = { accessToken: result.access_token, refreshToken: result.refresh_token ?? tokens.refreshToken,
    expiresAt: Math.min(access.expiresAt, now + result.expires_in * 1000), obtainedAt: now };
  // Persist rotated refresh token before any API read. No retry after an ambiguous refresh result.
  await vault.set(DL_TOKEN_KEY, refreshed);
  return refreshed;
}

const run = promisify(execFile);
export async function promptDavidLloydCredentials() {
  if (process.platform !== 'darwin') throw new SafeError('DL_NATIVE_PROMPT_REQUIRES_MACOS');
  async function prompt(script: string) {
    try {
      const { stdout } = await run('/usr/bin/osascript', ['-e', script], { timeout: 600000, maxBuffer: 32768 });
      return stdout.replace(/\r?\n$/, '');
    } catch { throw new SafeError('DL_CREDENTIAL_PROMPT_CANCELLED'); }
  }
  // Fixed AppleScript only. Values return on private pipes, never arguments, shell, logs or screenshots.
  let username = await prompt('text returned of (display dialog "PAIOS David Lloyd API test: enter your membership mobile number, including +44. This goes only to David Lloyd Okta and is not saved." default answer "" with title "PAIOS secure sign-in" buttons {"Cancel", "Continue"} default button "Continue" with hidden answer)');
  username = username.replace(/[\s()-]/g, '');
  const password = await prompt('text returned of (display dialog "Enter your David Lloyd password for the authorised standalone API test. It is used in memory only. Tokens are saved in macOS Keychain." default answer "" with title "PAIOS secure sign-in" buttons {"Cancel", "Sign in"} default button "Sign in" with hidden answer)');
  return { username, password };
}
