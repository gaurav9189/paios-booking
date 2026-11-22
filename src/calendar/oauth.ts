import { createServer } from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { CodeChallengeMethod, OAuth2Client, type Credentials } from 'google-auth-library';
import type { Vault } from '../security/vault.js';
import { SafeError } from '../security/errors.js';

export const SCOPES = [
  'https://www.googleapis.com/auth/calendar.calendarlist.readonly',
  'https://www.googleapis.com/auth/calendar.calendars',
  'https://www.googleapis.com/auth/calendar.acls',
  'https://www.googleapis.com/auth/calendar.events',
];
export type ClientConfig = { clientId: string; clientSecret: string };
export function validState(received: string, expected: string) {
  const a = Buffer.from(received); const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}
export async function authorize(vault: Vault, openBrowser?: (url: string) => Promise<void>, reconnect = false): Promise<OAuth2Client> {
  const config = await vault.get<ClientConfig>('google-client');
  if (!config?.clientId || !config.clientSecret) throw new SafeError('GOOGLE_CLIENT_MISSING: independent desktop OAuth client is required');
  const saved = await vault.get<Credentials>('google-tokens');
  const client = new OAuth2Client(config.clientId, config.clientSecret);
  let tokens = saved ?? {};
  let persist = Promise.resolve();
  let storageError = false;
  let mayPersist = !!saved?.refresh_token && !reconnect;
  client.on('tokens', fresh => {
    tokens = { ...tokens, ...fresh };
    if (!mayPersist) return; // Do not persist a new grant before all requested scopes are checked.
    const snapshot = { ...tokens };
    persist = persist.then(() => vault.set('google-tokens', snapshot)).catch(() => { storageError = true; });
  });
  if (saved?.refresh_token && !reconnect) {
    if (saved.scope && SCOPES.some(s => !saved.scope!.split(' ').includes(s))) throw new SafeError('GOOGLE_SCOPES_INCOMPLETE: reconnect with bootstrap');
    client.setCredentials(saved);
    try { await client.getAccessToken(); } catch { throw new SafeError('GOOGLE_REAUTH_REQUIRED: stored authorisation cannot be refreshed'); }
    await persist;
    if (storageError) throw new SafeError('KEYCHAIN_WRITE_FAILED');
    return client;
  }
  if (!openBrowser) throw new SafeError('GOOGLE_CONSENT_REQUIRED: run bootstrap with browser consent');
  const expected = randomBytes(32).toString('hex');
  const pkce = await client.generateCodeVerifierAsync();
  const server = createServer();
  let timer: NodeJS.Timeout | undefined;
  try {
    await new Promise<void>((resolve, reject) => {
      server.once('error', () => reject(new SafeError('OAUTH_LOOPBACK_UNAVAILABLE')));
      server.listen(0, '127.0.0.1', resolve);
    });
    const address = server.address();
    if (!address || typeof address === 'string') throw new SafeError('OAUTH_LOOPBACK_UNAVAILABLE');
    const redirect = `http://127.0.0.1:${address.port}/oauth/callback`;
    const callback = new Promise<string>((resolve, reject) => {
      // Allow time for Google's testing notice, granular permissions and one-time user consent.
      timer = setTimeout(() => reject(new SafeError('GOOGLE_CONSENT_TIMEOUT')), 15 * 60_000);
      server.on('request', (req, res) => {
        res.setHeader('Cache-Control', 'no-store'); res.setHeader('Content-Type', 'text/plain');
        const url = new URL(req.url ?? '/', redirect);
        if (req.method !== 'GET' || url.pathname !== '/oauth/callback' || !validState(url.searchParams.get('state') ?? '', expected)) {
          res.writeHead(400).end('Invalid callback'); return;
        }
        if (url.searchParams.has('error')) { res.end('Consent was not granted.'); reject(new SafeError('GOOGLE_CONSENT_DENIED')); return; }
        const code = url.searchParams.get('code');
        if (!code) { res.writeHead(400).end('Missing code'); return; }
        res.end('PAIOS received consent. Calendar verification continues locally. You may close this tab.');
        resolve(code);
      });
    });
    // Attach a handler immediately so browser-launch failure cannot leave an unhandled timer rejection.
    void callback.catch(() => undefined);
    const authUrl = client.generateAuthUrl({
      redirect_uri: redirect, scope: SCOPES, access_type: 'offline', prompt: 'consent',
      state: expected, code_challenge: pkce.codeChallenge, code_challenge_method: CodeChallengeMethod.S256,
    });
    await openBrowser(authUrl);
    const code = await callback;
    const reply = await client.getToken({ code, codeVerifier: pkce.codeVerifier, redirect_uri: redirect });
    if (!reply.tokens.refresh_token) throw new SafeError('GOOGLE_OFFLINE_CONSENT_REQUIRED');
    if (reply.tokens.scope && SCOPES.some(s => !reply.tokens.scope!.split(' ').includes(s))) throw new SafeError('GOOGLE_SCOPES_INCOMPLETE');
    mayPersist = true;
    client.setCredentials(reply.tokens);
    await persist;
    if (storageError) throw new SafeError('KEYCHAIN_WRITE_FAILED');
    await vault.set('google-tokens', reply.tokens);
    return client;
  } finally { if (timer) clearTimeout(timer); server.close(); }
}
