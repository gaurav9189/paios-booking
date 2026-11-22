import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { DavidLloydReadApi, DL_API, pilotCandidates } from '../../src/investigation/david-lloyd-api.js';
import { DL_OIDC, DL_TOKEN_KEY, loadDavidLloydTokens, loginDavidLloyd, loginDavidLloydFromEnvironment, validateDlJwt } from '../../src/investigation/david-lloyd-auth.js';
import type { Vault } from '../../src/security/vault.js';

const now = Date.parse('2026-11-13T12:00:00Z');
const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
const key = { ...pair.publicKey.export({ format: 'jwk' }), kid: 'fixture-key', alg: 'RS256', use: 'sig' } as
  { kid: string; alg: 'RS256'; use: 'sig'; kty: 'RSA'; n: string; e: string };
function jwt(claims: Record<string, unknown>, header: Record<string, unknown> = {}) {
  const h = Buffer.from(JSON.stringify({ kid: key.kid, alg: 'RS256', ...header })).toString('base64url');
  const p = Buffer.from(JSON.stringify({ iss: DL_OIDC.issuer, sub: 'fixture-private-subject',
    iat: now / 1000, exp: now / 1000 + 3600, ...claims })).toString('base64url');
  return `${h}.${p}.${sign('RSA-SHA256', Buffer.from(`${h}.${p}`), pair.privateKey).toString('base64url')}`;
}
function fixture() {
  const secrets = new Map<string, unknown>();
  const vault: Vault = {
    get: async <T>(k: string) => secrets.get(k) as T | undefined,
    set: vi.fn(async (k, v) => { secrets.set(k, v); }), delete: async k => { secrets.delete(k); },
  };
  let authorize: URL | undefined;
  const http = vi.fn<typeof fetch>(async (input, init) => {
    const url = new URL(input.toString());
    expect(init?.redirect).toBe('manual');
    if (url.pathname === '/api/v1/authn') return Response.json({ status: 'SUCCESS', sessionToken: 'fixture-session-secret' });
    if (url.pathname.endsWith('/authorize')) {
      authorize = url;
      return new Response(null, { status: 302, headers: {
        Location: `${DL_OIDC.redirectUri}?code=fixture-code-secret&state=${url.searchParams.get('state')}`,
      } });
    }
    if (url.pathname.endsWith('/token')) {
      const body = init?.body as URLSearchParams;
      const refresh = body.get('grant_type') === 'refresh_token';
      if (!refresh) {
        expect(createHash('sha256').update(body.get('code_verifier')!).digest('base64url'))
          .toBe(authorize?.searchParams.get('code_challenge'));
        expect(body.get('redirect_uri')).toBe(DL_OIDC.redirectUri);
      }
      return Response.json({ token_type: 'Bearer', expires_in: 3600, refresh_token: 'fixture-refresh-rotated',
        access_token: jwt({ aud: DL_OIDC.audience, cid: DL_OIDC.clientId, scp: ['openid', 'profile'] }),
        ...(!refresh ? { id_token: jwt({ aud: DL_OIDC.clientId, nonce: authorize?.searchParams.get('nonce') }) } : {}),
      });
    }
    if (url.pathname.endsWith('/openid-configuration')) return Response.json({ issuer: DL_OIDC.issuer,
      jwks_uri: `${DL_OIDC.issuer}/v1/keys`, token_endpoint: `${DL_OIDC.issuer}/v1/token`,
      authorization_endpoint: `${DL_OIDC.issuer}/v1/authorize` });
    if (url.pathname.endsWith('/keys')) return Response.json({ keys: [key] });
    throw new Error('unexpected fixture request');
  });
  return { vault, secrets, http };
}

describe('independent David Lloyd authentication', () => {
  it('decodes the cloud phone variable name once and passes its exact value as the password', async () => {
    const f = fixture();
    const verify = vi.fn(async () => { expect(f.vault.set).not.toHaveBeenCalled(); });
    const result = await loginDavidLloydFromEnvironment({ _447700900123: '_fixture+password', OTHER: 'ignored' }, f.vault, verify, f.http, now);
    expect(verify).toHaveBeenCalledTimes(1);
    expect(JSON.parse(f.http.mock.calls[0]![1]!.body as string)).toEqual({
      username: '+447700900123', password: '_fixture+password',
    });
    expect(JSON.stringify([result, ...f.secrets.values()])).not.toMatch(/447700900123|_fixture\+password/);
  });
  it.each([
    [{ _NOT_A_PHONE: 'fixture' }, 'DL_CLOUD_LOGIN_REQUIRES_ONE_PHONE_BINDING'],
    [{ _447700900123: 'fixture', _447700900124: 'another' }, 'DL_CLOUD_LOGIN_REQUIRES_ONE_PHONE_BINDING'],
    [{ _447700900123: '' }, 'DL_CLOUD_LOGIN_PASSWORD_MISSING'],
  ] as const)('rejects absent, ambiguous or incomplete cloud credentials without a request', async (env, code) => {
    const f = fixture();
    await expect(loginDavidLloydFromEnvironment(env, f.vault, async () => {}, f.http, now)).rejects.toThrow(code);
    expect(f.http).not.toHaveBeenCalled();
  });
  it('keeps existing cloud tokens if the new account cannot be verified', async () => {
    const f = fixture();
    f.secrets.set(DL_TOKEN_KEY, { prior: true });
    const verify = async () => { throw new Error('fixture account rejected'); };
    await expect(loginDavidLloydFromEnvironment({ _447700900123: 'fixture' }, f.vault, verify, f.http, now))
      .rejects.toThrow('fixture account rejected');
    expect(f.secrets.get(DL_TOKEN_KEY)).toEqual({ prior: true });
  });
  it('performs primary auth, state/nonce/PKCE, verifies JWTs and stores only tokens', async () => {
    const f = fixture();
    const result = await loginDavidLloyd({ username: 'fixture-user', password: 'fixture-password-secret' }, f.vault, f.http, now);
    expect(result).toEqual({ stored: true, refreshAvailable: true, expiresAt: '2026-11-13T13:00:00.000Z' });
    expect(f.secrets.has(DL_TOKEN_KEY)).toBe(true);
    expect(JSON.stringify([...f.secrets.values()])).not.toMatch(/fixture-password-secret|fixture-session-secret|fixture-user|fixture-code-secret/);
    expect(JSON.stringify(result)).not.toMatch(/fixture-|accessToken|refreshToken/);
    expect(f.http.mock.calls).toHaveLength(5);
    expect(f.http.mock.calls.map(([url]) => new URL(url.toString()).hostname))
      .toEqual(['davidlloyd.okta.com', ...Array(4).fill('digitalmanager.davidlloyd.co.uk')]);
  });
  it.each([401, 403, 429])('does not retry primary-auth HTTP %s or leak its body', async status => {
    const f = fixture(); f.http.mockImplementation(async () => new Response('fixture-password-secret', { status }));
    await expect(loginDavidLloyd({ username: 'u', password: 'p' }, f.vault, f.http, now)).rejects.toThrow(`DL_PRIMARY_AUTH_HTTP_${status}`);
    expect(f.http).toHaveBeenCalledTimes(1); expect(f.vault.set).not.toHaveBeenCalled();
  });
  it('stops at MFA rather than bypassing it or minting a token', async () => {
    const f = fixture(); f.http.mockImplementation(async () => Response.json({ status: 'MFA_REQUIRED' }));
    await expect(loginDavidLloyd({ username: 'u', password: 'p' }, f.vault, f.http, now)).rejects.toThrow('DL_MFA_REQUIRED');
    expect(f.http).toHaveBeenCalledTimes(1); expect(f.vault.set).not.toHaveBeenCalled();
  });
  it.each(['wrong-state', 'wrong-scheme', 'duplicate-code', 'error'])('rejects callback %s before token exchange', async mode => {
    const f = fixture(); const original = f.http.getMockImplementation()!;
    f.http.mockImplementation(async (url, init) => {
      if (new URL(url.toString()).pathname.endsWith('/authorize')) {
        const state = new URL(url.toString()).searchParams.get('state');
        const location = mode === 'wrong-scheme' ? `https://evil.invalid/login?code=a&state=${state}`
          : `${DL_OIDC.redirectUri}?code=a&state=${mode === 'wrong-state' ? 'bad' : state}${mode === 'duplicate-code' ? '&code=b' : ''}${mode === 'error' ? '&error=login_required' : ''}`;
        return new Response(null, { status: 302, headers: { location } });
      }
      return original(url, init);
    });
    await expect(loginDavidLloyd({ username: 'u', password: 'p' }, f.vault, f.http, now)).rejects.toThrow('DL_AUTH_CALLBACK_INVALID');
    expect(f.http).toHaveBeenCalledTimes(2); expect(f.vault.set).not.toHaveBeenCalled();
  });
  it.each([
    { aud: 'wrong' }, { cid: 'wrong' }, { exp: now / 1000 }, { iat: now / 1000 + 120 },
    { iss: 'https://evil.invalid' }, { scp: [] },
  ])('rejects invalid access-token claims %j', claims => {
    expect(() => validateDlJwt(jwt({ aud: DL_OIDC.audience, cid: DL_OIDC.clientId, scp: ['openid'], ...claims }), [key], 'access', now))
      .toThrow('DL_TOKEN_VALIDATION_FAILED');
  });
  it('rejects tampered signatures, algorithm changes and ID-token nonce mismatch', () => {
    const valid = jwt({ aud: DL_OIDC.audience, cid: DL_OIDC.clientId, scp: ['openid'] });
    expect(() => validateDlJwt(valid.slice(0, -8) + 'AAAAAAAA', [key], 'access', now)).toThrow('DL_TOKEN_VALIDATION_FAILED');
    expect(() => validateDlJwt(jwt({ aud: DL_OIDC.audience }, { alg: 'none' }), [key], 'access', now)).toThrow('DL_TOKEN_VALIDATION_FAILED');
    expect(() => validateDlJwt(jwt({ aud: DL_OIDC.clientId, nonce: 'wrong' }), [key], 'id', now, 'expected')).toThrow('DL_TOKEN_VALIDATION_FAILED');
  });
  it('returns no tokens without a vault entry; reuses a current entry without HTTP', async () => {
    const f = fixture(); expect(await loadDavidLloydTokens(f.vault, f.http, now)).toBeUndefined();
    f.secrets.set(DL_TOKEN_KEY, { accessToken: 'fixture-access', expiresAt: now + 3600000, obtainedAt: now });
    expect((await loadDavidLloydTokens(f.vault, f.http, now))?.accessToken).toBe('fixture-access');
    expect(f.http).not.toHaveBeenCalled();
  });
  it('refreshes once and persists the rotated token before returning it', async () => {
    const f = fixture(); f.secrets.set(DL_TOKEN_KEY, { accessToken: 'old', refreshToken: 'fixture-refresh-old', expiresAt: now - 1, obtainedAt: now - 3600000 });
    const tokens = await loadDavidLloydTokens(f.vault, f.http, now);
    expect(tokens?.refreshToken).toBe('fixture-refresh-rotated');
    expect(f.secrets.get(DL_TOKEN_KEY)).toEqual(tokens); expect(f.http).toHaveBeenCalledTimes(3);
  });
  it('does not retry an ambiguous refresh or expose the transport error', async () => {
    const f = fixture(); f.secrets.set(DL_TOKEN_KEY, { accessToken: 'old', refreshToken: 'secret', expiresAt: now - 1, obtainedAt: now - 3600000 });
    f.http.mockRejectedValue(new Error('secret in raw transport error'));
    await expect(loadDavidLloydTokens(f.vault, f.http, now)).rejects.toThrow('DL_AUTH_NETWORK_FAILED');
    expect(f.http).toHaveBeenCalledTimes(1); expect(f.vault.set).not.toHaveBeenCalled();
  });
  it('can explicitly test refresh without falsifying stored expiry or system time', async () => {
    const f = fixture(); f.secrets.set(DL_TOKEN_KEY, { accessToken: 'current', refreshToken: 'fixture-refresh-old', expiresAt: now + 3600000, obtainedAt: now });
    expect((await loadDavidLloydTokens(f.vault, f.http, now, true))?.refreshToken).toBe('fixture-refresh-rotated');
    expect(f.http).toHaveBeenCalledTimes(3);
  });
});

describe('standalone read-only David Lloyd API', () => {
  it('uses only GET and the token header on member paths, without mobile context', async () => {
    const http = vi.fn<typeof fetch>(async () => Response.json({ encodedContactId: 'private-id',
      homeClubSiteId: 42, canBookClasses: true, secretName: 'private member name' }));
    const api = new DavidLloydReadApi('fixture-token', http);
    expect(await api.memberAccess()).toEqual({ status: 200, tokenSupplied: true, memberReadAccepted: true,
      responseObject: true, homeClubMatchesCorstorphine: true, classBookingRight: true });
    expect(await api.memberReadShape('associates')).toEqual({ kind: 'associates', status: 200, responseObject: true });
    expect(JSON.stringify(await api.memberReadShape('bookings'))).not.toContain('private member');
    for (const [url, init] of http.mock.calls) {
      expect(url.toString()).toMatch(new RegExp(`^${DL_API}`)); expect(init?.method).toBe('GET');
      expect(init?.redirect).toBe('error');
      expect(init?.headers).toEqual({ Accept: 'application/json', 'X-Auth-Token': 'fixture-token' });
    }
  });
  it('does not send the token on public reads and strips all unapproved fields', async () => {
    const http = vi.fn<typeof fetch>(async () => Response.json({ siteId: 42, clubName: 'Edinburgh Corstorphine',
      timezone: 'Europe/London', privateName: 'secret', telephone: 'secret' }));
    expect(await new DavidLloydReadApi('fixture-token', http).club()).toEqual({ siteId: 42,
      clubName: 'Edinburgh Corstorphine', timezone: 'Europe/London' });
    expect(http.mock.calls[0]?.[1]?.headers).toEqual({ Accept: 'application/json' });
  });
  it('keeps a denied member read distinct from success and drops error bodies', async () => {
    const http = vi.fn<typeof fetch>(async () => new Response('private diagnostic', { status: 403 }));
    expect(await new DavidLloydReadApi(undefined, http).memberAccess()).toEqual({ status: 403,
      tokenSupplied: false, memberReadAccepted: false, responseObject: false,
      homeClubMatchesCorstorphine: undefined, classBookingRight: undefined });
    expect(http).toHaveBeenCalledTimes(1);
  });
  it('rejects invalid session identifiers before sending requests', async () => {
    const http = vi.fn<typeof fetch>(); const api = new DavidLloydReadApi(undefined, http);
    for (const id of [-1, NaN, 1.5, Infinity]) await expect(api.session(id)).rejects.toThrow('DL_SESSION_ID_INVALID');
    expect(http).not.toHaveBeenCalled();
  });
  it('fails closed on malformed responses and removes transport error details', async () => {
    await expect(new DavidLloydReadApi(undefined, async () => Response.json({ secret: 'data' })).timetable())
      .rejects.toThrow('DL_API_RESPONSE_INVALID');
    await expect(new DavidLloydReadApi(undefined, async () => { throw new Error('private credentials'); }).club())
      .rejects.toThrow('DL_API_NETWORK_FAILED');
    await expect(new DavidLloydReadApi('fixture-token', async () => Response.json({ errors: ['not a member'] })).memberAccess())
      .rejects.toThrow('DL_API_RESPONSE_INVALID');
  });
  it('reports target occupancy and the live workflow flag without retaining extra member fields', async () => {
    const http = vi.fn<typeof fetch>(async url => Response.json(url.toString().includes('occupancy')
      ? { sessionsOccupancy: [{ courseInstanceId: 123, currentOccupancy: 0, maxOccupancy: 16, privateId: 'secret' }] }
      : { enabled: true }));
    const api = new DavidLloydReadApi('fixture-token', http);
    expect(await api.classPurchasingFlag()).toEqual({ status: 200, enabled: true });
    expect(await api.classOccupancy()).toEqual({ status: 200, entries: [{ courseInstanceId: 123, currentOccupancy: 0, maxOccupancy: 16 }] });
  });
  it('selects only the pilot date, club, times and age group without asserting identity or eligibility', () => {
    const s = { siteId: 42, courseId: 1, courseInstanceId: 2, courseTemplateId: 3, name: 'public class',
      date: '2026-11-23', startTime: '17:10', minAge: 3, maxAge: 5, duration: 60 };
    expect(pilotCandidates([s, { ...s, minAge: 6 }, { ...s, date: '2026-11-16' }, { ...s, startTime: '17:00' },
      { ...s, siteId: 43 }, { ...s, startTime: '18:10' }])).toEqual([s, { ...s, startTime: '18:10' }]);
  });
});
