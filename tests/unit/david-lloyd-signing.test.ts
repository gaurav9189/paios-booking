import { describe, expect, it } from 'vitest';
import { signingHeaders, unwrapOwnSigningKey, provisionOwnSigningCredentials, registerOwnClient, ensureSigningCredentials } from '../../src/investigation/david-lloyd-signing.js';
import { generateKeyPairSync, publicEncrypt, constants, createPublicKey } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { State } from '../../src/state.js';
import type { Vault } from '../../src/security/vault.js';

const now = 1794561600000;
const credentials = { clientId: '11111111-1111-4111-8111-111111111111', publicKey: 'fixture-public-key',
  secretKeyBase64: Buffer.from('fixture-own-signing-secret').toString('base64'), expiresAt: now + 3600000 };
describe('independent client HMAC', () => {
  it('reuses an unexpired own key without contacting the provider', async () => {
    const current = { ...credentials, sessionId: credentials.clientId, issuedAt: now };
    const vault: Vault = { get: async <T>() => current as T, set: async () => {}, delete: async () => {} };
    const state = new State(':memory:'); let calls = 0;
    try {
      expect(await ensureSigningCredentials(vault, state, async () => { calls++; throw new Error('unexpected'); }, now)).toEqual(current);
      expect(calls).toBe(0);
    } finally { state.close(); }
  });
  it('registers its own identity once, then checks identity without replacing device registration', async () => {
    const state = new State(':memory:'); const sent: boolean[] = [];
    const current = { ...credentials, expiresAt: Date.now() + 3600000 };
    const http: typeof fetch = async (_url, init) => {
      sent.push(JSON.parse(init!.body as string).isNewLogin);
      expect(new Headers(init?.headers).get('X-Device-Id')).toBe(current.clientId);
      return new Response(null, { status: 200 });
    };
    try {
      await registerOwnClient(current, 'fixture-token', state, http);
      await registerOwnClient(current, 'fixture-token', state, http);
      expect(sent).toEqual([true, false, false]);
    } finally { state.close(); }
  });
  it('does not repeat an unknown device-registration result', async () => {
    const state = new State(':memory:'); let requests = 0;
    const current = { ...credentials, expiresAt: Date.now() + 3600000 };
    const http: typeof fetch = async () => { requests++; throw new Error('timeout'); };
    try {
      await expect(registerOwnClient(current, 'fixture-token', state, http)).rejects.toThrow('DL_CLIENT_REGISTRATION_UNKNOWN');
      await expect(registerOwnClient(current, 'fixture-token', state, http)).rejects.toThrow('DL_CLIENT_REGISTRATION_RECONCILIATION_REQUIRED');
      expect(requests).toBe(1);
    } finally { state.close(); }
  });
  it('does not replace another active client automatically after an identity mismatch', async () => {
    const state = new State(':memory:'); state.set('david-lloyd-own-client-registration', { phase: 'registered' });
    const current = { ...credentials, expiresAt: Date.now() + 3600000 }; let requests = 0;
    const http: typeof fetch = async (_url, init) => {
      requests++; expect(JSON.parse(init!.body as string).isNewLogin).toBe(false);
      return Response.json({ errors: [{ code: 'device_mismatch' }] }, { status: 400 });
    };
    try {
      await expect(registerOwnClient(current, 'fixture-token', state, http)).rejects.toThrow('DL_CLIENT_REGISTRATION_HTTP_400');
      await expect(registerOwnClient(current, 'fixture-token', state, http)).rejects.toThrow('DL_CLIENT_REGISTRATION_REAUTHORISATION_REQUIRED');
      expect(requests).toBe(1);
    } finally { state.close(); }
  });
  it('recovers a device mismatch only with explicit consent and preserves the original decline', async () => {
    const state = new State(':memory:'); const sent: boolean[] = [];
    const declined = { phase: 'declined', codes: ['device_mismatch'], at: '2026-11-15T10:00:00Z' };
    state.set('david-lloyd-own-client-registration', declined);
    const current = { ...credentials, expiresAt: Date.now() + 3600000 };
    const http: typeof fetch = async (_url, init) => { sent.push(JSON.parse(init!.body as string).isNewLogin); return new Response(null, { status: 200 }); };
    try {
      await expect(registerOwnClient(current, 'fixture-token', state, http)).rejects.toThrow('DL_CLIENT_REGISTRATION_REAUTHORISATION_REQUIRED');
      expect(sent).toEqual([]);
      await registerOwnClient(current, 'fixture-token', state, http, { recoverDeviceMismatch: true });
      expect(sent).toEqual([true, false]);
      expect(state.get<any[]>('david-lloyd-own-client-registration-history')?.[0].previous).toEqual(declined);
    } finally { state.close(); }
  });
  it.each(['unknown', 'unrelated-decline'])('does not reset %s even with reconnect consent', async phase => {
    const state = new State(':memory:'); let requests = 0;
    state.set('david-lloyd-own-client-registration', phase === 'unknown' ? { phase } : { phase: 'declined', codes: ['not_allowed'] });
    try {
      await expect(registerOwnClient({ ...credentials, expiresAt: Date.now() + 3600000 }, 'fixture-token', state,
        async () => { requests++; return new Response(null, { status: 200 }); }, { recoverDeviceMismatch: true })).rejects.toThrow();
      expect(requests).toBe(0);
    } finally { state.close(); }
  });
  it('provisions without member auth, preserves own identity, decrypts and erases temporary private key', async () => {
    const sessionId = '22222222-2222-4222-8222-222222222222';
    const values = new Map<string, unknown>([['david-lloyd-own-signing-key', { ...credentials, sessionId }]]);
    const vault: Vault = { get: async <T>(k: string) => values.get(k) as T | undefined,
      set: async (k, v) => { values.set(k, v); }, delete: async k => { values.delete(k); } };
    const state = new State(':memory:');
    try {
      const result = await provisionOwnSigningCredentials(vault, state, async (_url, init) => {
        const headers = new Headers(init?.headers);
        expect(headers.has('X-Auth-Token')).toBe(false); expect(headers.has('X-Firebase-AppCheck')).toBe(false);
        expect(headers.get('X-Device-ID')).toBe(credentials.clientId);
        expect(headers.get('X-Session-Id')).toBe(sessionId);
        const { publicKey } = JSON.parse(init!.body as string);
        const pem = createPublicKey({ key: Buffer.from(publicKey, 'base64'), format: 'der', type: 'spki' })
          .export({ format: 'pem', type: 'spki' });
        const fixtureDir = mkdtempSync(join(tmpdir(), 'paios-signing-test-'));
        try {
          const publicKeyPath = join(fixtureDir, 'public.pem');
          writeFileSync(publicKeyPath, pem);
          const encrypted = execFileSync('openssl', [
            'pkeyutl', '-encrypt', '-pubin', '-inkey', publicKeyPath,
            '-pkeyopt', 'rsa_padding_mode:oaep',
            '-pkeyopt', 'rsa_oaep_md:sha256',
            '-pkeyopt', 'rsa_mgf1_md:sha1',
          ], { input: 'synthetic-provider-issued-key', stdio: 'pipe' });
          return Response.json({ key: encrypted.toString('base64'), expirationTimestamp: Math.floor(Date.now() / 1000) + 3600 });
        } finally {
          rmSync(fixtureDir, { recursive: true, force: true });
        }
      });
      expect(Buffer.from(result.secretKeyBase64, 'base64').toString()).toBe('synthetic-provider-issued-key');
      expect(result.clientId).toBe(credentials.clientId);
      expect(result.sessionId).toBe(sessionId);
      expect(values.has('david-lloyd-own-signing-pending')).toBe(false);
      expect(state.get('own-signing-key-provisioning-v2')).toMatchObject({ phase: 'issued', memberTokenSent: false });
    } finally { state.close(); }
  });
  it('does not repeat an uncertain key issuance', async () => {
    const values = new Map<string, unknown>(); let requests = 0;
    const vault: Vault = { get: async <T>(k: string) => values.get(k) as T | undefined,
      set: async (k, v) => { values.set(k, v); }, delete: async k => { values.delete(k); } };
    const state = new State(':memory:');
    const http: typeof fetch = async () => { requests++; throw new Error('network'); };
    try {
      await expect(provisionOwnSigningCredentials(vault, state, http)).rejects.toThrow('DL_SIGNING_PROVISION_UNKNOWN');
      await expect(provisionOwnSigningCredentials(vault, state, http)).rejects.toThrow('DL_SIGNING_PROVISION_RECONCILIATION_REQUIRED');
      expect(requests).toBe(1); expect(values.has('david-lloyd-own-signing-pending')).toBe(true);
    } finally { state.close(); }
  });
  it('matches an independently calculated Python HMAC vector', () => {
    expect(signingHeaders(credentials, 'POST', '/purchases', '{"siteId":42}', now)).toEqual({
      'X-Device-Id': credentials.clientId, 'X-Timestamp': '1794561600',
      'X-Signature': 'v1 fixture-publ:2Uc3BGIGGfp9nnCeR3mqQ/z/3ExYwRI7yHInrUpYEdw=',
    });
  });
  it('binds every body byte, path query, method and timestamp to the signature', () => {
    const signature = (method: string, path: string, body: string, at = now) => signingHeaders(credentials, method, path, body, at)['X-Signature'];
    const original = signature('POST', '/purchases?a=1', '{}');
    expect(signature('POST', '/purchases?a=1', '{ }')).not.toBe(original);
    expect(signature('POST', '/purchases?a=2', '{}')).not.toBe(original);
    expect(signature('PUT', '/purchases?a=1', '{}')).not.toBe(original);
    expect(signature('POST', '/purchases?a=1', '{}', now + 1000)).not.toBe(original);
  });
  it('refuses expiring credentials, invalid secret encoding and unsafe paths', () => {
    expect(() => signingHeaders({ ...credentials, expiresAt: now + 30000 }, 'POST', '/', '', now)).toThrow('DL_SIGNING_KEY_EXPIRED');
    expect(() => signingHeaders({ ...credentials, secretKeyBase64: 'bad!' }, 'POST', '/', '', now)).toThrow('DL_SIGNING_KEY_INVALID');
    expect(() => signingHeaders(credentials, 'POST', '//another-origin/', '', now)).toThrow('DL_SIGNING_INPUT_INVALID');
  });
  it('refuses an old signing key even when the advertised expiry is later', () => {
    expect(() => signingHeaders({ ...credentials, issuedAt: now - 600000 }, 'POST', '/purchases', '{}', now))
      .toThrow('DL_SIGNING_KEY_STALE');
  });
  it('rejects incorrectly encrypted key material without echoing it', async () => {
    const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const encrypted = publicEncrypt({ key: pair.publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from('synthetic-secret'));
    await expect(unwrapOwnSigningKey(pair.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(), encrypted.toString('base64')))
      .rejects.toThrow('DL_OWN_KEY_UNWRAP_FAILED');
  });
});
