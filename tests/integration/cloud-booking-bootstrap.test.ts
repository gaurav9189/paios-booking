import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import { installBookingBootstrap, openMigratedBookingVault } from '../../src/security/cloud-booking-bootstrap.js';
import { State } from '../../src/state.js';

it('installs prior proof once, preserves state across reopening and rejects leaked calendar data or a replacement bundle', async () => {
  const root = await mkdtemp(join(tmpdir(), 'paios-bootstrap-test-'));
  const dir = join(root, 'state'), child = 'synthetic-child', bookingKey = 'junior-class-' + 'a'.repeat(64);
  const bundle = { version: 1, binding: { encryptionKey: randomBytes(32).toString('base64'), initialValues: {
    'junior-self-service-child': { encodedContactId: child, expectedFirstName: 'Synthetic' },
    'weekly-junior-write-proof': { child, bookingKey },
    'weekly-monday-auth-policy': { enabled: true, source: 'explicit-user-cloud-weekly-fresh-token-and-own-device',
      approvedAt: '2026-11-22T23:00:00Z', child, siteId: 42, forceTokenRefresh: true, recoverDeviceMismatch: true, maxFeePence: 0 },
    'david-lloyd-tokens': { accessToken: 'synthetic-access', refreshToken: 'synthetic-refresh', obtainedAt: 1000, expiresAt: 2000 },
    'david-lloyd-own-signing-key': { clientId: '11111111-1111-4111-8111-111111111111', sessionId: '22222222-2222-4222-8222-222222222222',
      publicKey: 'synthetic-public-key', secretKeyBase64: 'c3ludGhldGlj', expiresAt: 2000 },
  } }, records: { [bookingKey]: { phase: 'confirmed', reference: 'fixture-reference' }, 'david-lloyd-own-client-registration': { phase: 'registered' } } };
  const value = JSON.stringify(bundle);
  try {
    await expect(installBookingBootstrap(JSON.stringify({ ...bundle, records: { ...bundle.records, 'family-calendar': 'fixture' } }), dir))
      .rejects.toThrow('CLOUD_BOOKING_BOOTSTRAP_INVALID');
    await expect(installBookingBootstrap(value, dir)).resolves.toMatchObject({ existingHistoryImported: true, bookingWrites: 0 });
    await expect(installBookingBootstrap(value, dir)).rejects.toThrow('CLOUD_BOOKING_BOOTSTRAP_STATE_EXISTS');
    let store = new State(join(dir, 'state.sqlite'));
    try {
      const vault = openMigratedBookingVault(value, store);
      await vault.set('david-lloyd-tokens', { refreshToken: 'rotated' });
      store.close(); store = new State(join(dir, 'state.sqlite'));
      expect(store.get(bookingKey)).toMatchObject({ phase: 'confirmed' });
      await expect(openMigratedBookingVault(value, store).get('david-lloyd-tokens')).resolves.toEqual({ refreshToken: 'rotated' });
      expect(() => openMigratedBookingVault(value + '\n', store)).toThrow('CLOUD_BOOKING_BOOTSTRAP_STATE_MISMATCH');
    } finally { store.close(); }
  } finally { await rm(root, { recursive: true, force: true }); }
});
