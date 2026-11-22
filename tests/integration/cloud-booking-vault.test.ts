import { describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { State } from '../../src/state.js';
import { CloudBookingVault } from '../../src/security/cloud-booking-vault.js';

describe('cloud booking secret binding', () => {
  it('reopens refreshed values, rejects swapped records and preserves a deleted bootstrap credential', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'paios-fixture-'));
    const path = join(dir, 'state.sqlite'), file = join(dir, 'test-binding');
    let state = new State(path);
    try {
      await writeFile(file, JSON.stringify({ encryptionKey: randomBytes(32).toString('base64'), initialValues: { token: 'fixture-old' } }), { mode: 0o600 });
      const first = await CloudBookingVault.open(file, state);
      expect(await first.get('token')).toBe('fixture-old');
      await first.set('token', 'secret-fixture-renewed');
      const record = state.get('cloud-booking-vault-v1-token');
      expect(JSON.stringify(record)).not.toContain('secret-fixture-renewed');
      state.close(); state = new State(path);
      const next = await CloudBookingVault.open(file, state);
      expect(await next.get('token')).toBe('secret-fixture-renewed');
      state.set('cloud-booking-vault-v1-alias', record);
      await expect(next.get('alias')).rejects.toThrow('CLOUD_VAULT_READ_FAILED');
      await next.delete('token');
      expect(await (await CloudBookingVault.open(file, state)).get('token')).toBeUndefined();
    } finally { state.close(); await rm(dir, { recursive: true, force: true }); }
  });
});
