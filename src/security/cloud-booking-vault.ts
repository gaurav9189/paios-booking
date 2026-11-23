import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import { z } from 'zod';
import type { State } from '../state.js';
import { SafeError } from './errors.js';
import type { Vault } from './vault.js';

const bindingSchema = z.object({
  encryptionKey: z.string(),
  initialValues: z.record(z.string(), z.unknown()),
}).strict();

/** Bootstrap from a managed secret-file binding. Refreshes and deletions survive a worker restart. */
export class CloudBookingVault implements Vault {
  private constructor(private state: State, private key: Buffer, private initial: Record<string, unknown>) {}
  static async open(file: string, state: State) {
    if (!isAbsolute(file)) throw new SafeError('CLOUD_SECRET_BINDING_REQUIRED');
    try {
      return CloudBookingVault.fromBinding(JSON.parse(await readFile(file, 'utf8')), state);
    } catch { throw new SafeError('CLOUD_SECRET_BINDING_INVALID'); }
  }
  static fromBinding(value: unknown, state: State) {
    try {
      const binding = bindingSchema.parse(value);
      const key = Buffer.from(binding.encryptionKey, 'base64');
      if (key.length !== 32 || key.toString('base64') !== binding.encryptionKey) throw Error();
      return new CloudBookingVault(state, key, binding.initialValues);
    } catch { throw new SafeError('CLOUD_SECRET_BINDING_INVALID'); }
  }
  private entry(key: string) {
    if (!/^[a-z0-9-]+$/.test(key)) throw new SafeError('INVALID_SECRET_KEY');
    return 'cloud-booking-vault-v1-' + key;
  }
  async get<T>(key: string): Promise<T | undefined> {
    const entry = this.entry(key);
    const record = this.state.get<{ iv: string; tag: string; ciphertext: string }>(entry);
    if (record === undefined) return Object.hasOwn(this.initial, key) ? this.initial[key] as T : undefined;
    try {
      const decode = createDecipheriv('aes-256-gcm', this.key, Buffer.from(record.iv, 'base64'));
      decode.setAAD(Buffer.from(entry));
      decode.setAuthTag(Buffer.from(record.tag, 'base64'));
      const value = Buffer.concat([decode.update(Buffer.from(record.ciphertext, 'base64')), decode.final()]);
      try { return JSON.parse(value.toString('utf8')).value as T | undefined; }
      finally { value.fill(0); }
    } catch { throw new SafeError('CLOUD_VAULT_READ_FAILED'); }
  }
  async set(key: string, value: unknown) {
    const entry = this.entry(key), iv = randomBytes(12);
    const encode = createCipheriv('aes-256-gcm', this.key, iv);
    encode.setAAD(Buffer.from(entry));
    const payload = Buffer.from(JSON.stringify({ value }));
    try {
      const ciphertext = Buffer.concat([encode.update(payload), encode.final()]);
      this.state.set(entry, { iv: iv.toString('base64'), tag: encode.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64') });
    } finally { payload.fill(0); }
  }
  async delete(key: string) {
    // Retain an encrypted tombstone so a deleted credential never falls back to its bootstrap value.
    await this.set(key, undefined);
  }
}
