import { createHash } from 'node:crypto';
import { lstat, mkdtemp, rename, rm } from 'node:fs/promises';
import { dirname, isAbsolute, join } from 'node:path';
import { z } from 'zod';
import { State } from '../state.js';
import { SafeError } from './errors.js';
import { CloudBookingVault } from './cloud-booking-vault.js';
import { weeklyAuthPolicyKey, weeklyAuthPolicySchema } from '../classes/scheduled-client.js';
import { DL_TOKEN_KEY, dlTokensSchema } from '../investigation/david-lloyd-auth.js';
import { loadSigningCredentials } from '../investigation/david-lloyd-signing.js';

const juniorKey = /^junior-class-[a-f0-9]{64}(?:-rebook-[1-9][0-9]*)?(?:-active-generation|-rebooking-lineage)?$/;
export const bookingStateKey = (key: string) => juniorKey.test(key) || [
  'david-lloyd-own-client-registration', 'david-lloyd-own-client-registration-history',
  'own-signing-key-provisioning-v2', 'scheduled-dl-token-refresh', 'live-booking-kill',
].includes(key);
export const bookingSecretKey = (key: string) => [
  DL_TOKEN_KEY, 'david-lloyd-own-signing-key', 'junior-self-service-child', 'junior-now-1710-scope', 'junior-now-1810-scope',
  'weekly-junior-write-proof', weeklyAuthPolicyKey,
].includes(key) || (key.endsWith('-scope') && juniorKey.test(key.slice(0, -6)));
const bootstrapSchema = z.object({
  version: z.literal(1), binding: z.object({ encryptionKey: z.string(), initialValues: z.record(z.string(), z.unknown()) }).strict(),
  records: z.record(z.string(), z.unknown()),
}).strict();

export function parseBookingBootstrap(value: string) {
  try {
    const bundle = bootstrapSchema.parse(JSON.parse(value));
    if (!Object.keys(bundle.records).every(bookingStateKey) || !Object.keys(bundle.binding.initialValues).every(bookingSecretKey)) throw Error();
    return bundle;
  } catch { throw new SafeError('CLOUD_BOOKING_BOOTSTRAP_INVALID'); }
}

export function openMigratedBookingVault(value: string, state: State) {
  if (state.get('cloud-booking-bootstrap-digest') !== createHash('sha256').update(value).digest('hex')) {
    throw new SafeError('CLOUD_BOOKING_BOOTSTRAP_STATE_MISMATCH');
  }
  return CloudBookingVault.fromBinding(parseBookingBootstrap(value).binding, state);
}

/** Install a verified migration once. The target directory must not exist yet. */
export async function installBookingBootstrap(value: string, directory: string) {
  if (!isAbsolute(directory)) throw new SafeError('CLOUD_STATE_DIRECTORY_REQUIRED');
  const bundle = parseBookingBootstrap(value);
  const existing = await lstat(directory).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'ENOENT') throw error;
  });
  if (existing) throw new SafeError('CLOUD_BOOKING_BOOTSTRAP_STATE_EXISTS');
  const staging = await mkdtemp(join(dirname(directory), '.paios-migration-'));
  try {
    const state = new State(join(staging, 'state.sqlite'));
    try {
      for (const [key, data] of Object.entries(bundle.records)) state.set(key, data);
      const vault = CloudBookingVault.fromBinding(bundle.binding, state);
      const binding = z.object({ encodedContactId: z.string().min(1), expectedFirstName: z.string().min(1) })
        .parse(await vault.get('junior-self-service-child') ?? await vault.get('junior-now-1710-scope'));
      const proof = z.object({ child: z.string(), bookingKey: z.string() }).parse(await vault.get('weekly-junior-write-proof'));
      const policy = weeklyAuthPolicySchema.parse(await vault.get(weeklyAuthPolicyKey));
      const own = await loadSigningCredentials(vault);
      const token = dlTokensSchema.parse(await vault.get(DL_TOKEN_KEY));
      const registration = state.get<{ phase?: string; codes?: string[] }>('david-lloyd-own-client-registration');
      if (policy.child !== binding.encodedContactId || proof.child !== binding.encodedContactId || !juniorKey.test(proof.bookingKey) ||
        state.get<{ phase?: string }>(proof.bookingKey)?.phase !== 'confirmed' || !own.sessionId || !token.refreshToken ||
        (registration?.phase !== 'registered' && !(registration?.phase === 'declined' && registration.codes?.includes('device_mismatch'))) ||
        ['own-signing-key-provisioning-v2', 'scheduled-dl-token-refresh'].some(key => state.get<{ phase?: string }>(key)?.phase === 'unknown')) {
        throw new SafeError('CLOUD_BOOKING_BOOTSTRAP_PROOF_REQUIRED');
      }
      state.set('cloud-booking-bootstrap-digest', createHash('sha256').update(value).digest('hex'));
      state.db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    } finally { state.close(); }
    await rename(staging, directory);
    return { existingHistoryImported: true, credentialsPersistedInLog: false, bookingWrites: 0 };
  } finally { await rm(staging, { recursive: true, force: true }); }
}
