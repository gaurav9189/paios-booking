import { createInterface } from 'node:readline/promises';
import { Temporal } from '@js-temporal/polyfill';
import { z } from 'zod';
import { KeychainVault, type Vault } from '../src/security/vault.js';
import { CloudBookingVault } from '../src/security/cloud-booking-vault.js';
import { isAbsolute, join } from 'node:path';
import { stat } from 'node:fs/promises';
import { juniorBookingKey } from '../src/classes/junior-booking.js';
import { State } from '../src/state.js';
import { SafeError, safeMessage } from '../src/security/errors.js';
import { loadDavidLloydTokens, loginDavidLloydFromEnvironment } from '../src/investigation/david-lloyd-auth.js';
import { DavidLloydReadApi } from '../src/investigation/david-lloyd-api.js';
import { ensureSigningCredentials, registerOwnClient, signingHeaders } from '../src/investigation/david-lloyd-signing.js';
import { prepareScheduledClassClient } from '../src/classes/scheduled-client.js';
import { DirectClassTransport, type CallEvidence } from '../src/classes/controlled-booking.js';
import { connectCalendar } from '../src/calendar/client.js';
import { executeMondayReview, executeDueMondayRelease, mondayDate, publicMondayReview, reviewMondayClasses, type MondayRunDeps, type ChildBinding } from '../src/classes/monday-control.js';

import { dueMondayRelease, nextMondayReleases } from '../src/classes/weekly-release.js';

const args = process.argv.slice(2), command = args[0] ?? 'interactive';
let state: State | undefined, prompt: ReturnType<typeof createInterface> | undefined;
const calls: CallEvidence[] = [];
const clean = (text: string) => text.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ');
const help = 'Open Book Monday classes.command, or run npm run classes:monday.\nNext weekly openings: npm run classes:monday -- next-releases\nRun one due slot: npm run classes:monday -- release-slot 17:10 (or 18:10)\nCloud sign-in without booking: npm run classes:monday -- cloud-login\nRead-only preview: npm run classes:monday -- preview YYYY-MM-DD\nInteractive review: npm run classes:monday -- interactive [YYYY-MM-DD]\nTimes: 17:10 and 18:10, Edinburgh Corstorphine, verified ages 3–5, £0 only.\nNo recurring schedule is activated.';
const secretFile = process.env.PAIOS_BOOKING_CREDENTIALS_FILE;
const requireDlMember = async (accessToken: string) => {
  const member = await new DavidLloydReadApi(accessToken).memberAccess();
  if (!member.memberReadAccepted || !member.homeClubMatchesCorstorphine || !member.classBookingRight) {
    throw new SafeError('DL_CLOUD_MEMBER_UNVERIFIED');
  }
};
async function requireCloudState() {
  const dir = process.env.PAIOS_STATE_DIR;
  if (!secretFile || !dir || !isAbsolute(dir) || !(await stat(join(dir, 'state.sqlite')).catch(() => undefined))?.isFile()) {
    throw new SafeError('CLOUD_SECRET_BINDING_AND_EXISTING_ATTEMPT_STORE_REQUIRED');
  }
  return secretFile;
}
async function loadVerifiedChild(vault: Vault): Promise<ChildBinding> {
  const schema = z.object({ encodedContactId: z.string().min(1), expectedFirstName: z.string().min(1) });
  const parsed = schema.safeParse(await vault.get('junior-self-service-child') ?? await vault.get('junior-now-1710-scope'));
  if (!parsed.success) throw new SafeError('MONDAY_VERIFIED_CHILD_BINDING_REQUIRED');
  return parsed.data;
}
try {
  if (['help', '--help', '-h'].includes(command)) { console.log(help); }
  else if (command === 'next-releases' && args.length === 1) {
    console.log(JSON.stringify(nextMondayReleases(Temporal.Now.instant()), null, 2));
  }
  else if (command === 'cloud-login-check' && args.length === 1) {
    if (process.env.LIVE_BOOKING_ENABLED === 'true') throw new SafeError('DISABLE_LIVE_BOOKING_BEFORE_CLOUD_LOGIN');
    const transient = new Map<string, unknown>();
    const vault: Vault = {
      get: async <T>(key: string) => transient.get(key) as T | undefined,
      set: async (key, value) => { transient.set(key, value); },
      delete: async key => { transient.delete(key); },
    };
    try {
      await loginDavidLloydFromEnvironment(process.env, vault, async token => {
        if (!token.refreshToken) throw new SafeError('DL_CLOUD_REFRESH_TOKEN_MISSING');
        await requireDlMember(token.accessToken);
      });
      const fresh = await loadDavidLloydTokens(vault, fetch, Date.now(), true);
      if (!fresh) throw new SafeError('DL_FRESH_TOKEN_UNVERIFIED');
      await requireDlMember(fresh.accessToken);
      console.log(JSON.stringify({ memberAuthenticationVerified: true, forcedRefreshVerified: true,
        signedIdentityVerified: false, credentialsPersisted: false, bookingWrites: 0 }));
    } finally { transient.clear(); }
  }
  else if (command === 'cloud-login' && args.length === 1) {
    if (process.env.LIVE_BOOKING_ENABLED === 'true') throw new SafeError('DISABLE_LIVE_BOOKING_BEFORE_CLOUD_LOGIN');
    const file = await requireCloudState();
    state = new State();
    const vault = await CloudBookingVault.open(file, state);
    const binding = await loadVerifiedChild(vault);
    const store = state;
    const result = await store.locked('scheduled-dl-client', async () => {
      if (['scheduled-dl-token-refresh', 'david-lloyd-own-client-registration'].some(key =>
        store.get<{ phase: string }>(key)?.phase === 'unknown')) throw new SafeError('DL_CLOUD_AUTH_RECONCILIATION_REQUIRED');
      await loginDavidLloydFromEnvironment(process.env, vault, async token => {
        if (!token.refreshToken) throw new SafeError('DL_CLOUD_REFRESH_TOKEN_MISSING');
        await requireDlMember(token.accessToken);
        const transport = new DirectClassTransport(token.accessToken, calls, fetch, { documentedHeaders: true });
        const associates = z.object({ members: z.array(z.object({ encodedContactId: z.string() })) })
          .safeParse(await transport.call('GET', '/members/me/associates'));
        if (!associates.success || associates.data.members.filter(member => member.encodedContactId === binding.encodedContactId).length !== 1) {
          throw new SafeError('DL_CLOUD_LINKED_CHILD_UNVERIFIED');
        }
      });
      if (store.get<{ phase: string }>('scheduled-dl-token-refresh')?.phase === 'declined') {
        store.set('scheduled-dl-token-refresh', { phase: 'verified', at: new Date().toISOString(), source: 'explicit-cloud-login' });
      }
      return { memberAuthenticationVerified: true, refreshAvailable: true, signedIdentityVerified: false, bookingWrites: 0, calendarWrites: 0 };
    });
    console.log(JSON.stringify(result));
  }
  else {
    if (!['interactive', 'preview', 'release-slot'].includes(command) || args.length > 2 || (command === 'preview' && !args[1])) throw new SafeError('MONDAY_COMMAND_INVALID');
    if (command === 'interactive' && (!process.stdin.isTTY || !process.stdout.isTTY)) throw new SafeError('MONDAY_INTERACTIVE_TERMINAL_REQUIRED');
    const release = command === 'release-slot' ? dueMondayRelease(Temporal.Now.instant(), args[1] ?? '') : undefined;
    let date = release?.date ?? args[1];
    if (command === 'interactive') {
      prompt = createInterface({ input: process.stdin, output: process.stdout });
      console.log('\nPAIOS — Monday junior classes\nEdinburgh Corstorphine · 17:10 and 18:10 · Europe/London\n');
      if (!date) {
        const today = Temporal.Now.plainDateISO('Europe/London');
        const next = today.add({ days: (8 - today.dayOfWeek) % 7 || 7 }).toString();
        date = (await prompt.question(`Monday date YYYY-MM-DD [${next}]: `)).trim() || next;
      }
    }
    mondayDate(date!);
    if (secretFile || process.platform !== 'darwin') await requireCloudState();
    state = new State();
    const vault = secretFile ? await CloudBookingVault.open(secretFile, state) : new KeychainVault();
    const binding = await loadVerifiedChild(vault);
    const token = await loadDavidLloydTokens(vault);
    if (!token) throw new SafeError('DL_REAUTHENTICATION_REQUIRED');
    const dlOnly = !!release && process.env.PAIOS_BOOKING_DL_ONLY === 'true';
    let family: { calendar: Awaited<ReturnType<typeof connectCalendar>>; id: string } | undefined;
    if (!dlOnly) {
      const calendar = await connectCalendar(vault, state), id = state.get<string>('family-calendar');
      if (!id) throw new SafeError('FAMILY_CALENDAR_REQUIRED');
      await calendar.assertFamily(id);
      family = { calendar, id };
    }
    const readTransport = new DirectClassTransport(token.accessToken, calls, fetch, { documentedHeaders: true });
    const conflictCount = async (start: string, end: string) => family ? (await family.calendar.busy(family.id, [], start, end)).length : 0;
    const now = () => Temporal.Now.instant();
    const deps: MondayRunDeps = { state, vault, now, transport: readTransport, conflictCount,
      liveEnabled: () => state!.get('live-booking-kill') !== true && (release ? process.env.LIVE_BOOKING_ENABLED === 'true' : process.env.LIVE_BOOKING_ENABLED !== 'false'),
      onResult: result => console.log(`\n${result.time}: confirmed${result.reused ? ' (existing reservation)' : ''}${result.familyCalendarReadback ? ' and Family calendar verified' : ''}.`),
      signedTransport: async scope => {
        const prior = state!.get<{ phase: string; codes?: string[] }>('david-lloyd-own-client-registration');
        if (release) {
          const acceptance = await vault.get<{ child: string; bookingKey: string }>('weekly-junior-write-proof');
          if (!secretFile || acceptance?.child !== binding.encodedContactId ||
            state!.get<{ phase: string }>(acceptance.bookingKey)?.phase !== 'confirmed') {
            throw new SafeError('MONDAY_CLOUD_DEPLOYMENT_VERIFICATION_REQUIRED');
          }
          const ready = await prepareScheduledClassClient(scope, vault, state!);
          return new DirectClassTransport(ready.token.accessToken, calls, fetch, { documentedHeaders: true, maxOccupancy: scope.maxOccupancy,
            signingHeaders: (method, path, body) => signingHeaders(ready.credentials, method, path, body) });
        }
        let recoverDeviceMismatch = false;
        if (prior?.phase === 'declined') {
          if (!prior.codes?.includes('device_mismatch')) throw new SafeError('DL_CLIENT_REGISTRATION_REAUTHORISATION_REQUIRED');
          console.log('\nThe API booking client needs reconnection. This starts a new API client login.\nIt may affect another signed-in device; that behaviour has not been tested.');
          recoverDeviceMismatch = (await prompt!.question('Type RECONNECT to authorise this recovery, or Enter to stop: ')).trim() === 'RECONNECT';
          if (!recoverDeviceMismatch) throw new SafeError('DL_CLIENT_REGISTRATION_REAUTHORISATION_REQUIRED');
        }
        if (prior?.phase === 'unknown') throw new SafeError('DL_CLIENT_REGISTRATION_RECONCILIATION_REQUIRED');
        const credentials = await ensureSigningCredentials(vault, state!);
        await registerOwnClient(credentials, token.accessToken, state!, fetch, { recoverDeviceMismatch });
        return new DirectClassTransport(token.accessToken, calls, fetch, { documentedHeaders: true, maxOccupancy: scope.maxOccupancy,
          signingHeaders: (method, path, body) => signingHeaders(credentials, method, path, body) });
      },
      mirror: async (scope, proof) => {
        if (!family) return false;
        const { calendar, id: familyId } = family;
        await calendar.putEvent(familyId, proof.key, { summary: `${scope.title} — confirmed`, location: 'David Lloyd Edinburgh Corstorphine',
          description: 'Confirmed junior class booking.', transparency: 'opaque',
          start: { dateTime: proof.start, timeZone: 'Europe/London' }, end: { dateTime: proof.end, timeZone: 'Europe/London' },
          extendedProperties: { private: { provider: 'david-lloyd', providerReference: proof.reference } } });
        const event = await calendar.getEvent(familyId, proof.key);
        if (event?.status === 'cancelled' || event?.transparency === 'transparent' ||
          event?.extendedProperties?.private?.providerReference !== proof.reference ||
          Date.parse(event?.start?.dateTime ?? '') !== Date.parse(proof.start) || Date.parse(event?.end?.dateTime ?? '') !== Date.parse(proof.end)) throw new SafeError('JUNIOR_CALENDAR_READBACK_FAILED');
        const succeeded = (call: CallEvidence) => call.method === 'POST' && typeof call.status === 'number' && call.status >= 200 && call.status < 300;
        if (calls.some(c => succeeded(c) && c.operation.endsWith('/' + scope.courseInstanceId + '/hold')) &&
          calls.some(c => succeeded(c) && c.operation.includes('/prepare-for-payment?'))) {
          await vault.set('weekly-junior-write-proof', { child: scope.encodedContactId, bookingKey: juniorBookingKey(scope) });
        }
      } };
    if (release) {
      const results = await executeDueMondayRelease(release.time, binding, deps);
      console.log(JSON.stringify({ date: release.date, results }, null, 2));
    } else {
      const review = await reviewMondayClasses(date!, binding, { transport: readTransport, conflictCount, now });
      if (command === 'preview') console.log(JSON.stringify(publicMondayReview(review), null, 2));
      else {
        console.log(`\n${clean(binding.expectedFirstName)} — Monday ${date}\n`);
        for (const slot of review.slots) {
          console.log(`${slot.time}${slot.endTime ? '–' + slot.endTime : ''}  ${clean(slot.title ?? 'No unique matching class')}`);
          console.log(`  ${slot.status === 'confirmed' ? 'Already confirmed — reuse reservation and sync Family' : slot.status === 'ready' ? `Ready · £0 · ${slot.spaces} places currently shown` : 'Blocked: ' + slot.reasons.join('; ')}`);
        }
        if (review.slots.some(s => s.status === 'blocked')) console.log('\nNothing submitted. Resolve the displayed blocker, then preview again.');
        else {
          console.log('\nThis confirms these two exact classes. Existing reservations are reused.\nNew bookings are limited to £0; no waitlists, substitutions or cancellations.');
          const answer = (await prompt!.question(`Type BOOK ${date} to book/sync, or press Enter to exit: `)).trim();
          if (answer !== `BOOK ${date}`) console.log('Exited without booking or calendar changes.');
          else {
            await executeMondayReview(review, answer, deps);
            console.log('\nNo recurring schedule is active.');
          }
        }
      }
    }
  }
} catch (error) {
  console.error(`\nStopped: ${safeMessage(error)}\nDo not retry an uncertain booking; existing results are reconciled on the next run.`);
  process.exitCode = 1;
} finally {
  if (state) state.set('monday-control-last-evidence', { checkedAt: new Date().toISOString(), command,
    bookingMutationsThisRun: calls.filter(c => c.method !== 'GET').length, calls, scheduleManagedExternally: command === 'release-slot', thisCommandActivatesRecurrence: false });
  prompt?.close(); state?.close();
}
