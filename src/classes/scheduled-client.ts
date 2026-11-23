import { Temporal } from '@js-temporal/polyfill';
import { z } from 'zod';
import type { Vault } from '../security/vault.js';
import type { State } from '../state.js';
import { SafeError } from '../security/errors.js';
import { DL_TOKEN_KEY, dlTokensSchema, loadDavidLloydTokens } from '../investigation/david-lloyd-auth.js';
import { DavidLloydReadApi } from '../investigation/david-lloyd-api.js';
import { ensureSigningCredentials, loadSigningCredentials, registerOwnClient } from '../investigation/david-lloyd-signing.js';
import { juniorScopeSchema, type JuniorScope } from './junior-booking.js';
import { dueMondayRelease } from './weekly-release.js';

export const weeklyAuthPolicyKey = 'weekly-monday-auth-policy';
export const weeklyAuthPolicySchema = z.object({
  enabled: z.literal(true), source: z.literal('explicit-user-cloud-weekly-fresh-token-and-own-device'),
  approvedAt: z.iso.datetime(), child: z.string().min(1), siteId: z.literal(42),
  forceTokenRefresh: z.literal(true), recoverDeviceMismatch: z.literal(true), maxFeePence: z.literal(0),
}).strict();
const refreshKey = 'scheduled-dl-token-refresh';
type Dependencies = { loadTokens?: typeof loadDavidLloydTokens; http?: typeof fetch };

/** Runs only after read-only reconciliation finds a genuinely needed approved release-slot write. */
export async function prepareScheduledClassClient(input: JuniorScope, vault: Vault, state: State,
  deps: Dependencies = {}, now = Date.now()) {
  const scope = juniorScopeSchema.parse(input);
  const at = Temporal.Instant.fromEpochMilliseconds(now);
  const policy = weeklyAuthPolicySchema.safeParse(await vault.get(weeklyAuthPolicyKey));
  if (!policy.success || policy.data.child !== scope.encodedContactId || Date.parse(policy.data.approvedAt) > now) {
    throw new SafeError('MONDAY_STANDING_AUTH_APPROVAL_REQUIRED');
  }
  if (scope.source !== 'weekly-monday-release' || scope.rebooking || scope.siteId !== 42 ||
    !['17:10', '18:10'].includes(scope.startTime) || scope.maxFeePence !== 0 ||
    dueMondayRelease(at, scope.startTime).date !== scope.date ||
    Temporal.Instant.compare(at, Temporal.Instant.from(scope.approvedAt)) < 0 ||
    Temporal.Instant.compare(at, Temporal.Instant.from(scope.expiresAt)) >= 0) throw new SafeError('MONDAY_SCHEDULED_AUTH_SCOPE_INVALID');
  if (state.get('live-booking-kill') === true) throw new SafeError('JUNIOR_LIVE_DISABLED');
  const proof = await vault.get<{ child: string; bookingKey: string }>('weekly-junior-write-proof');
  if (proof?.child !== scope.encodedContactId || state.get<{ phase: string }>(proof.bookingKey)?.phase !== 'confirmed') {
    throw new SafeError('MONDAY_CONTROLLED_JUNIOR_PROOF_REQUIRED');
  }
  return prepareOwnClassClient(scope, vault, state, deps, now, true);
}

/** Called after the user confirms the displayed exact class in the local David Lloyd control. */
export async function prepareReviewedClassClient(input: JuniorScope, vault: Vault, state: State,
  deps: Dependencies = {}, now = Date.now()) {
  const scope = juniorScopeSchema.parse(input), at = Temporal.Instant.fromEpochMilliseconds(now);
  if (!['self-service-exact-session-review', 'explicit-user-rebook-cancelled-class'].includes(scope.source) || scope.siteId !== 42 ||
    !['17:10', '18:10'].includes(scope.startTime) ||
    Temporal.Instant.compare(at, Temporal.Instant.from(scope.approvedAt)) < 0 ||
    Temporal.Instant.compare(at, Temporal.Instant.from(scope.expiresAt)) >= 0) throw new SafeError('MONDAY_REVIEWED_AUTH_SCOPE_INVALID');
  return prepareOwnClassClient(scope, vault, state, deps, now, false);
}

export async function verifyCloudClassClient(child: string, vault: Vault, state: State, deps: Dependencies = {}, now = Date.now()) {
  const policy = weeklyAuthPolicySchema.parse(await vault.get(weeklyAuthPolicyKey));
  const proof = z.object({ child: z.string(), bookingKey: z.string() }).parse(await vault.get('weekly-junior-write-proof'));
  if (policy.child !== child || proof.child !== child || Date.parse(policy.approvedAt) > now ||
    state.get<{ phase: string }>(proof.bookingKey)?.phase !== 'confirmed') throw new SafeError('MONDAY_CONTROLLED_JUNIOR_PROOF_REQUIRED');
  const at = Temporal.Instant.fromEpochMilliseconds(now).toZonedDateTimeISO('Europe/London');
  const ready = await prepareOwnClassClient({ date: at.toPlainDate().toString(), startTime: at.toPlainTime().toString({ smallestUnit: 'minute' }) },
    vault, state, deps, now, false);
  state.set('cloud-signed-acceptance', { at: ready.evidence.at, identityVerified: true, forcedTokenRefresh: true });
  return ready.evidence;
}

async function prepareOwnClassClient(scope: Pick<JuniorScope, 'date' | 'startTime'>, vault: Vault, state: State, deps: Dependencies,
  now: number, standingApprovalUsed: boolean) {
  const http = deps.http ?? fetch;
  const at = Temporal.Instant.fromEpochMilliseconds(now);
  if (state.get('live-booking-kill') === true) throw new SafeError('JUNIOR_LIVE_DISABLED');
  return state.locked('scheduled-dl-client', async () => {
    const prior = state.get<{ phase: string; codes?: string[] }>('david-lloyd-own-client-registration');
    if (prior?.phase === 'unknown') throw new SafeError('DL_CLIENT_REGISTRATION_RECONCILIATION_REQUIRED');
    if (prior?.phase !== 'registered' && !(prior?.phase === 'declined' && prior.codes?.includes('device_mismatch'))) {
      throw new SafeError('DL_SCHEDULED_OWN_CLIENT_BINDING_REQUIRED');
    }
    const refresh = state.get<{ phase: string }>(refreshKey);
    if (refresh?.phase === 'unknown') throw new SafeError('DL_SCHEDULED_REFRESH_RECONCILIATION_REQUIRED');
    if (refresh?.phase === 'declined') throw new SafeError('DL_REAUTHENTICATION_REQUIRED');
    const stored = dlTokensSchema.safeParse(await vault.get(DL_TOKEN_KEY));
    if (!stored.success || !stored.data.refreshToken) throw new SafeError('DL_REAUTHENTICATION_REQUIRED');
    // Require the persistent, independently provisioned PAIOS identity. Never replace it with a fresh random device.
    const own = await loadSigningCredentials(vault);
    if (!own.sessionId) throw new SafeError('DL_SCHEDULED_OWN_CLIENT_BINDING_REQUIRED');
    state.set(refreshKey, { phase: 'unknown', at: at.toString(), date: scope.date, time: scope.startTime });
    let token: Awaited<ReturnType<typeof loadDavidLloydTokens>>;
    try {
      token = await (deps.loadTokens ?? loadDavidLloydTokens)(vault, http, now, true);
    } catch (e) {
      if (e instanceof SafeError && /^DL_REFRESH_HTTP_4\d\d$/.test(e.code)) state.set(refreshKey, { phase: 'declined', at: at.toString() });
      throw e;
    }
    if (!token || token.obtainedAt !== now || token.expiresAt <= now + 60000) throw new SafeError('DL_FRESH_TOKEN_UNVERIFIED');
    state.set(refreshKey, { phase: 'verified', at: at.toString() });
    const member = await new DavidLloydReadApi(token.accessToken, http).memberAccess();
    if (!member.memberReadAccepted || !member.homeClubMatchesCorstorphine || !member.classBookingRight) throw new SafeError('DL_SCHEDULED_MEMBER_UNVERIFIED');
    const credentials = await ensureSigningCredentials(vault, state, http, now);
    if (credentials.clientId !== own.clientId || credentials.sessionId !== own.sessionId) throw new SafeError('DL_OWN_CLIENT_IDENTITY_CHANGED');
    let recoveredMismatch = prior.phase === 'declined';
    try {
      await registerOwnClient(credentials, token.accessToken, state, http,
        { identityOnly: !recoveredMismatch, recoverDeviceMismatch: recoveredMismatch });
    } catch (e) {
      const declined = state.get<{ phase: string; codes?: string[] }>('david-lloyd-own-client-registration');
      if (recoveredMismatch || !(e instanceof SafeError) || e.code !== 'DL_CLIENT_REGISTRATION_HTTP_400' ||
        declined?.phase !== 'declined' || !declined.codes?.includes('device_mismatch')) throw e;
      recoveredMismatch = true;
      await registerOwnClient(credentials, token.accessToken, state, http, { recoverDeviceMismatch: true });
    }
    const evidence = { at: at.toString(), date: scope.date, time: scope.startTime, forcedTokenRefresh: true,
      ownDeviceIdentityPreserved: true, ownSessionPreserved: true, recoveredMismatch, identityVerified: true,
      bookingWrites: 0, standingApprovalUsed };
    state.set(standingApprovalUsed ? 'scheduled-client-preflight-last-evidence' : 'reviewed-client-preflight-last-evidence', evidence);
    return { token, credentials, evidence };
  });
}
