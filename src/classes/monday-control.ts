import { Temporal } from '@js-temporal/polyfill';
import { z } from 'zod';
import { SafeError, safeMessage } from '../security/errors.js';
import type { Vault } from '../security/vault.js';
import type { State } from '../state.js';
import type { ClassTransport } from './controlled-booking.js';
import { bookJuniorClass, juniorBaseBookingKey, juniorBookingKey, juniorScopeSchema, previousJuniorBookingKey, sameJuniorReservationReference, type JuniorScope } from './junior-booking.js';
import { dueMondayRelease, mondayTimes as times, type MondayTime } from './weekly-release.js';

type Target = Omit<JuniorScope, 'source' | 'approvedAt' | 'expiresAt'>;
export type ChildBinding = { encodedContactId: string; expectedFirstName: string };
export type MondaySlot = { time: string; title?: string; endTime?: string; target?: Target;
  status: 'ready' | 'confirmed' | 'blocked'; reasons: string[]; spaces?: number; release?: string };
export type MondayReview = { date: string; checkedAt: string; childFirstName: string; slots: MondaySlot[] };
type ReadDeps = { transport: ClassTransport; now: () => Temporal.Instant;
  conflictCount: (start: string, end: string) => Promise<number>; rebookingState?: State };
function parse<T>(schema: z.ZodType<T>, value: unknown, stage: string): T {
  const result = schema.safeParse(value);
  if (!result.success) throw new SafeError(`MONDAY_${stage}_RESPONSE_INVALID`);
  return result.data;
}
export function mondayDate(value: string) {
  let date: Temporal.PlainDate;
  try { date = Temporal.PlainDate.from(value); } catch { throw new SafeError('MONDAY_DATE_INVALID'); }
  if (date.toString() !== value || date.dayOfWeek !== 1) throw new SafeError('MONDAY_DATE_REQUIRED');
  return date;
}
const memberSchema = z.object({ homeClubSiteId: z.number(), canBookClasses: z.boolean(), currentMembershipStatus: z.string() });
const childSchema = memberSchema.extend({ encodedContactId: z.string(), fullName: z.string(), dateOfBirth: z.string(),
  canBookFor: z.boolean(), isAdultMember: z.boolean(), peakBookingsAllowed: z.boolean() });
const sessionSchema = z.object({ siteId: z.number(), courseId: z.number().int().positive(), courseInstanceId: z.number().int().positive(),
  date: z.string(), startTime: z.string(), name: z.string().min(1).max(200), duration: z.number(),
  minAge: z.number().nullish(), maxAge: z.number().nullish(), standardPrice: z.number().nullish(),
  standardPriceDecimal: z.number().nullish(), status: z.string().optional(), usesStations: z.boolean().optional(), isPartOfACourse: z.boolean().optional() });
const bookingSchema = z.object({ siteId: z.number(), bookedMemberEncodedContactId: z.string(), status: z.string(),
  bookingReference: z.string(), date: z.string(), startTime: z.string(), duration: z.number(), type: z.string(),
  details: z.object({ courseInstanceId: z.number().optional() }).optional() });

function inspectPreviousBooking(state: State, target: Target, cancelled: Array<z.infer<typeof bookingSchema>>): string | undefined {
  const base = juniorBaseBookingKey(target), active = state.get<string>(base + '-active-generation') ?? base;
  const prior = state.get<{ phase: string; reference?: string }>(active);
  if (active === base && !prior) {
    return cancelled.length ? 'David Lloyd shows an earlier cancellation without a verified PAIOS record' : undefined;
  }
  const generation = active === base ? 1 : Number(active.match(new RegExp('^' + base + '-rebook-([1-9][0-9]*)$'))?.[1]) + 1;
  const reference = prior?.reference;
  if (!reference || prior.phase !== 'confirmed' || generation < 1 || generation > 100 || !Number.isInteger(generation) ||
    cancelled.filter(booking => sameJuniorReservationReference(reference, booking.bookingReference)).length !== 1) {
    return 'The previous booking needs to be verified before booking this class again';
  }
  const rebooking = { generation, previousReference: reference };
  if (state.get(juniorBookingKey({ ...target, rebooking }))) return 'An earlier rebooking attempt needs verification';
  target.rebooking = rebooking;
}

/** GET-only discovery. Names are descriptive; provider age metadata selects candidates. */
export async function reviewMondayClasses(value: string, binding: ChildBinding, deps: ReadDeps, onlyTime?: MondayTime): Promise<MondayReview> {
  const date = mondayDate(value), now = deps.now(), api = deps.transport;
  const member = parse(memberSchema, await api.call('GET', '/members/me'), 'MEMBER');
  const associates = parse(z.object({ members: z.array(childSchema) }), await api.call('GET', '/members/me/associates'), 'ASSOCIATES');
  const children = associates.members.filter(c => c.encodedContactId === binding.encodedContactId);
  const child = children[0];
  if (children.length !== 1 || !child || child.fullName.trim().split(/\s+/)[0]?.toLowerCase() !== binding.expectedFirstName.toLowerCase() ||
    child.isAdultMember || !child.canBookFor || !child.canBookClasses || !child.peakBookingsAllowed ||
    child.currentMembershipStatus !== 'ACTIVE' || child.homeClubSiteId !== 42 ||
    member.homeClubSiteId !== 42 || !member.canBookClasses || member.currentMembershipStatus !== 'ACTIVE') throw new SafeError('JUNIOR_MEMBER_INELIGIBLE');
  let age: number;
  try { age = Temporal.PlainDate.from(child.dateOfBirth.slice(0, 10)).until(date, { largestUnit: 'years' }).years; }
  catch { throw new SafeError('JUNIOR_MEMBER_INELIGIBLE'); }
  if (age < 3 || age > 5) throw new SafeError('JUNIOR_MEMBER_INELIGIBLE');
  const timetable = parse(z.object({ sessionsDetails: z.array(sessionSchema).max(10000) }),
    await api.call('GET', '/clubs/42/sessions/timetable'), 'TIMETABLE').sessionsDetails;
  const childBookings = parse(z.object({ bookings: z.array(bookingSchema) }),
    await api.call('GET', '/members/me/bookings?include-others-i-can-book-for'), 'BOOKINGS').bookings
    .filter(b => b.bookedMemberEncodedContactId === binding.encodedContactId);
  const bookings = childBookings.filter(b => b.status !== 'cancelled');
  const occupancy = parse(z.object({ sessionsOccupancy: z.array(z.object({ courseInstanceId: z.number(),
    currentOccupancy: z.number().nullish(), maxOccupancy: z.number().nullish() })) }),
    await api.call('GET', '/clubs/42/sessions/occupancy'), 'OCCUPANCY').sessionsOccupancy;
  const slots: MondaySlot[] = [];
  for (const time of times) {
    if (onlyTime && time !== onlyTime) continue;
    const matches = timetable.filter(s => s.siteId === 42 && s.date === value && s.startTime === time && s.minAge === 3 && s.maxAge === 5);
    if (matches.length !== 1) {
      slots.push({ time, status: 'blocked', reasons: [matches.length ? 'More than one age 3–5 class: choose in the official app' : 'No verified age 3–5 class at this time'] });
      continue;
    }
    const listed = matches[0]!, session = parse(sessionSchema, await api.call('GET', `/clubs/42/sessions/${listed.courseInstanceId}`), 'SESSION');
    if (JSON.stringify(session) !== JSON.stringify(listed)) throw new SafeError('MONDAY_TIMETABLE_CHANGED_REVIEW_AGAIN');
    if (!Number.isSafeInteger(session.duration) || session.duration <= 0 || session.duration > 120) throw new SafeError('MONDAY_DURATION_UNSUPPORTED');
    const start = date.toZonedDateTime({ timeZone: 'Europe/London', plainTime: time }), end = start.add({ minutes: session.duration });
    const release = date.subtract({ days: 9 }).toZonedDateTime({ timeZone: 'Europe/London', plainTime: time }).toInstant();
    const counts = occupancy.filter(o => o.courseInstanceId === session.courseInstanceId), count = counts[0];
    const validCapacity = counts.length === 1 && count?.maxOccupancy != null && Number.isSafeInteger(count.maxOccupancy) && count.maxOccupancy > 0 &&
      count.currentOccupancy != null && Number.isSafeInteger(count.currentOccupancy) && count.currentOccupancy >= 0;
    const existing = bookings.filter(b => b.details?.courseInstanceId === session.courseInstanceId);
    const confirmed = existing.length === 1 && existing[0]!.status === 'confirmed' && !!existing[0]!.bookingReference &&
      existing[0]!.siteId === 42 && existing[0]!.date === value && existing[0]!.startTime === time &&
      existing[0]!.duration === session.duration && existing[0]!.type === 'session';
    const reasons: string[] = [];
    if (session.status !== 'active' || session.usesStations !== false || session.isPartOfACourse !== false) reasons.push('Unsupported or inactive class');
    if (session.standardPrice !== 0 || session.standardPriceDecimal !== 0) reasons.push('Price is not verified as £0');
    if (!validCapacity) reasons.push('Capacity is unverified');
    if (existing.length && !confirmed) reasons.push('Existing provider result needs reconciliation');
    if (!confirmed) {
      if (Temporal.Instant.compare(now, release) < 0) reasons.push('Booking release has not opened');
      if (Temporal.Instant.compare(now, start.toInstant()) >= 0) reasons.push('Class has already started');
      if (count?.currentOccupancy != null && count.maxOccupancy != null && count.currentOccupancy >= count.maxOccupancy) reasons.push('Class is full');
      const overlap = bookings.some(b => {
        const other = Temporal.PlainDate.from(b.date).toZonedDateTime({ timeZone: 'Europe/London', plainTime: b.startTime });
        return Temporal.Instant.compare(other.toInstant(), end.toInstant()) < 0 &&
          Temporal.Instant.compare(start.toInstant(), other.add({ minutes: b.duration }).toInstant()) < 0;
      });
      if (overlap) reasons.push('Child has another overlapping reservation');
      if (await deps.conflictCount(start.toInstant().toString(), end.toInstant().toString())) reasons.push('Family calendar conflict');
    }
    const target: Target | undefined = validCapacity ? { siteId: 42, date: value, startTime: time, title: session.name,
      durationMinutes: session.duration, courseId: session.courseId, courseInstanceId: session.courseInstanceId,
      encodedContactId: binding.encodedContactId, expectedFirstName: binding.expectedFirstName,
      minAge: 3, maxAge: 5, maxOccupancy: count!.maxOccupancy!, maxFeePence: 0 } : undefined;
    if (target && !confirmed && deps.rebookingState) {
      const cancelled = childBookings.filter(b => b.status === 'cancelled' && b.type === 'session' && b.siteId === target.siteId &&
        b.date === target.date && b.startTime === target.startTime && b.duration === target.durationMinutes &&
        b.details?.courseInstanceId === target.courseInstanceId);
      const issue = inspectPreviousBooking(deps.rebookingState, target, cancelled);
      if (issue) reasons.push(issue);
    }
    slots.push({ time, title: session.name, endTime: end.toPlainTime().toString({ smallestUnit: 'minute' }), target,
      status: reasons.length ? 'blocked' : confirmed ? 'confirmed' : 'ready', reasons,
      spaces: count?.maxOccupancy != null && count.currentOccupancy != null ? Math.max(0, count.maxOccupancy - count.currentOccupancy) : undefined,
      release: release.toString() });
  }
  return { date: value, checkedAt: now.toString(), childFirstName: binding.expectedFirstName, slots };
}

/** Safe to print/save: no member IDs, references, private approval or credentials. */
export function publicMondayReview(review: MondayReview) {
  return { date: review.date, checkedAt: review.checkedAt, timezone: 'Europe/London', club: 'Edinburgh Corstorphine',
    slots: review.slots.map(({ target: _private, ...slot }) => slot), bookingMutations: 0, recurrenceEnabled: false };
}
function sameTarget(scope: JuniorScope, target: Target) {
  return Object.entries(target).every(([key, value]) => key === 'rebooking'
    ? scope.rebooking?.generation === target.rebooking?.generation && scope.rebooking?.previousReference === target.rebooking?.previousReference
    : scope[key as keyof JuniorScope] === value);
}

export type MondayResult = { time: string; title: string; confirmed: boolean; familyCalendarReadback: boolean; reused: boolean };
export type MondayRunDeps = ReadDeps & { state: State; vault: Vault; liveEnabled: () => boolean;
  signedTransport: (scope: JuniorScope) => Promise<ClassTransport>;
  mirror: (scope: JuniorScope, proof: Awaited<ReturnType<typeof bookJuniorClass>>) => Promise<void | false>;
  onResult?: (result: MondayResult) => void };

/** Exact reviewed approval only. Sequential: stop after any uncertain provider/calendar outcome. */
export async function executeMondayReview(review: MondayReview, confirmation: string, deps: MondayRunDeps) {
  mondayDate(review.date);
  if (confirmation !== `BOOK ${review.date}`) throw new SafeError('MONDAY_EXACT_CONFIRMATION_REQUIRED');
  const now = deps.now();
  const age = now.epochMilliseconds - Temporal.Instant.from(review.checkedAt).epochMilliseconds;
  if (age < 0 || age > 600000) throw new SafeError('MONDAY_REVIEW_EXPIRED');
  if (review.slots.length !== 2 || review.slots.some((s, i) => s.time !== times[i] || s.status === 'blocked' || !s.target)) throw new SafeError('MONDAY_REVIEW_BLOCKED');
  return executeReviewedSlots(review, deps, now, 'self-service-exact-session-review');
}

/** The numbered command is the user's confirmation of the same displayed review. */
export async function executeMondaySelection(review: MondayReview, selection: string, deps: MondayRunDeps) {
  mondayDate(review.date);
  const now = deps.now();
  const age = now.epochMilliseconds - Temporal.Instant.from(review.checkedAt).epochMilliseconds;
  if (age < 0 || age > 600000) throw new SafeError('MONDAY_REVIEW_EXPIRED');
  if (review.slots.length !== 2 || review.slots.some((slot, i) => slot.time !== times[i])) throw new SafeError('MONDAY_REVIEW_BLOCKED');
  const selectable = review.slots.filter(slot => slot.status === 'ready' && !!slot.target);
  const slots = selection === 'both' && selectable.length === 2 && selectable.every(slot => !slot.target?.rebooking) ? selectable
    : selectable.filter(slot => selection === `${slot.target?.rebooking ? 'rebook ' : ''}${times.indexOf(slot.time as MondayTime) + 1}`);
  if (!slots.length) throw new SafeError('MONDAY_SELECTION_NOT_AVAILABLE');
  return executeReviewedSlots({ ...review, slots }, deps, now, 'self-service-exact-session-review');
}

export async function executeDueMondayRelease(time: MondayTime, binding: ChildBinding, deps: MondayRunDeps) {
  const release = dueMondayRelease(deps.now(), time);
  const review = await reviewMondayClasses(release.date, binding, deps, time);
  const slot = review.slots[0];
  if (!slot?.target || slot.status === 'blocked') {
    throw new SafeError('MONDAY_RELEASE_BLOCKED: ' + (slot?.reasons.join(', ') || 'slot unverified'));
  }
  const withinRelease = () => Temporal.Instant.compare(deps.now(), Temporal.Instant.from(release.deadline)) <= 0 &&
    Temporal.Instant.compare(deps.now(), Temporal.Instant.from(release.opens)) >= 0;
  if (!withinRelease()) throw new SafeError('MONDAY_SLOT_NOT_DUE');
  return executeReviewedSlots(review, { ...deps, liveEnabled: () => withinRelease() && deps.liveEnabled() },
    deps.now(), 'weekly-monday-release');
}

function executeReviewedSlots(review: MondayReview, deps: MondayRunDeps, now: Temporal.Instant, source: JuniorScope['source']) {
  const evidenceKey = source === 'weekly-monday-release' ? 'monday-weekly-last-run' : 'monday-self-service-last-run';
  return deps.state.locked('monday-self-service', async () => {
    const results: MondayResult[] = [];
    deps.state.set(evidenceKey, { date: review.date, startedAt: now.toString(), status: 'started', results });
    try {
      for (const slot of review.slots) {
        const target = slot.target!, baseKey = juniorBaseBookingKey(target);
        const active = deps.state.get<string>(baseKey + '-active-generation') ?? baseKey;
        if (active !== baseKey && (!new RegExp('^' + baseKey + '-rebook-[1-9][0-9]*$').test(active) || !deps.state.get(active))) throw new SafeError('MONDAY_PRIOR_APPROVAL_RECONCILIATION_REQUIRED');
        const key = target.rebooking ? juniorBookingKey(target) : active, vaultKey = `${key}-scope`;
        if (target.rebooking && (source !== 'self-service-exact-session-review' || (active !== key && active !== previousJuniorBookingKey(target)))) {
          throw new SafeError('MONDAY_PRIOR_APPROVAL_RECONCILIATION_REQUIRED');
        }
        let scope: JuniorScope;
        if (deps.state.get(key)) {
          const saved = [await deps.vault.get(vaultKey), await deps.vault.get(`junior-now-${slot.time.replace(':', '')}-scope`)];
          const candidates = saved.map(s => juniorScopeSchema.safeParse(s)).filter(s => s.success).map(s => s.data!);
          const found = candidates.find(s => sameTarget(s, target) && juniorBookingKey(s) === key);
          if (!found) throw new SafeError('MONDAY_PRIOR_APPROVAL_RECONCILIATION_REQUIRED');
          scope = found;
        } else {
          scope = juniorScopeSchema.parse({ ...target, source: target.rebooking ? 'explicit-user-rebook-cancelled-class' : source, approvedAt: now.toString(),
            expiresAt: now.add({ minutes: 15 }).toString() });
          await deps.vault.set(vaultKey, scope);
        }
        const base = { state: deps.state, now: deps.now, conflictCount: deps.conflictCount };
        let proof;
        try { proof = await bookJuniorClass(scope, { ...base, transport: deps.transport, liveEnabled: () => false }); }
        catch (error) {
          if (!(error instanceof SafeError) || error.code !== 'JUNIOR_LIVE_DISABLED') throw error;
          if (!deps.liveEnabled()) throw new SafeError('JUNIOR_LIVE_DISABLED');
          proof = await bookJuniorClass(scope, { ...base, transport: await deps.signedTransport(scope), liveEnabled: deps.liveEnabled });
        }
        const familyCalendarReadback = (await deps.mirror(scope, proof)) !== false;
        const result = { time: slot.time, title: scope.title, confirmed: true, familyCalendarReadback, reused: slot.status === 'confirmed' };
        results.push(result);
        deps.state.set(evidenceKey, { date: review.date, startedAt: now.toString(), status: results.length === review.slots.length ? 'confirmed' : 'partial', results });
        deps.onResult?.(result);
      }
    } catch (error) {
      deps.state.set(evidenceKey, { date: review.date, startedAt: now.toString(), status: 'stopped', reason: safeMessage(error), results });
      throw error;
    }
    return results;
  });
}
