import { createHash } from 'node:crypto';
import { Temporal } from '@js-temporal/polyfill';
import { z } from 'zod';
import { SafeError } from '../security/errors.js';
import type { State } from '../state.js';
import type { ClassTransport } from './controlled-booking.js';

const instant = z.string().refine(s => { try { Temporal.Instant.from(s); return true; } catch { return false; } });
const date = z.string().regex(/^\d{4}-\d{2}-\d{2}$/).refine(s => { try { Temporal.PlainDate.from(s); return true; } catch { return false; } });
export const juniorScopeSchema = z.object({
  siteId: z.number().int().positive(), date, startTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
  title: z.string().min(1).max(200), durationMinutes: z.number().int().positive().max(120),
  courseId: z.number().int().positive(), courseInstanceId: z.number().int().positive(),
  encodedContactId: z.string().min(1), expectedFirstName: z.string().min(1),
  minAge: z.literal(3), maxAge: z.literal(5), maxOccupancy: z.number().int().positive(),
  maxFeePence: z.literal(0), source: z.enum(['explicit-user-book-both-now-including-football', 'self-service-exact-session-review', 'weekly-monday-release', 'explicit-user-rebook-cancelled-class']),
  approvedAt: instant, expiresAt: instant,
  rebooking: z.object({ generation: z.number().int().min(1).max(100), previousReference: z.string().min(1).max(2000) }).strict().optional(),
}).strict().refine(s => !!s.rebooking === (s.source === 'explicit-user-rebook-cancelled-class'));
export type JuniorScope = z.infer<typeof juniorScopeSchema>;
type RecordState = { phase: 'unknown' | 'basket' | 'held' | 'completed' | 'confirmed'; pending?: string;
  purchaseId?: number; classBookingId?: number; heldReference?: string; reference?: string; approvalDigest: string };
type BookingIdentity = Pick<JuniorScope, 'siteId' | 'encodedContactId' | 'courseInstanceId' | 'date' | 'startTime' | 'rebooking'>;
export const juniorBaseBookingKey = (s: BookingIdentity) => 'junior-class-' + createHash('sha256')
  .update(JSON.stringify([s.siteId, s.encodedContactId, s.courseInstanceId, s.date, s.startTime])).digest('hex');
export const juniorBookingKey = (s: BookingIdentity) => juniorBaseBookingKey(s) + (s.rebooking ? `-rebook-${s.rebooking.generation}` : '');
export const previousJuniorBookingKey = (s: BookingIdentity) => s.rebooking
  ? juniorBaseBookingKey(s) + (s.rebooking.generation > 1 ? `-rebook-${s.rebooking.generation - 1}` : '') : undefined;
/** Native cancellation may return the series reference while confirmation adds one numeric instance suffix. */
export function sameJuniorReservationReference(a: string, b: string) {
  if (a === b) return true;
  const [short, long] = a.length < b.length ? [a, b] : [b, a];
  return long.startsWith(short + '/') && /^\d+$/.test(long.slice(short.length + 1));
}
const approvalDigest = (s: JuniorScope) => createHash('sha256').update(JSON.stringify(s)).digest('hex');
function parse<T>(schema: z.ZodType<T>, raw: unknown): T {
  const value = schema.safeParse(raw); if (!value.success) throw new SafeError('JUNIOR_RESPONSE_INVALID'); return value.data;
}
const bookingSchema = z.object({ siteId: z.number().int(), bookedMemberEncodedContactId: z.string(),
  bookingReference: z.string().min(1), date: z.string(), startTime: z.string(), duration: z.number().positive(),
  status: z.string(), type: z.string(), details: z.object({ courseInstanceId: z.number().int().optional() }).optional() });
function bounds(s: Pick<JuniorScope, 'date' | 'startTime' | 'durationMinutes'>) {
  const start = Temporal.PlainDate.from(s.date).toZonedDateTime({ timeZone: 'Europe/London', plainTime: s.startTime });
  return { start: start.toInstant().toString(), end: start.add({ minutes: s.durationMinutes }).toInstant().toString() };
}
export type JuniorDependencies = { state: State; transport: ClassTransport; now: () => Temporal.Instant;
  liveEnabled: () => boolean; conflictCount: (start: string, end: string) => Promise<number> };

/** Approved free junior non-station class. No cancel, waitlist, station or charged-payment branch. */
export async function bookJuniorClass(input: JuniorScope, deps: JuniorDependencies) {
  const scope = parse(juniorScopeSchema, input), key = juniorBookingKey(scope), interval = bounds(scope);
  return deps.state.locked(juniorBaseBookingKey(scope), async () => {
    let record = deps.state.get<RecordState>(key);
    const prior = !!record;
    if (record && record.approvalDigest !== approvalDigest(scope)) throw new SafeError('JUNIOR_APPROVAL_CHANGED_RECONCILE');
    const previousKey = previousJuniorBookingKey(scope), lineageKey = key + '-rebooking-lineage';
    if (scope.rebooking) {
      const previous = deps.state.get<RecordState>(previousKey!);
      if (previous?.phase !== 'confirmed' || previous.reference !== scope.rebooking.previousReference) {
        throw new SafeError('JUNIOR_REBOOK_PRIOR_PROOF_REQUIRED');
      }
      if (record) {
        const lineage = deps.state.get<{ previousKey: string; previousReference: string; approvalDigest: string; providerCancellationVerified: boolean }>(lineageKey);
        if (!lineage || lineage.previousKey !== previousKey || lineage.previousReference !== scope.rebooking.previousReference ||
          lineage.approvalDigest !== approvalDigest(scope) || lineage.providerCancellationVerified !== true) {
          throw new SafeError('JUNIOR_REBOOK_LINEAGE_REQUIRED');
        }
      }
    }
    const api = deps.transport;
    async function readBookings(includeCancelledTarget = false) {
      const raw = parse(z.object({ bookings: z.array(z.record(z.string(), z.unknown())) }),
        await api.call('GET', '/members/me/bookings?include-others-i-can-book-for'));
      return raw.bookings.filter(b => b.bookedMemberEncodedContactId === scope.encodedContactId &&
        (b.status !== 'cancelled' || includeCancelledTarget && (b.details as {courseInstanceId?: number} | undefined)?.courseInstanceId === scope.courseInstanceId))
        .map(b => parse(bookingSchema, b));
    }
    const matches = (b: z.infer<typeof bookingSchema>) => b.siteId === scope.siteId &&
      b.details?.courseInstanceId === scope.courseInstanceId && b.date === scope.date &&
      b.startTime === scope.startTime && b.duration === scope.durationMinutes && b.type === 'session';
    async function definitive(bookings = undefined as Awaited<ReturnType<typeof readBookings>> | undefined) {
      const all = bookings ?? await readBookings();
      const found = all.filter(b => b.details?.courseInstanceId === scope.courseInstanceId);
      if (found.length > 1) throw new SafeError('JUNIOR_DUPLICATE_PROVIDER_BOOKING');
      if (!found.length || found[0]!.status !== 'confirmed') return undefined;
      const b = found[0]!;
      if (!matches(b)) throw new SafeError('JUNIOR_PROVIDER_TARGET_MISMATCH');
      const held = record?.heldReference;
      if (record?.reference && record.reference !== b.bookingReference) throw new SafeError('JUNIOR_REFERENCE_CHANGED');
      if (held && b.bookingReference !== held && !(b.bookingReference.startsWith(held + '/') &&
        /^\d+$/.test(b.bookingReference.slice(held.length + 1)))) throw new SafeError('JUNIOR_REFERENCE_CHANGED');
      record = { ...record, phase: 'confirmed', pending: undefined, reference: b.bookingReference,
        approvalDigest: approvalDigest(scope) };
      deps.state.set(key, record);
      if (scope.rebooking) deps.state.set(juniorBaseBookingKey(scope) + '-active-generation', key);
      return { key, confirmed: true as const, reference: b.bookingReference, title: scope.title,
        ...interval, pricePence: 0, replay: prior };
    }
    const snapshot = await readBookings(!!scope.rebooking && !record);
    const existing = snapshot.filter(b => b.status !== 'cancelled');
    let cancellation: z.infer<typeof bookingSchema> | undefined;
    if (scope.rebooking && !record) {
      if (existing.some(b => b.details?.courseInstanceId === scope.courseInstanceId)) throw new SafeError('JUNIOR_REBOOK_PREVIOUS_STILL_ACTIVE');
      const cancelled = snapshot.filter(b => b.status === 'cancelled' && matches(b) &&
        sameJuniorReservationReference(b.bookingReference, scope.rebooking!.previousReference));
      if (cancelled.length !== 1) throw new SafeError('JUNIOR_REBOOK_CANCELLATION_UNVERIFIED');
      cancellation = cancelled[0];
    }
    const proof = await definitive(existing); if (proof) return proof;
    if (record || existing.some(b => b.details?.courseInstanceId === scope.courseInstanceId)) {
      throw new SafeError('JUNIOR_RECONCILIATION_REQUIRED');
    }
    const now = deps.now();
    const release = Temporal.PlainDate.from(scope.date).subtract({ days: 9 })
      .toZonedDateTime({ timeZone: 'Europe/London', plainTime: scope.startTime }).toInstant();
    if (!deps.liveEnabled()) throw new SafeError('JUNIOR_LIVE_DISABLED');
    if (Temporal.Instant.compare(now, Temporal.Instant.from(scope.approvedAt)) < 0 ||
      Temporal.Instant.compare(now, Temporal.Instant.from(scope.expiresAt)) >= 0 ||
      Temporal.Instant.compare(now, release) < 0 || Temporal.Instant.compare(now, Temporal.Instant.from(interval.start)) >= 0) {
      throw new SafeError('JUNIOR_TIME_OUTSIDE_APPROVAL');
    }
    const member = parse(z.object({ homeClubSiteId: z.number(), canBookClasses: z.boolean(), currentMembershipStatus: z.string() }),
      await api.call('GET', '/members/me'));
    const associates = parse(z.object({ members: z.array(z.object({ encodedContactId: z.string(), fullName: z.string(),
      dateOfBirth: z.string(), homeClubSiteId: z.number(), canBookFor: z.boolean(), canBookClasses: z.boolean(),
      isAdultMember: z.boolean(), currentMembershipStatus: z.string(), peakBookingsAllowed: z.boolean() })) }),
      await api.call('GET', '/members/me/associates'));
    const children = associates.members.filter(c => c.encodedContactId === scope.encodedContactId);
    const child = children[0];
    if (children.length !== 1 || !child || child.fullName.trim().split(/\s+/)[0]!.toLowerCase() !== scope.expectedFirstName.toLowerCase() ||
      child.isAdultMember || !child.canBookFor || !child.canBookClasses || !child.peakBookingsAllowed ||
      child.currentMembershipStatus !== 'ACTIVE' || child.homeClubSiteId !== scope.siteId ||
      member.homeClubSiteId !== scope.siteId || !member.canBookClasses || member.currentMembershipStatus !== 'ACTIVE') {
      throw new SafeError('JUNIOR_MEMBER_INELIGIBLE');
    }
    let age: number;
    try { age = Temporal.PlainDate.from(child.dateOfBirth.slice(0, 10)).until(Temporal.PlainDate.from(scope.date), { largestUnit: 'years' }).years; }
    catch { throw new SafeError('JUNIOR_MEMBER_INELIGIBLE'); }
    if (age < scope.minAge || age > scope.maxAge) throw new SafeError('JUNIOR_MEMBER_INELIGIBLE');
    const session = parse(z.object({ siteId: z.number(), courseId: z.number(), courseInstanceId: z.number(), name: z.string(),
      date: z.string(), startTime: z.string(), duration: z.number(), minAge: z.number(), maxAge: z.number(),
      standardPrice: z.number(), standardPriceDecimal: z.number(), status: z.string(), usesStations: z.boolean(), isPartOfACourse: z.boolean() }),
      await api.call('GET', `/clubs/${scope.siteId}/sessions/${scope.courseInstanceId}`));
    if (session.siteId !== scope.siteId || session.courseId !== scope.courseId || session.courseInstanceId !== scope.courseInstanceId ||
      session.name !== scope.title || session.date !== scope.date || session.startTime !== scope.startTime ||
      session.duration !== scope.durationMinutes || session.minAge !== scope.minAge || session.maxAge !== scope.maxAge ||
      session.status !== 'active' || session.usesStations || session.isPartOfACourse) throw new SafeError('JUNIOR_TARGET_MISMATCH');
    if (session.standardPrice !== 0 || session.standardPriceDecimal !== 0) throw new SafeError('JUNIOR_FEE_NOT_APPROVED');
    if (!parse(z.object({ enabled: z.boolean() }), await api.call('GET', `/clubs/${scope.siteId}/feature-flag/mobile_class_purchasing`)).enabled) {
      throw new SafeError('JUNIOR_WORKFLOW_CHANGED');
    }
    const occupancy = parse(z.object({ sessionsOccupancy: z.array(z.object({ courseInstanceId: z.number(),
      currentOccupancy: z.number().nullable().optional(), maxOccupancy: z.number().nullable().optional() })) }),
      await api.call('GET', `/clubs/${scope.siteId}/sessions/occupancy`)).sessionsOccupancy
      .filter(o => o.courseInstanceId === scope.courseInstanceId);
    if (occupancy.length !== 1 || occupancy[0]!.maxOccupancy !== scope.maxOccupancy || occupancy[0]!.currentOccupancy == null ||
      !Number.isSafeInteger(occupancy[0]!.currentOccupancy) || occupancy[0]!.currentOccupancy! < 0) throw new SafeError('JUNIOR_CAPACITY_UNVERIFIED');
    if (occupancy[0]!.currentOccupancy >= occupancy[0]!.maxOccupancy) throw new SafeError('JUNIOR_CLASS_FULL');
    for (const b of existing) {
      const other = bounds({ date: b.date, startTime: b.startTime, durationMinutes: b.duration });
      if (Temporal.Instant.compare(Temporal.Instant.from(other.start), Temporal.Instant.from(interval.end)) < 0 &&
        Temporal.Instant.compare(Temporal.Instant.from(interval.start), Temporal.Instant.from(other.end)) < 0) throw new SafeError('JUNIOR_PROVIDER_CONFLICT');
    }
    if (await deps.conflictCount(interval.start, interval.end)) throw new SafeError('JUNIOR_FAMILY_CONFLICT');
    const rawContact = Buffer.from(scope.encodedContactId, 'base64').toString('utf8');
    if (!/^[a-zA-Z0-9-]+$/.test(rawContact) || Buffer.from(rawContact).toString('base64') !== scope.encodedContactId) throw new SafeError('JUNIOR_CONTACT_ENCODING_INVALID');
    if (scope.rebooking && cancellation) deps.state.set(lineageKey, { previousKey, previousReference: scope.rebooking.previousReference,
      cancelledProviderReference: cancellation.bookingReference, providerCancellationVerified: true,
      approvalDigest: approvalDigest(scope), verifiedAt: deps.now().toString() });
    record = { phase: 'unknown', approvalDigest: approvalDigest(scope) };
    async function mutate(stage: string, path: string, body: unknown) {
      if (!deps.liveEnabled() || Temporal.Instant.compare(deps.now(), Temporal.Instant.from(scope.expiresAt)) >= 0) throw new SafeError('JUNIOR_LIVE_DISABLED');
      record!.phase = 'unknown'; record!.pending = stage; deps.state.set(key, record);
      return api.call('POST', path, body);
    }
    const purchase = parse(z.object({ purchaseId: z.number().int().positive() }),
      await mutate('purchase', '/purchases', { siteId: scope.siteId }));
    record.purchaseId = purchase.purchaseId; record.phase = 'basket'; record.pending = undefined; deps.state.set(key, record);
    const held = parse(z.object({ classBookingId: z.number().int().positive(), bookingData: z.object({ bookingReference: z.string().min(1) }),
      classPrice: z.object({ priceInPennies: z.number() }).nullish(), price: z.object({ priceInPennies: z.number() }).nullish() }),
      await mutate('hold', `/clubs/${scope.siteId}/classes/sessions/${scope.courseInstanceId}/hold`,
        { purchaseId: purchase.purchaseId, contactId: rawContact, courseId: scope.courseId }));
    const prices = [held.classPrice, held.price].filter(p => p != null);
    record.classBookingId = held.classBookingId; record.heldReference = held.bookingData.bookingReference;
    deps.state.set(key, record);
    if (!prices.length || prices.some(p => p.priceInPennies !== 0)) throw new SafeError('JUNIOR_FEE_NOT_APPROVED');
    record.phase = 'held'; record.pending = undefined; deps.state.set(key, record);
    const complete = parse(z.object({ needsPayment: z.boolean(), totalPriceInPennies: z.number() }),
      await mutate('complete', `/members/me/purchases/${purchase.purchaseId}/prepare-for-payment?adyenDecomV2=true`,
        { locale: 'en_GB', useDirectDebit: false, revenueStream: 'CLASS' }));
    if (complete.needsPayment || complete.totalPriceInPennies !== 0) throw new SafeError('JUNIOR_PAYMENT_REQUIRED_STOPPED');
    record.phase = 'completed'; record.pending = undefined; deps.state.set(key, record);
    const final = await definitive(); if (!final) throw new SafeError('JUNIOR_CONFIRMATION_UNVERIFIED'); return final;
  });
}
