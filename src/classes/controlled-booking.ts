import { createHash } from 'node:crypto';
import { Temporal } from '@js-temporal/polyfill';
import { z } from 'zod';
import { SafeError } from '../security/errors.js';
import type { State } from '../state.js';
import { DL_API } from '../investigation/david-lloyd-api.js';

export const controlledScopeSchema = z.object({
  siteId: z.literal(42), date: z.literal('2026-11-13'), startTime: z.literal('15:00'),
  title: z.literal('CYCLONE On Screen - Virtual'), courseId: z.number().int().positive(),
  courseInstanceId: z.number().int().positive(), encodedContactId: z.string().min(1),
  source: z.literal('explicit-current-user-booking-request'), maxFeePence: z.literal(0), approvedAt: z.string(),
}).strict();
export type ControlledScope = z.infer<typeof controlledScopeSchema>;
type Method = 'GET' | 'POST' | 'PUT';
export interface ClassTransport { call(method: Method, path: string, body?: unknown): Promise<unknown> }
export type CallEvidence = { operation: string; method: Method; status: number | 'unknown' };
export class DirectClassTransport implements ClassTransport {
  constructor(private token: string, private evidence: CallEvidence[], private http: typeof fetch = fetch,
    private options: { documentedHeaders?: boolean; maxOccupancy?: number; privateError?: (status: number, response: unknown) => void;
      signingHeaders?: (method: Method, path: string, body: string) => Record<string, string> } = {}) {}
  async call(method: Method, path: string, body?: unknown) {
    // The caller constructs paths from a strictly validated, one-class approval. No arbitrary origins.
    if (!path.startsWith('/') || path.startsWith('//') || /[\r\n#]/.test(path)) throw new SafeError('CLASS_PATH_INVALID');
    if (this.options.maxOccupancy !== undefined && (!Number.isSafeInteger(this.options.maxOccupancy) || this.options.maxOccupancy < 1)) {
      throw new SafeError('CLASS_OCCUPANCY_INVALID');
    }
    const operation = path.replace(/\/purchases\/\d+/g, '/purchases/{private-id}')
      .replace(/\/bookings\/\d+/g, '/bookings/{private-id}')
      .replace(/\/by-ref\/[^/?]+/g, '/by-ref/{private-reference}');
    const serialized = body === undefined ? '' : JSON.stringify(body);
    const signedHeaders = this.options.signingHeaders?.(method, path, serialized);
    let response: Response;
    try {
      response = await this.http(DL_API + path, { method, redirect: 'error', signal: AbortSignal.timeout(20000),
        headers: { Accept: 'application/json', 'X-Auth-Token': this.token,
          ...(this.options.documentedHeaders ? { 'X-App-Version': '153.0.0' } : {}),
          ...(this.options.documentedHeaders && path.endsWith('/hold') ? { 'X-Session-Max-Occupancy': String(this.options.maxOccupancy ?? 28) } : {}),
          ...(body === undefined && !signedHeaders ? {} : { 'Content-Type': 'application/json' }), ...signedHeaders },
        ...(body === undefined ? {} : { body: serialized }),
      });
    } catch { this.evidence.push({ operation, method, status: 'unknown' }); throw new SafeError('CLASS_REQUEST_UNKNOWN'); }
    this.evidence.push({ operation, method, status: response.status });
    if (response.status < 200 || response.status >= 300) {
      let detail: unknown;
      try { detail = await response.json(); } catch { detail = { bodyUnavailable: true }; }
      this.options.privateError?.(response.status, detail);
      throw new SafeError(`CLASS_HTTP_${response.status}`);
    }
    if (response.status === 204) return null;
    const text = await response.text();
    if (!text.trim()) return null;
    try { return JSON.parse(text) as unknown; } catch { throw new SafeError('CLASS_RESPONSE_INVALID'); }
  }
}
function parse<T>(schema: z.ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value);
  if (!result.success) throw new SafeError('CLASS_RESPONSE_INVALID');
  return result.data;
}
const stationSchema = z.object({ stationNumber: z.number().int().positive(), startingType: z.literal('BIKE') });
const bookingSchema = z.object({
  siteId: z.number().int(), bookedMemberEncodedContactId: z.string(), bookingReference: z.string().min(1),
  encodedBookingReference: z.string().optional(), date: z.string(), startTime: z.string(), duration: z.number(),
  status: z.string(), type: z.string(), priceInPennies: z.number().optional(),
  details: z.object({ courseInstanceId: z.number() }),
});
type Booking = z.infer<typeof bookingSchema>;
type RecordState = {
  phase: 'started' | 'basket' | 'held' | 'station' | 'completed' | 'confirmed' | 'unknown';
  pending?: string; purchaseId?: number; classBookingId?: number; reference?: string;
  heldReference?: string; referenceFormat?: 'native-instance-suffix';
  station?: z.infer<typeof stationSchema>; lastResponse?: unknown;
  reconciledDecline?: 403; protocolHeaderRetryUsed?: true;
  signingCorrectionUsed?: 'native-provisioning-v2';
  freshPurchaseCorrectionApproved?: true;
  reconciledDeviceMismatch?: true; deviceRegistrationCorrectionUsed?: true;
};
export type ControlledDependencies = {
  state: State; transport: ClassTransport; now: () => Temporal.Instant; liveEnabled: () => boolean;
  conflictCount: (start: string, end: string) => Promise<number>;
  rebookingGeneration?: 'rebook-1'; nativeContract?: boolean;
};
export function controlledBookingKey(scope: ControlledScope) {
  return 'controlled-class-' + createHash('sha256').update(JSON.stringify([
    scope.siteId, scope.encodedContactId, scope.courseInstanceId, scope.date, scope.startTime,
  ])).digest('hex');
}
function matches(b: Booking, s: ControlledScope) {
  return b.siteId === s.siteId && b.bookedMemberEncodedContactId === s.encodedContactId &&
    b.details.courseInstanceId === s.courseInstanceId && b.date === s.date && b.startTime === s.startTime;
}

/** One explicitly approved adult class, not a production scheduler or general booking permission. */
export async function bookControlledCyclone(input: ControlledScope, deps: ControlledDependencies) {
  const scope = parse(controlledScopeSchema, input);
  const originalKey = controlledBookingKey(scope);
  const key = deps.rebookingGeneration ? `${originalKey}-${deps.rebookingGeneration}` : originalKey;
  return deps.state.locked(originalKey, async () => {
    if (deps.rebookingGeneration) {
      const approval = deps.state.get<{ source: string; generation: string; activeBookingsBefore: number; maxFeePence: number }>(`${originalKey}-rebooking-approval`);
      const cancellation = deps.state.get<{ providerActiveBookingCount: number; originalFamilyEventRemoved: boolean }>(`${originalKey}-cancellation-observed`);
      const prior = deps.state.get<RecordState>(originalKey);
      if (approval?.source !== 'user-confirmed-cancellation-and-explicit-one-rebook-test' || approval.generation !== 'rebook-1' ||
        approval.activeBookingsBefore !== 0 || approval.maxFeePence !== 0 || cancellation?.providerActiveBookingCount !== 0 ||
        !cancellation.originalFamilyEventRemoved || prior?.phase !== 'confirmed' || !prior.reference) throw new SafeError('CLASS_REBOOK_APPROVAL_REQUIRED');
    }
    const api = deps.transport;
    const existingRecord = deps.state.get<RecordState>(key);
    let record: RecordState = existingRecord ?? { phase: 'started' };
    async function bookings() {
      const raw = parse(z.object({ bookings: z.array(z.record(z.string(), z.unknown())) }),
        await api.call('GET', '/members/me/bookings?include-others-i-can-book-for'));
      return raw.bookings.filter(b => b.bookedMemberEncodedContactId === scope.encodedContactId &&
        (b.details as Record<string, unknown> | undefined)?.courseInstanceId === scope.courseInstanceId && b.status !== 'cancelled')
        .map(b => parse(bookingSchema, b)).filter(b => matches(b, scope));
    }
    async function definitive() {
      const found = await bookings();
      if (found.length !== 1 || found[0]!.status !== 'confirmed' || found[0]!.duration !== 45) return undefined;
      const b = found[0]!;
      const referenceChanged = !!record.reference && b.bookingReference !== record.reference;
      // Native hold returns a series reference; member bookings adds an individual instance suffix.
      // Bind both station routes below, alongside exact member/session/date/time and uniqueness.
      const nativeInstanceReference = referenceChanged && deps.nativeContract && record.classBookingId &&
        b.bookingReference.startsWith(`${record.reference}/`) &&
        /^\d+$/.test(b.bookingReference.slice(record.reference!.length + 1));
      if (referenceChanged && !nativeInstanceReference) throw new SafeError('CLASS_REFERENCE_READBACK_MISMATCH');
      const encodedReference = b.encodedBookingReference ?? Buffer.from(b.bookingReference).toString('base64');
      const station = parse(stationSchema, await api.call('GET',
        `/members/me/classes/bookings/by-ref/${encodeURIComponent(encodedReference)}/station-booking`));
      if (deps.rebookingGeneration && station.stationNumber !== 2) throw new SafeError('CLASS_STATION_READBACK_MISMATCH');
      if (record.station && (station.stationNumber !== record.station.stationNumber || station.startingType !== record.station.startingType)) {
        throw new SafeError('CLASS_STATION_READBACK_MISMATCH');
      }
      if (nativeInstanceReference) {
        const heldStation = parse(stationSchema, await api.call('GET', `/members/me/classes/bookings/${record.classBookingId}/station-booking`));
        if (heldStation.stationNumber !== station.stationNumber || heldStation.startingType !== station.startingType) {
          throw new SafeError('CLASS_STATION_READBACK_MISMATCH');
        }
        record.heldReference = record.reference; record.referenceFormat = 'native-instance-suffix';
      }
      record = { ...record, phase: 'confirmed', pending: undefined, reference: b.bookingReference, station, lastResponse: undefined };
      deps.state.set(key, record);
      return { key, confirmed: true as const, reference: b.bookingReference, stationNumber: station.stationNumber,
        title: scope.title, start: `${scope.date}T15:00:00Z`, end: `${scope.date}T15:45:00Z`,
        pricePence: 0, replay: !!existingRecord };
    }
    const before = await bookings();
    if (before.some(b => b.status === 'confirmed')) {
      const proof = await definitive();
      if (proof) return proof;
      throw new SafeError('CLASS_EXISTING_BOOKING_UNVERIFIED');
    }
    // An explicit diagnostic invocation may resume the SAME basket after a definitive 403,
    // fresh no-booking reconciliation and a documented request-contract correction, once only.
    const resumeDeclined = record.phase === 'basket' && Number.isSafeInteger(record.purchaseId) &&
      ((record.reconciledDecline === 403 && (record.protocolHeaderRetryUsed === true || (deps.nativeContract && deps.rebookingGeneration &&
        record.signingCorrectionUsed === 'native-provisioning-v2'))) || (deps.nativeContract && deps.rebookingGeneration &&
        record.reconciledDeviceMismatch === true && record.deviceRegistrationCorrectionUsed === true));
    const freshPurchaseAfterDecline = record.phase === 'started' && deps.nativeContract && deps.rebookingGeneration &&
      record.signingCorrectionUsed === 'native-provisioning-v2' && record.freshPurchaseCorrectionApproved === true &&
      !record.purchaseId && !record.pending;
    if ((existingRecord && !resumeDeclined && !freshPurchaseAfterDecline) || before.length) throw new SafeError('CLASS_RECONCILIATION_REQUIRED');
    if (!deps.liveEnabled()) throw new SafeError('CLASS_LIVE_DISABLED');
    const start = Temporal.Instant.from(`${scope.date}T15:00:00Z`);
    if (Temporal.Instant.compare(deps.now(), start) >= 0 ||
      deps.now().toZonedDateTimeISO('Europe/London').toPlainDate().toString() !== scope.date) throw new SafeError('CLASS_DATE_OUTSIDE_APPROVAL');
    const member = parse(z.object({ encodedContactId: z.string(), homeClubSiteId: z.number(), canBookClasses: z.boolean(),
      currentMembershipStatus: z.string(), dateOfBirth: z.string() }), await api.call('GET', '/members/me'));
    const session = parse(z.object({ siteId: z.number(), courseId: z.number(), courseInstanceId: z.number(), name: z.string(),
      date: z.string(), startTime: z.string(), duration: z.number(), minAge: z.number(), maxAge: z.number(),
      status: z.string(), standardPrice: z.number(), standardPriceDecimal: z.number(),
      usesStations: z.boolean(), isPartOfACourse: z.boolean(),
    }), await api.call('GET', `/clubs/42/sessions/${scope.courseInstanceId}`));
    const age = Temporal.PlainDate.from(member.dateOfBirth.slice(0, 10))
      .until(Temporal.PlainDate.from(scope.date), { largestUnit: 'years' }).years;
    if (member.encodedContactId !== scope.encodedContactId || member.homeClubSiteId !== 42 || !member.canBookClasses ||
      member.currentMembershipStatus !== 'ACTIVE' || age < session.minAge || (session.maxAge >= 0 && age > session.maxAge)) throw new SafeError('CLASS_MEMBER_INELIGIBLE');
    if (session.siteId !== 42 || session.courseId !== scope.courseId || session.courseInstanceId !== scope.courseInstanceId ||
      session.name !== scope.title || session.date !== scope.date || session.startTime !== '15:00' || session.duration !== 45 ||
      session.status !== 'active' || !session.usesStations || session.isPartOfACourse) throw new SafeError('CLASS_TARGET_MISMATCH');
    if (session.standardPrice !== 0 || session.standardPriceDecimal !== 0) throw new SafeError('CLASS_FEE_NOT_APPROVED');
    for (const flag of ['mobile_class_purchasing', 'station-booking-2']) {
      if (!parse(z.object({ enabled: z.boolean() }), await api.call('GET', `/clubs/42/feature-flag/${flag}`)).enabled) throw new SafeError('CLASS_WORKFLOW_CHANGED');
    }
    if (await deps.conflictCount(`${scope.date}T15:00:00Z`, `${scope.date}T15:45:00Z`)) throw new SafeError('CLASS_FAMILY_CONFLICT');
    const stations = parse(z.object({ stations: z.array(stationSchema.extend({ isAvailable: z.boolean() })) }),
      await api.call('GET', `/clubs/42/classes/sessions/${scope.courseInstanceId}/stations`));
    const station = stations.stations.filter(s => s.isAvailable && (!deps.rebookingGeneration || s.stationNumber === 2))
      .sort((a, b) => a.stationNumber - b.stationNumber)[0];
    if (!station) throw new SafeError('CLASS_NO_BIKE_AVAILABLE');
    record.station = { stationNumber: station.stationNumber, startingType: station.startingType };
    async function mutate(stage: string, method: 'POST' | 'PUT', path: string, body: unknown) {
      if (!deps.liveEnabled()) throw new SafeError('CLASS_LIVE_DISABLED');
      record.phase = 'unknown'; record.pending = stage;
      deps.state.set(key, record); // Durable intent precedes the only submission of each mutation.
      const result = await api.call(method, path, body);
      // Private restricted SQLite only; supports schema investigation/reconciliation without re-submitting.
      record.lastResponse = result; deps.state.set(key, record);
      return result;
    }
    const purchase = resumeDeclined ? { purchaseId: record.purchaseId! } : parse(z.object({ purchaseId: z.number().int().positive() }),
      await mutate('create-purchase', 'POST', '/purchases', { siteId: 42 }));
    record.purchaseId = purchase.purchaseId; record.phase = 'basket'; record.pending = undefined; deps.state.set(key, record);
    const contactId = Buffer.from(scope.encodedContactId, 'base64').toString('utf8');
    if (!/^[a-zA-Z0-9-]+$/.test(contactId)) throw new SafeError('CLASS_CONTACT_ENCODING_INVALID');
    const rawHold = await mutate('hold', 'POST', `/clubs/42/classes/sessions/${scope.courseInstanceId}/hold`,
      { purchaseId: purchase.purchaseId, contactId, courseId: scope.courseId });
    const priceSchema = z.object({ priceInPennies: z.number(), discountInPennies: z.number().optional() });
    const held = deps.nativeContract ? parse(z.object({ classBookingId: z.number().int().positive(),
      bookingData: z.object({ bookingReference: z.string().min(1) }), classPrice: priceSchema.nullish(), price: priceSchema.nullish() }), rawHold)
      : parse(z.object({ classBookingId: z.number().int().positive(),
        bookingData: z.object({ bookingInstances: z.array(bookingSchema).length(1) }) }), rawHold);
    if ('bookingInstances' in held.bookingData) {
      const b = held.bookingData.bookingInstances[0]!;
      if (!matches(b, scope) || b.duration !== 45) throw new SafeError('CLASS_HOLD_TARGET_MISMATCH');
      if (b.priceInPennies !== 0) throw new SafeError('CLASS_FEE_NOT_APPROVED');
      record.reference = b.bookingReference;
    } else {
      const native = held as { classPrice?: z.infer<typeof priceSchema> | null; price?: z.infer<typeof priceSchema> | null };
      const prices = [native.classPrice, native.price].filter(p => p != null);
      if (!prices.length || prices.some(p => p.priceInPennies !== 0)) throw new SafeError('CLASS_FEE_NOT_APPROVED');
      record.reference = held.bookingData.bookingReference;
    }
    record.classBookingId = held.classBookingId;
    record.phase = 'held'; record.pending = undefined; deps.state.set(key, record);
    await mutate('select-bike', 'PUT', `/members/me/classes/bookings/${held.classBookingId}/station-booking`, record.station);
    const assigned = parse(stationSchema, await api.call('GET', `/members/me/classes/bookings/${held.classBookingId}/station-booking`));
    if (assigned.stationNumber !== record.station!.stationNumber || assigned.startingType !== 'BIKE') throw new SafeError('CLASS_STATION_READBACK_MISMATCH');
    record.phase = 'station'; record.pending = undefined; deps.state.set(key, record);
    const completionRaw = await mutate('complete', 'POST', deps.nativeContract
      ? `/members/me/purchases/${purchase.purchaseId}/prepare-for-payment?adyenDecomV2=true`
      : `/purchases/${purchase.purchaseId}/adyen-drop-in?adyenDecomV2=true`, deps.nativeContract
      ? { locale: 'en_GB', useDirectDebit: false, revenueStream: 'CLASS' }
      : { locale: 'en-gb', revenueStream: 'CLASS', promotionsHaveBeenApplied: false });
    const completion = parse(z.object({ needsPayment: z.boolean(), totalPriceInPennies: z.number().optional() }), completionRaw);
    if (completion.needsPayment || (deps.nativeContract && completion.totalPriceInPennies !== 0)) throw new SafeError('CLASS_PAYMENT_REQUIRED_STOPPED');
    record.phase = 'completed'; record.pending = undefined; deps.state.set(key, record);
    const proof = await definitive();
    if (!proof) throw new SafeError('CLASS_CONFIRMATION_UNVERIFIED');
    return proof;
  });
}
