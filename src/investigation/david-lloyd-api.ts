import { z } from 'zod';
import { SafeError } from '../security/errors.js';

export const DL_API = 'https://mobile-app-back.davidlloyd.co.uk';
const sessionSchema = z.object({
  siteId: z.number().int(), courseId: z.number().int().positive(), courseInstanceId: z.number().int().positive(),
  courseTemplateId: z.number().int(), date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  startTime: z.string().regex(/^\d{2}:\d{2}$/), name: z.string().max(200), duration: z.number(),
  minAge: z.number().nullable().optional(), maxAge: z.number().nullable().optional(),
  standardPrice: z.number().nullable().optional(), standardPriceDecimal: z.number().nullable().optional(),
  currency: z.string().nullable().optional(), status: z.string().optional(),
  usesStations: z.boolean().optional(), isPartOfACourse: z.boolean().optional(),
});
export type DlPublicSession = z.infer<typeof sessionSchema>;

/** A deliberately read-only, fixed-origin API. No submit/hold/cancel method exists. */
export class DavidLloydReadApi {
  constructor(private token?: string, private http: typeof fetch = fetch) {
    if (token !== undefined && (!token || /[\r\n]/.test(token) || token.length > 20000)) throw new SafeError('DL_TOKEN_INVALID');
  }
  private async get(path: string, authenticated: boolean): Promise<{ status: number; body: unknown }> {
    let response: Response;
    try {
      response = await this.http(`${DL_API}${path}`, { method: 'GET', redirect: 'error',
        signal: AbortSignal.timeout(20000), headers: { Accept: 'application/json',
          ...(authenticated && this.token ? { 'X-Auth-Token': this.token } : {}),
        } });
    } catch { throw new SafeError('DL_API_NETWORK_FAILED'); }
    if (response.status !== 200) return { status: response.status, body: undefined };
    try { return { status: response.status, body: await response.json() }; }
    catch { throw new SafeError('DL_API_RESPONSE_INVALID'); }
  }
  private data<T>(schema: z.ZodType<T>, result: { status: number; body: unknown }): T {
    if (result.status !== 200) throw new SafeError(`DL_API_HTTP_${result.status}`);
    const value = schema.safeParse(result.body);
    if (!value.success) throw new SafeError('DL_API_RESPONSE_INVALID');
    return value.data;
  }
  async club() {
    return this.data(z.object({ siteId: z.literal(42), clubName: z.literal('Edinburgh Corstorphine'),
      timezone: z.literal('Europe/London'), classReleaseTime: z.string().regex(/^\d{2}:\d{2}$/).nullable().optional(),
    }), await this.get('/clubs/42', false));
  }
  async timetable() {
    return this.data(z.object({ sessionsDetails: z.array(sessionSchema).max(10000) }),
      await this.get('/clubs/42/sessions/timetable', false)).sessionsDetails;
  }
  async session(id: number) {
    if (!Number.isSafeInteger(id) || id < 1) throw new SafeError('DL_SESSION_ID_INVALID');
    return this.data(sessionSchema, await this.get(`/clubs/42/sessions/${id}`, false));
  }
  async memberAccess() {
    const result = await this.get('/members/me', true);
    const profile = result.status === 200 ? this.data(z.object({ encodedContactId: z.string().min(1),
      homeClubSiteId: z.number().int(), canBookClasses: z.boolean(),
    }), result) : undefined;
    // Return no identifying member data. Child selection and eligibility are separate evidence.
    return { status: result.status, tokenSupplied: !!this.token, memberReadAccepted: result.status === 200,
      responseObject: !!profile, homeClubMatchesCorstorphine: profile ? profile.homeClubSiteId === 42 : undefined,
      classBookingRight: profile?.canBookClasses };
  }
  async classOccupancy() {
    const result = await this.get('/clubs/42/sessions/occupancy', true);
    if (result.status !== 200) return { status: result.status, entries: undefined };
    const parsed = z.object({ sessionsOccupancy: z.array(z.object({
      courseInstanceId: z.number().int(), currentOccupancy: z.number().nullable().optional(),
      maxOccupancy: z.number().nullable().optional(), hasEverReachedMaxOccupancy: z.boolean().optional(),
    })).max(10000) }).safeParse(result.body);
    if (!parsed.success) throw new SafeError('DL_OCCUPANCY_RESPONSE_INVALID');
    return { status: result.status, entries: parsed.data.sessionsOccupancy };
  }
  async classPurchasingFlag() {
    const result = await this.get('/clubs/42/feature-flag/mobile_class_purchasing', true);
    if (result.status !== 200) return { status: result.status, enabled: undefined };
    return { status: result.status, ...this.data(z.object({ enabled: z.boolean() }), result) };
  }
  async memberReadShape(kind: 'associates' | 'class-settings' | 'bookings') {
    const paths = { associates: '/members/me/associates?minimal',
      'class-settings': '/clubs/42/members/me/class-settings',
      bookings: '/members/me/bookings?include-others-i-can-book-for' };
    if (!Object.hasOwn(paths, kind)) throw new SafeError('DL_READ_KIND_INVALID');
    const result = await this.get(paths[kind], true);
    // Never emit member names, contact IDs, booked times, phone numbers, or booking references.
    return { kind, status: result.status, responseObject: result.status === 200 &&
      typeof result.body === 'object' && result.body !== null };
  }
}

export function pilotCandidates(sessions: DlPublicSession[]) {
  return sessions.filter(s => s.siteId === 42 && s.date === '2026-11-23' &&
    ['17:10', '18:10'].includes(s.startTime) && s.minAge === 3 && s.maxAge === 5);
}
