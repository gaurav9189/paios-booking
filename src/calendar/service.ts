import { createHash } from 'node:crypto';
import { Temporal } from '@js-temporal/polyfill';
import type { calendar_v3 } from 'googleapis/build/src/apis/calendar/v3.js';
import { State } from '../state.js';
import { SafeError, httpStatus } from '../security/errors.js';

export type CalendarApi = Pick<calendar_v3.Calendar, 'calendarList' | 'calendars' | 'acl' | 'events'>;
export type Event = calendar_v3.Schema$Event;
export type Interval = { start: string; end: string };
export type ShareApproval = { email: string; verified: true; approved: true; approvedAt: string };
export const eventId = (key: string) => 'paios' + createHash('sha256').update(key).digest('hex');

export class CalendarService {
  constructor(readonly api: CalendarApi, readonly state: State) {}
  async ownedFamily() {
    const found: calendar_v3.Schema$CalendarListEntry[] = [];
    let pageToken: string | undefined;
    do {
      const { data } = await this.api.calendarList.list({ pageToken, maxResults: 250, showHidden: true, showDeleted: false });
      found.push(...(data.items ?? []).filter(c => c.summary === 'Family' && c.accessRole === 'owner' && !c.primary));
      pageToken = data.nextPageToken ?? undefined;
    } while (pageToken);
    return found;
  }
  async ensureFamily(): Promise<string> {
    return this.state.locked('family-bootstrap', async () => {
      const saved = this.state.get<string>('family-calendar');
      const matches = await this.ownedFamily();
      if (matches.length > 1 && !matches.some(c => c.id === saved)) throw new SafeError('FAMILY_AMBIGUOUS: multiple owned Family calendars need selection');
      const match = matches.find(c => c.id === saved) ?? matches[0];
      if (saved && !matches.some(c => c.id === saved)) throw new SafeError('FAMILY_OWNERSHIP_CHANGED: refusing replacement calendar');
      if (match?.id) {
        const { data: resource } = await this.api.calendars.get({ calendarId: match.id });
        if (resource.timeZone !== 'Europe/London') {
          await this.api.calendars.patch({ calendarId: match.id, requestBody: { timeZone: 'Europe/London' } });
        }
        if ((await this.api.calendars.get({ calendarId: match.id })).data.timeZone !== 'Europe/London') throw new SafeError('FAMILY_READBACK_FAILED');
        this.state.set('family-calendar', match.id);
        this.state.set('family-create-state', 'verified');
        this.state.audit('calendar-bootstrap', 'reused');
        return match.id;
      }
      if (this.state.get<string>('family-create-state') === 'unknown') throw new SafeError('FAMILY_CREATE_UNKNOWN: reconcile calendars before another create');
      // Calendar insert has no client-supplied idempotency key. Persist intent before calling it.
      this.state.set('family-create-state', 'unknown');
      const { data } = await this.api.calendars.insert({ requestBody: { summary: 'Family', timeZone: 'Europe/London', description: 'Shared family calendar managed by PAIOS' } });
      if (!data.id) throw new SafeError('FAMILY_CREATE_UNKNOWN');
      this.state.set('family-calendar', data.id);
      const visible = (await this.ownedFamily()).find(c => c.id === data.id);
      if (!visible) throw new SafeError('FAMILY_OWNERSHIP_UNVERIFIED');
      const { data: readback } = await this.api.calendars.get({ calendarId: data.id });
      if (readback.timeZone !== 'Europe/London' || readback.summary !== 'Family') throw new SafeError('FAMILY_READBACK_FAILED');
      this.state.set('family-create-state', 'verified');
      this.state.audit('calendar-bootstrap', 'created-verified');
      return data.id;
    });
  }
  async assertFamily(id: string) {
    if (this.state.get<string>('family-calendar') !== id || !(await this.ownedFamily()).some(c => c.id === id)) throw new SafeError('FAMILY_OWNERSHIP_UNVERIFIED');
  }
  async shareWriter(id: string, approval: ShareApproval) {
    if (!approval?.verified || !approval.approved || !/^\S+@\S+\.\S+$/.test(approval.email) || !Number.isFinite(Date.parse(approval.approvedAt))) throw new SafeError('SHARE_APPROVAL_REQUIRED');
    return this.state.locked('family-share', async () => {
      await this.assertFamily(id);
      const email = approval.email.trim().toLowerCase();
      const owner = (await this.api.calendars.get({ calendarId: 'primary' })).data.id?.toLowerCase();
      if (email === owner) throw new SafeError('SHARE_RECIPIENT_IS_OWNER');
      const rules: calendar_v3.Schema$AclRule[] = [];
      let pageToken: string | undefined;
      do {
        const { data } = await this.api.acl.list({ calendarId: id, pageToken });
        rules.push(...(data.items ?? [])); pageToken = data.nextPageToken ?? undefined;
      } while (pageToken);
      const prior = rules.find(r => r.scope?.type === 'user' && r.scope.value?.toLowerCase() === email);
      if (prior?.role === 'owner') throw new SafeError('SHARE_RECIPIENT_ALREADY_OWNER: refusing silent ownership changes');
      let rule = prior;
      if (prior?.id && prior.role !== 'writer') {
        rule = (await this.api.acl.update({ calendarId: id, ruleId: prior.id, requestBody: { scope: { type: 'user', value: email }, role: 'writer' } })).data;
      } else if (!prior) {
        rule = (await this.api.acl.insert({ calendarId: id, sendNotifications: true, requestBody: { scope: { type: 'user', value: email }, role: 'writer' } })).data;
      }
      if (!rule?.id) throw new SafeError('SHARE_UNVERIFIED');
      const { data } = await this.api.acl.get({ calendarId: id, ruleId: rule.id });
      if (data.role !== 'writer' || data.scope?.type !== 'user' || data.scope.value?.toLowerCase() !== email) throw new SafeError('SHARE_READBACK_FAILED');
      this.state.set('share-status', { state: 'verified', role: 'writer', acceptance: 'not-observable' });
      this.state.audit('calendar-share', 'writer-verified');
      return { state: 'verified', role: 'writer', acceptance: 'not-observable' };
    });
  }
  async getEvent(id: string, key: string): Promise<Event | undefined> {
    try { return (await this.api.events.get({ calendarId: id, eventId: eventId(key) })).data; }
    catch (e) { if (httpStatus(e) === 404) return undefined; if (httpStatus(e) === 410) return { status: 'cancelled' }; throw e; }
  }
  async putEvent(id: string, key: string, body: Event): Promise<string> {
    const prior = await this.getEvent(id, key);
    if (prior?.status === 'cancelled') throw new SafeError('EVENT_PREVIOUSLY_CANCELLED: refusing recreation');
    if (!prior) {
      try {
        await this.api.events.insert({ calendarId: id, sendUpdates: 'none', requestBody: {
          ...body, id: eventId(key), extendedProperties: { private: { ...body.extendedProperties?.private, paiosKey: eventId(key) } },
        } });
      } catch (e) {
        if (httpStatus(e) !== 409) {
          // A transport error could still mean the insert succeeded.
          const observed = await this.getEvent(id, key);
          if (!observed) throw e;
        }
      }
    }
    const observed = await this.getEvent(id, key);
    if (!observed || observed.extendedProperties?.private?.paiosKey !== eventId(key) || observed.status === 'cancelled' ||
      !sameTime(observed.start, body.start) || !sameTime(observed.end, body.end) ||
      (body.extendedProperties?.private?.providerReference && observed.extendedProperties?.private?.providerReference !== body.extendedProperties.private.providerReference)) {
      throw new SafeError('EVENT_READBACK_FAILED');
    }
    return eventId(key);
  }
  async updateEvent(id: string, key: string, summary: string) {
    const old = await this.getEvent(id, key);
    if (!old?.etag || old.extendedProperties?.private?.paiosKey !== eventId(key)) throw new SafeError('EVENT_UPDATE_UNSAFE');
    await this.api.events.patch({ calendarId: id, eventId: eventId(key), sendUpdates: 'none', requestBody: { summary } }, { headers: { 'If-Match': old.etag } });
    if ((await this.getEvent(id, key))?.summary !== summary) throw new SafeError('EVENT_UPDATE_READBACK_FAILED');
  }
  async removeEvent(id: string, key: string) {
    const event = await this.getEvent(id, key);
    if (!event || event.status === 'cancelled') return;
    if (event.extendedProperties?.private?.paiosKey !== eventId(key)) throw new SafeError('EVENT_DELETE_UNSAFE');
    try { await this.api.events.delete({ calendarId: id, eventId: eventId(key), sendUpdates: 'none' }); }
    catch (e) { if (![404, 410].includes(httpStatus(e) ?? 0)) throw e; }
    try { const remaining = await this.getEvent(id, key); if (remaining && remaining.status !== 'cancelled') throw new SafeError('EVENT_DELETE_READBACK_FAILED'); }
    catch (e) { if (httpStatus(e) !== 410) throw e; }
  }
  async smokeTest(id: string) {
    return this.state.locked('calendar-smoke', async () => {
      if (this.state.get<string>('calendar-smoke') === 'verified') return { state: 'previously-verified' };
      if (this.state.get<string>('calendar-smoke') === 'failed-cleaned') throw new SafeError('SMOKE_CRUD_UNVERIFIED: event removed but update was not verified');
      const key = 'bootstrap-smoke-v1';
      let body = this.state.get<Event>('calendar-smoke-body');
      if (!body) {
        const start = Temporal.Now.zonedDateTimeISO('Europe/London').add({ days: 1 }).with({ hour: 12, minute: 0, second: 0, millisecond: 0, microsecond: 0, nanosecond: 0 });
        body = { summary: '[PAIOS TEST — removed automatically]', transparency: 'transparent', visibility: 'private',
          start: { dateTime: start.toInstant().toString(), timeZone: 'Europe/London' }, end: { dateTime: start.add({ minutes: 5 }).toInstant().toString(), timeZone: 'Europe/London' } };
        this.state.set('calendar-smoke-body', body);
      }
      if (this.state.get<string>('calendar-smoke') === 'cleanup') {
        await this.removeEvent(id, key);
        const verified = this.state.get<boolean>('calendar-smoke-crud');
        this.state.set('calendar-smoke', verified ? 'verified' : 'failed-cleaned');
        if (!verified) throw new SafeError('SMOKE_CRUD_UNVERIFIED: event removed but update was not verified');
        return { state: 'verified-cleanup-recovered' };
      }
      try {
        await this.putEvent(id, key, body);
        await this.updateEvent(id, key, '[PAIOS TEST — CRUD verified; removing]');
        this.state.set('calendar-smoke-crud', true);
      }
      finally { this.state.set('calendar-smoke', 'cleanup'); await this.removeEvent(id, key); }
      this.state.set('calendar-smoke', 'verified'); this.state.audit('calendar-smoke', 'crud-verified-cleaned');
      return { state: 'verified' };
    });
  }
  async busy(id: string, additional: string[], from: string, to: string): Promise<Interval[]> {
    const result: Interval[] = [];
    for (const calendarId of new Set([id, ...additional])) {
      let pageToken: string | undefined;
      do {
        const { data } = await this.api.events.list({ calendarId, timeMin: from, timeMax: to, singleEvents: true, showDeleted: false, maxResults: 2500, pageToken });
        for (const e of data.items ?? []) {
          if (e.status === 'cancelled' || e.transparency === 'transparent' || e.attendees?.some(a => a.self && a.responseStatus === 'declined')) continue;
          const start = boundary(e.start); const end = boundary(e.end);
          if (!start || !end) throw new SafeError('CALENDAR_EVENT_TIME_UNKNOWN: conflict check incomplete');
          result.push({ start, end });
        }
        pageToken = data.nextPageToken ?? undefined;
      } while (pageToken);
    }
    return result;
  }
}
function boundary(value: Event['start']): string | undefined {
  if (value?.dateTime) return Temporal.Instant.from(value.dateTime).toString();
  if (value?.date) return Temporal.PlainDate.from(value.date).toZonedDateTime({ timeZone: 'Europe/London', plainTime: '00:00' }).toInstant().toString();
}
function sameTime(a: Event['start'], b: Event['start']) { return boundary(a) === boundary(b); }
