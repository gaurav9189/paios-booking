import { describe, expect, it, vi } from 'vitest';
import { Temporal } from '@js-temporal/polyfill';
import { State } from '../../src/state.js';
import type { Vault } from '../../src/security/vault.js';
import type { ClassTransport } from '../../src/classes/controlled-booking.js';
import { bookJuniorClass, juniorBookingKey, type JuniorScope } from '../../src/classes/junior-booking.js';
import { executeDueMondayRelease, executeMondayReview, executeMondaySelection, mondayDate, publicMondayReview, reviewMondayClasses } from '../../src/classes/monday-control.js';
import { nextMondayReleases } from '../../src/classes/weekly-release.js';

function fixture() {
  const state = new State(':memory:'), values = new Map<string, unknown>();
  const vault: Vault = { get: async <T>(key: string) => values.get(key) as T | undefined,
    set: async (key, value) => { values.set(key, value); }, delete: async key => { values.delete(key); } };
  const binding = { encodedContactId: Buffer.from('fixture-child').toString('base64'), expectedFirstName: 'Fixture' };
  const member = { homeClubSiteId: 42, canBookClasses: true, currentMembershipStatus: 'ACTIVE' };
  const child = { ...member, ...binding, fullName: 'Fixture Child', dateOfBirth: '2022-05-10', canBookFor: true,
    isAdultMember: false, peakBookingsAllowed: true };
  const sessions = ['17:10', '18:10'].map((time, i) => ({ siteId: 42, courseId: 100 + i, courseInstanceId: 200 + i,
    date: '2026-11-23', startTime: time, name: i ? 'Creative Play (3–5)' : "Let's Play Football (3-5's)",
    duration: 60, minAge: 3, maxAge: 5, standardPrice: 0, standardPriceDecimal: 0, status: 'active', usesStations: false, isPartOfACourse: false }));
  const bookings: any[] = [];
  const occupancy = sessions.map(s => ({ courseInstanceId: s.courseInstanceId, currentOccupancy: 2, maxOccupancy: 16 }));
  const call = vi.fn<ClassTransport['call']>(async (method, path, body) => {
    if (method !== 'GET') {
      if (path === '/purchases') return { purchaseId: 300 };
      if (path.endsWith('/hold')) {
        const id = Number(path.split('/').at(-2));
        return { classBookingId: id + 100, bookingData: { bookingReference: `held-${id}` }, classPrice: { priceInPennies: 0 } };
      }
      if (path.includes('prepare-for-payment')) {
        const held = call.mock.calls.filter(([, p]) => p.endsWith('/hold')).at(-1)!;
        const id = Number(held[1].split('/').at(-2)), s = sessions.find(s => s.courseInstanceId === id)!;
        bookings.push({ siteId: 42, bookedMemberEncodedContactId: binding.encodedContactId, status: 'confirmed',
          bookingReference: `held-${id}/1`, date: s.date, startTime: s.startTime, duration: 60, type: 'session', details: { courseInstanceId: id } });
        return { needsPayment: false, totalPriceInPennies: 0 };
      }
    }
    if (path === '/members/me') return member;
    if (path === '/members/me/associates') return { members: [child] };
    if (path.includes('include-others')) return { bookings };
    if (path.endsWith('/timetable')) return { sessionsDetails: sessions };
    if (path.endsWith('/occupancy')) return { sessionsOccupancy: occupancy };
    if (path.endsWith('mobile_class_purchasing')) return { enabled: true };
    const s = sessions.find(s => path === `/clubs/42/sessions/${s.courseInstanceId}`);
    if (s) return s;
    throw new Error(`Unexpected fixture route ${path}`);
  });
  const now = () => Temporal.Instant.from('2026-11-15T15:00:00Z');
  const deps = { state, vault, now, transport: { call }, conflictCount: vi.fn(async () => 0),
    liveEnabled: () => true, signedTransport: vi.fn(async () => ({ call })), mirror: vi.fn(async () => {}) };
  const review = () => reviewMondayClasses('2026-11-23', binding, deps);
  return { state, values, vault, binding, member, child, sessions, bookings, occupancy, call, deps, review };
}
describe('self-service Monday junior control', () => {
  it('allows booking a single displayed available slot while the other remains full', async () => {
    const f = fixture();
    try {
      f.occupancy[0]!.currentOccupancy = f.occupancy[0]!.maxOccupancy;
      const review = await f.review();
      expect(review.slots.map(s => s.status)).toEqual(['blocked', 'ready']);
      await expect(executeMondaySelection(review, 'both', f.deps)).rejects.toThrow('MONDAY_SELECTION_NOT_AVAILABLE');
      expect(f.deps.signedTransport).not.toHaveBeenCalled();
      const result = await executeMondaySelection(review, '2', f.deps);
      expect(result.map(s => s.time)).toEqual(['18:10']);
      expect(f.bookings.map(b => b.startTime)).toEqual(['18:10']);
    } finally { f.state.close(); }
  });
  it('offers only explicit rebooking of the verified cancellation and keeps the other class confirmed', async () => {
    const f = fixture();
    try {
      await executeMondayReview(await f.review(), 'BOOK 2026-11-23', f.deps);
      const old = f.bookings[0];
      old.status = 'cancelled';
      old.bookingReference = old.bookingReference.split('/')[0];
      const review = await reviewMondayClasses('2026-11-23', f.binding, { ...f.deps, rebookingState: f.state });
      expect(review.slots.map(s => s.status)).toEqual(['ready', 'confirmed']);
      expect(review.slots[0]?.target?.rebooking?.generation).toBe(1);
      f.deps.signedTransport.mockClear();
      await expect(executeMondaySelection(review, '1', f.deps)).rejects.toThrow('MONDAY_SELECTION_NOT_AVAILABLE');
      expect(f.deps.signedTransport).not.toHaveBeenCalled();
      const result = await executeMondaySelection(review, 'rebook 1', f.deps);
      expect(result.map(s => s.time)).toEqual(['17:10']);
      expect(f.bookings.filter(b => b.status === 'confirmed').map(b => b.startTime).sort()).toEqual(['17:10', '18:10']);
      expect(f.deps.signedTransport.mock.calls).toHaveLength(1);
    } finally { f.state.close(); }
  });
  it('does not offer another booking if an earlier reservation disappears without cancellation proof', async () => {
    const f = fixture();
    try {
      await executeMondaySelection(await f.review(), '1', f.deps);
      f.bookings.length = 0;
      const review = await reviewMondayClasses('2026-11-23', f.binding, { ...f.deps, rebookingState: f.state });
      expect(review.slots[0]).toMatchObject({ status: 'blocked' });
      expect(review.slots[0]?.target?.rebooking).toBeUndefined();
    } finally { f.state.close(); }
  });
  it('reconciles the active rebooking generation through the ordinary Monday control without another submission',async()=>{
    const f=fixture();try{
      await executeMondayReview(await f.review(),'BOOK 2026-11-23',f.deps);
      const target=(await f.review()).slots[1]!.target!,base=juniorBookingKey(target as JuniorScope);
      const old=f.values.get(base+'-scope') as JuniorScope,previous=f.bookings.find(b=>b.startTime==='18:10');
      previous.status='cancelled';
      const scope:JuniorScope={...old,source:'explicit-user-rebook-cancelled-class',rebooking:{generation:1,previousReference:previous.bookingReference}};
      f.values.set(juniorBookingKey(scope)+'-scope',scope);
      await bookJuniorClass(scope,{...f.deps,transport:f.deps.transport});
      f.call.mockClear();f.deps.signedTransport.mockClear();f.deps.mirror.mockClear();
      await executeMondayReview(await f.review(),'BOOK 2026-11-23',f.deps);
      expect(f.call.mock.calls.every(([m])=>m==='GET')).toBe(true);expect(f.deps.signedTransport).not.toHaveBeenCalled();
      expect((f.deps.mirror.mock.calls as any[])[1][1].key).toBe(juniorBookingKey(scope));
    }finally{f.state.close();}
  });
  it('does not replace a missing active-generation record with a fresh approval',async()=>{
    const f=fixture();try{
      await executeMondayReview(await f.review(),'BOOK 2026-11-23',f.deps);
      const target=(await f.review()).slots[1]!.target!,base=juniorBookingKey(target as JuniorScope);
      f.state.set(base+'-active-generation',base+'-rebook-99');f.call.mockClear();
      await expect(executeMondayReview(await f.review(),'BOOK 2026-11-23',f.deps)).rejects.toThrow('MONDAY_PRIOR_APPROVAL_RECONCILIATION_REQUIRED');
      expect(f.call.mock.calls.every(([m])=>m==='GET')).toBe(true);expect(f.values.has(base+'-rebook-99-scope')).toBe(false);
    }finally{f.state.close();}
  });
  it('runs the two releases independently and reuses the first exact confirmation on replay', async () => {
    const f = fixture();
    try {
      f.deps.now = () => Temporal.Instant.from('2026-11-14T17:10:00Z');
      await expect(executeDueMondayRelease('18:10', f.binding, f.deps)).rejects.toThrow('MONDAY_SLOT_NOT_DUE');
      expect(f.call).not.toHaveBeenCalled();
      await executeDueMondayRelease('17:10', f.binding, f.deps);
      expect(f.bookings.map(b => b.startTime)).toEqual(['17:10']);
      f.call.mockClear();
      await executeDueMondayRelease('17:10', f.binding, f.deps);
      expect(f.call.mock.calls.every(([method]) => method === 'GET')).toBe(true);
      f.deps.now = () => Temporal.Instant.from('2026-11-14T18:10:00Z');
      await executeDueMondayRelease('18:10', f.binding, f.deps);
      expect(f.bookings.map(b => b.startTime)).toEqual(['17:10', '18:10']);
    } finally { f.state.close(); }
  });
  it('skips a missed release, using London wall time after the clocks change', () => {
    const slots = nextMondayReleases(Temporal.Instant.from('2027-03-27T17:20:01Z'));
    expect(slots.map(({date, opens}) => [date, opens])).toEqual([
      ['2027-04-12', '2027-04-03T16:10:00Z'], ['2027-04-05', '2027-03-27T18:10:00Z'],
    ]);
  });
  it('reports provider confirmation without claiming calendar verification in DL-only operation', async () => {
    const f = fixture();
    try {
      const out = await executeDueMondayRelease('17:10', f.binding, { ...f.deps,
        now: () => Temporal.Instant.from('2026-11-14T17:10:00Z'), mirror: async () => false });
      expect(out).toEqual([expect.objectContaining({ confirmed: true, familyCalendarReadback: false })]);
      expect(f.bookings).toHaveLength(1);
      expect(f.deps.signedTransport).toHaveBeenCalledTimes(1);
    } finally { f.state.close(); }
  });
  it('cannot submit when a calendar check finishes outside the permitted release window', async () => {
    const f = fixture();
    try {
      f.deps.now = () => Temporal.Instant.from('2026-11-14T17:19:59Z');
      f.deps.conflictCount.mockImplementation(async () => {
        f.deps.now = () => Temporal.Instant.from('2026-11-14T17:20:01Z');
        return 0;
      });
      await expect(executeDueMondayRelease('17:10', f.binding, f.deps)).rejects.toThrow('MONDAY_SLOT_NOT_DUE');
      expect(f.call.mock.calls.every(([method]) => method === 'GET')).toBe(true);
    } finally { f.state.close(); }
  });
  it('blocks an ambiguous slot even when the releases run separately', async () => {
    const f = fixture();
    try {
      f.sessions.push({ ...f.sessions[0]!, courseInstanceId: 400 });
      f.deps.now = () => Temporal.Instant.from('2026-11-14T17:10:00Z');
      await expect(executeDueMondayRelease('17:10', f.binding, f.deps)).rejects.toThrow('More than one age');
      expect(f.call.mock.calls.every(([method]) => method === 'GET')).toBe(true);
    } finally { f.state.close(); }
  });
  it('discovers by age and time despite changing names, with no mutations or signing', async () => {
    const f = fixture(); try {
      const review = await f.review();
      expect(review.slots.map(s => s.title)).toEqual(["Let's Play Football (3-5's)", 'Creative Play (3–5)']);
      expect(review.slots.map(s => s.status)).toEqual(['ready', 'ready']);
      expect(f.call.mock.calls.every(([m]) => m === 'GET')).toBe(true);
      expect(f.deps.signedTransport).not.toHaveBeenCalled();
      const safe = JSON.stringify(publicMondayReview(review));
      expect(safe).not.toContain(f.binding.encodedContactId); expect(safe).not.toContain('courseInstanceId');
    } finally { f.state.close(); }
  });
  it.each(['wrong-age', 'missing', 'ambiguous', 'fee', 'unknown-price', 'station', 'course', 'full', 'conflict', 'provider-conflict'])
    ('blocks %s instead of silently substituting or submitting', async kind => {
      const f = fixture();
      if (kind === 'wrong-age') f.sessions[0]!.minAge = 6;
      if (kind === 'missing') f.sessions.shift();
      if (kind === 'ambiguous') f.sessions.push({ ...f.sessions[0]!, courseInstanceId: 999, name: 'Another activity' });
      if (kind === 'fee') f.sessions[0]!.standardPrice = 1;
      if (kind === 'unknown-price') (f.sessions[0] as any).standardPriceDecimal = undefined;
      if (kind === 'station') f.sessions[0]!.usesStations = true;
      if (kind === 'course') f.sessions[0]!.isPartOfACourse = true;
      if (kind === 'full') f.occupancy[0]!.currentOccupancy = 16;
      if (kind === 'conflict') f.deps.conflictCount.mockResolvedValue(1);
      if (kind === 'provider-conflict') f.bookings.push({ siteId: 42, bookedMemberEncodedContactId: f.binding.encodedContactId,
        status: 'confirmed', bookingReference: 'other', date: '2026-11-23', startTime: '17:00', duration: 30, type: 'session' });
      try { const review = await f.review(); expect(review.slots.some(s => s.status === 'blocked')).toBe(true);
        await expect(executeMondayReview(review, 'BOOK 2026-11-23', f.deps)).rejects.toThrow('MONDAY_REVIEW_BLOCKED');
        expect(f.call.mock.calls.every(([m]) => m === 'GET')).toBe(true);
      } finally { f.state.close(); }
    });
  it.each(['wrong-child', 'unlinked', 'age', 'adult', 'inactive'])('rejects %s eligibility during preview', async kind => {
    const f = fixture();
    if (kind === 'wrong-child') f.child.fullName = 'Another Child';
    if (kind === 'unlinked') f.child.canBookFor = false;
    if (kind === 'age') f.child.dateOfBirth = '2015-01-01';
    if (kind === 'adult') f.child.isAdultMember = true;
    if (kind === 'inactive') f.child.currentMembershipStatus = 'INACTIVE';
    try { await expect(f.review()).rejects.toThrow('JUNIOR_MEMBER_INELIGIBLE'); expect(f.call.mock.calls.every(([m]) => m === 'GET')).toBe(true); }
    finally { f.state.close(); }
  });
  it('requires the reviewed exact date confirmation and a fresh review before any signing or vault write', async () => {
    const f = fixture(); try {
      const review = await f.review();
      await expect(executeMondayReview(review, 'yes', f.deps)).rejects.toThrow('MONDAY_EXACT_CONFIRMATION_REQUIRED');
      f.deps.now = () => Temporal.Instant.from('2026-11-15T15:10:01Z');
      await expect(executeMondayReview(review, 'BOOK 2026-11-23', f.deps)).rejects.toThrow('MONDAY_REVIEW_EXPIRED');
      expect(f.values.size).toBe(0); expect(f.deps.signedTransport).not.toHaveBeenCalled();
    } finally { f.state.close(); }
  });
  it('ignores unrelated long classes and zero-capacity entries without weakening selected capacity checks', async () => {
    const f = fixture(); try {
      f.sessions.push({ ...f.sessions[0]!, courseInstanceId: 999, startTime: '09:00', duration: 360 });
      f.occupancy.push({ courseInstanceId: 999, currentOccupancy: 0, maxOccupancy: 0 });
      const review = await f.review();
      expect(review.slots.every(s => s.status === 'ready')).toBe(true);
      await executeMondayReview(review, 'BOOK 2026-11-23', f.deps);
      expect(f.bookings).toHaveLength(2);
    } finally { f.state.close(); }
  });
  it('honours the kill switch before signing, and sends no booking mutations', async () => {
    const f = fixture(); try {
      const review = await f.review(); f.deps.liveEnabled = () => false;
      await expect(executeMondayReview(review, 'BOOK 2026-11-23', f.deps)).rejects.toThrow('JUNIOR_LIVE_DISABLED');
      expect(f.deps.signedTransport).not.toHaveBeenCalled(); expect(f.call.mock.calls.every(([m]) => m === 'GET')).toBe(true);
    } finally { f.state.close(); }
  });
  it('confirms the first free non-station result before attempting the second, then replays with GETs only', async () => {
    const f = fixture(); try {
      const review = await f.review();
      f.deps.mirror.mockImplementation(async () => { expect(f.bookings.length).toBe(f.deps.mirror.mock.calls.length); });
      expect(await executeMondayReview(review, 'BOOK 2026-11-23', f.deps)).toHaveLength(2);
      expect(f.bookings).toHaveLength(2); expect(f.deps.mirror).toHaveBeenCalledTimes(2);
      expect(f.call.mock.calls.filter(([m]) => m !== 'GET')).toHaveLength(6);
      f.call.mockClear(); f.deps.signedTransport.mockClear(); f.deps.mirror.mockReset();
      expect(await executeMondayReview(await f.review(), 'BOOK 2026-11-23', f.deps)).toHaveLength(2);
      expect(f.deps.signedTransport).not.toHaveBeenCalled(); expect(f.call.mock.calls.every(([m]) => m === 'GET')).toBe(true);
    } finally { f.state.close(); }
  });
  it('stops after calendar failure, retaining provider proof; retry repairs without rebooking the first', async () => {
    const f = fixture(); try {
      f.deps.mirror.mockRejectedValueOnce(new Error('calendar unavailable'));
      await expect(executeMondayReview(await f.review(), 'BOOK 2026-11-23', f.deps)).rejects.toThrow('calendar unavailable');
      expect(f.bookings).toHaveLength(1);
      f.call.mockClear();
      await executeMondayReview(await f.review(), 'BOOK 2026-11-23', f.deps);
      expect(f.call.mock.calls.filter(([, p]) => p.endsWith('/200/hold'))).toHaveLength(0);
      expect(f.bookings).toHaveLength(2);
    } finally { f.state.close(); }
  });
  it('does not reset or resubmit an unknown hold when a user confirms again', async () => {
    const f = fixture(), original = f.call.getMockImplementation()!;
    f.call.mockImplementation(async (m, p, b) => { if (p.endsWith('/hold')) throw Error('timeout'); return original(m, p, b); });
    try {
      await expect(executeMondayReview(await f.review(), 'BOOK 2026-11-23', f.deps)).rejects.toThrow('timeout');
      expect(f.state.get('monday-self-service-last-run')).toMatchObject({ status: 'stopped', results: [] });
      f.call.mockClear(); f.deps.signedTransport.mockClear();
      await expect(executeMondayReview(await f.review(), 'BOOK 2026-11-23', f.deps)).rejects.toThrow('JUNIOR_RECONCILIATION_REQUIRED');
      expect(f.call.mock.calls.every(([m]) => m === 'GET')).toBe(true); expect(f.deps.signedTransport).not.toHaveBeenCalled();
    } finally { f.state.close(); }
  });
  it('reuses the original private pilot approval for an existing confirmed attempt without changing its digest', async () => {
    const f = fixture(); try {
      await executeMondayReview(await f.review(), 'BOOK 2026-11-23', f.deps);
      const review = await f.review(), target = review.slots[0]!.target!, key = juniorBookingKey(target as JuniorScope);
      const saved = f.values.get(`${key}-scope`); f.values.delete(`${key}-scope`); f.values.set('junior-now-1710-scope', saved);
      f.call.mockClear();
      await executeMondayReview(review, 'BOOK 2026-11-23', f.deps);
      expect(f.call.mock.calls.every(([m]) => m === 'GET')).toBe(true);
      expect(f.values.get('junior-now-1710-scope')).toEqual(saved);
    } finally { f.state.close(); }
  });
  it('rejects a changed target rather than replacing an existing attempt approval', async () => {
    const f = fixture(); try {
      await executeMondayReview(await f.review(), 'BOOK 2026-11-23', f.deps);
      f.sessions[0]!.name = 'Renamed after approval'; f.call.mockClear();
      await expect(executeMondayReview(await f.review(), 'BOOK 2026-11-23', f.deps)).rejects.toThrow('MONDAY_PRIOR_APPROVAL_RECONCILIATION_REQUIRED');
      expect(f.call.mock.calls.every(([m]) => m === 'GET')).toBe(true);
    } finally { f.state.close(); }
  });
  it('validates Monday and London release across the clock change', async () => {
    const f = fixture(); try {
      expect(() => mondayDate('2026-11-24')).toThrow('MONDAY_DATE_REQUIRED');
      expect(() => mondayDate('not-a-date')).toThrow('MONDAY_DATE_INVALID');
      f.sessions.forEach(s => { s.date = '2027-03-29'; });
      f.deps.now = () => Temporal.Instant.from('2027-03-20T17:09:59Z');
      const review = await reviewMondayClasses('2027-03-29', f.binding, f.deps);
      expect(review.slots[0]!.release).toBe('2027-03-20T17:10:00Z');
      expect(review.slots[0]!.reasons).toContain('Booking release has not opened');
      f.deps.now = () => Temporal.Instant.from('2027-03-20T18:10:00Z');
      expect((await reviewMondayClasses('2027-03-29', f.binding, f.deps)).slots[1]!.status).toBe('ready');
    } finally { f.state.close(); }
  });
});
