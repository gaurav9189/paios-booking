import { describe, expect, it, vi } from 'vitest';
import { Temporal } from '@js-temporal/polyfill';
import { State } from '../../src/state.js';
import { bookJuniorClass, juniorBookingKey, sameJuniorReservationReference, type JuniorScope } from '../../src/classes/junior-booking.js';
import { DirectClassTransport, type ClassTransport } from '../../src/classes/controlled-booking.js';
function fixture() {
  const state = new State(':memory:');
  const scope: JuniorScope = { siteId: 42, date: '2026-11-23', startTime: '18:10', title: 'Fixture junior',
    durationMinutes: 60, courseId: 101, courseInstanceId: 202,
    encodedContactId: Buffer.from('fixture-child').toString('base64'), expectedFirstName: 'Fixture',
    minAge: 3, maxAge: 5, maxOccupancy: 16, maxFeePence: 0,
    source: 'explicit-user-book-both-now-including-football', approvedAt: '2026-11-15T09:00:00Z', expiresAt: '2026-11-15T12:00:00Z' };
  const child = { encodedContactId: scope.encodedContactId, fullName: 'Fixture Child', dateOfBirth: '2022-11-23',
    homeClubSiteId: 42, canBookFor: true, canBookClasses: true, isAdultMember: false, currentMembershipStatus: 'ACTIVE', peakBookingsAllowed: true };
  const session = { siteId: 42, courseId: 101, courseInstanceId: 202, name: scope.title, date: scope.date,
    startTime: scope.startTime, duration: 60, minAge: 3, maxAge: 5, standardPrice: 0, standardPriceDecimal: 0,
    status: 'active', usesStations: false, isPartOfACourse: false };
  let confirmed = false;
  const booking = { siteId: 42, bookedMemberEncodedContactId: scope.encodedContactId, bookingReference: 'held/7',
    date: scope.date, startTime: scope.startTime, duration: 60, status: 'confirmed', type: 'session', details: { courseInstanceId: 202 } };
  const call = vi.fn<ClassTransport['call']>(async (method, path) => {
    if (path.includes('include-others')) return { bookings: confirmed ? [booking] : [] };
    if (path === '/members/me') return { homeClubSiteId: 42, canBookClasses: true, currentMembershipStatus: 'ACTIVE' };
    if (path === '/members/me/associates') return { members: [child] };
    if (path === '/clubs/42/sessions/202') return session;
    if (path.endsWith('mobile_class_purchasing')) return { enabled: true };
    if (path.endsWith('/occupancy')) return { sessionsOccupancy: [{ courseInstanceId: 202, currentOccupancy: 2, maxOccupancy: 16 }] };
    if (path === '/purchases' && method === 'POST') return { purchaseId: 303 };
    if (path.endsWith('/hold')) return { classBookingId: 404, bookingData: { bookingReference: 'held' }, classPrice: { priceInPennies: 0 } };
    if (path.includes('prepare-for-payment')) { confirmed = true; return { needsPayment: false, totalPriceInPennies: 0 }; }
    throw Error('Unexpected fixture call');
  });
  const deps = { state, transport: { call }, now: () => Temporal.Instant.from('2026-11-15T10:00:00Z'),
    liveEnabled: () => true, conflictCount: vi.fn(async () => 0) };
  return { state, scope, child, session, booking, call, deps, confirm: () => { confirmed = true; } };
}
describe('approved standalone junior non-station classes', () => {
  async function rebookingFixture() {
    const f = fixture(); await bookJuniorClass(f.scope, f.deps); f.call.mockClear();
    const scope: JuniorScope = { ...f.scope, source: 'explicit-user-rebook-cancelled-class',
      rebooking: { generation: 1, previousReference: f.booking.bookingReference } };
    let rebooked = false;
    const cancelled = { ...f.booking, status: 'cancelled', bookingReference: 'held' };
    const current = { ...f.booking, bookingReference: 'fresh/8' };
    const original = f.call.getMockImplementation()!;
    f.call.mockImplementation(async (m, p, b) => {
      if (p.includes('include-others')) return { bookings: rebooked ? [current] : [cancelled] };
      if (p.endsWith('/hold')) return { classBookingId: 405, bookingData: { bookingReference: 'fresh' }, classPrice: { priceInPennies: 0 } };
      if (p.includes('prepare-for-payment')) { rebooked = true; return { needsPayment: false, totalPriceInPennies: 0 }; }
      return original(m, p, b);
    });
    return { ...f, rebookScope: scope, cancelled, current };
  }
  it('rebooks only a verified cancelled prior confirmation using a distinct generation, then replays GET-only', async () => {
    const f = await rebookingFixture(), previous = f.state.get(juniorBookingKey(f.scope));
    try {
      const proof = await bookJuniorClass(f.rebookScope, f.deps);
      expect(proof.reference).toBe('fresh/8'); expect(proof.key).toBe(juniorBookingKey(f.scope) + '-rebook-1');
      expect(f.state.get(juniorBookingKey(f.scope))).toEqual(previous);
      expect(f.state.get(proof.key + '-rebooking-lineage')).toMatchObject({providerCancellationVerified:true,previousReference:'held/7'});
      expect(f.state.get(juniorBookingKey(f.scope) + '-active-generation')).toBe(proof.key);
      f.call.mockClear(); expect((await bookJuniorClass(f.rebookScope, f.deps)).replay).toBe(true);
      expect(f.call.mock.calls.every(([m]) => m === 'GET')).toBe(true);
    } finally { f.state.close(); }
  });
  it.each(['unknown-prior', 'wrong-reference', 'still-active', 'missing-cancellation', 'wrong-child'])('blocks rebooking %s without resetting prior state', async kind => {
    const f = await rebookingFixture(), priorKey = juniorBookingKey(f.scope), original = f.call.getMockImplementation()!;
    if (kind === 'unknown-prior') f.state.set(priorKey, {...f.state.get<any>(priorKey),phase:'unknown'});
    if (kind === 'wrong-reference') f.rebookScope.rebooking!.previousReference = 'wrong-reference';
    if (kind === 'still-active') f.cancelled.status = 'confirmed';
    if (kind === 'missing-cancellation') f.call.mockImplementation(async(m,p,b)=>p.includes('include-others')?{bookings:[]}:original(m,p,b));
    if (kind === 'wrong-child') f.cancelled.bookedMemberEncodedContactId = 'another-child';
    const prior = f.state.get(priorKey);
    try { await expect(bookJuniorClass(f.rebookScope,f.deps)).rejects.toThrow();
      expect(f.call.mock.calls.every(([m])=>m==='GET')).toBe(true);expect(f.state.get(priorKey)).toEqual(prior);
      expect(f.state.get(juniorBookingKey(f.rebookScope))).toBeUndefined();
    } finally { f.state.close(); }
  });
  it('does not escape an unknown rebooking by changing generation or approval', async () => {
    const f=await rebookingFixture(),original=f.call.getMockImplementation()!;
    f.call.mockImplementation(async(m,p,b)=>{if(p.endsWith('/hold'))throw Error('timeout');return original(m,p,b);});
    try {
      await expect(bookJuniorClass(f.rebookScope,f.deps)).rejects.toThrow('timeout');f.call.mockClear();
      await expect(bookJuniorClass(f.rebookScope,f.deps)).rejects.toThrow('JUNIOR_RECONCILIATION_REQUIRED');
      await expect(bookJuniorClass({...f.rebookScope,rebooking:{generation:2,previousReference:'unknown'}},f.deps)).rejects.toThrow('JUNIOR_REBOOK_PRIOR_PROOF_REQUIRED');
      await expect(bookJuniorClass({...f.rebookScope,title:'Changed'},f.deps)).rejects.toThrow('JUNIOR_APPROVAL_CHANGED_RECONCILE');
      expect(f.call.mock.calls.every(([m])=>m==='GET')).toBe(true);
    } finally{f.state.close();}
  });
  it('does not treat a cancellation as permission to reset the original generation', async () => {
    const f=await rebookingFixture();try{await expect(bookJuniorClass(f.scope,f.deps)).rejects.toThrow('JUNIOR_RECONCILIATION_REQUIRED');
      expect(f.call.mock.calls.every(([m])=>m==='GET')).toBe(true);}finally{f.state.close();}
  });
  it('refuses a rebooking attempt whose durable cancellation lineage is missing',async()=>{
    const f=await rebookingFixture();f.state.set(juniorBookingKey(f.rebookScope),{phase:'unknown',approvalDigest:(await import('node:crypto')).createHash('sha256').update(JSON.stringify(f.rebookScope)).digest('hex')});
    try{await expect(bookJuniorClass(f.rebookScope,f.deps)).rejects.toThrow('JUNIOR_REBOOK_LINEAGE_REQUIRED');expect(f.call).not.toHaveBeenCalled();}
    finally{f.state.close();}
  });
  it.each([['series','series/123',true],['series/123','series',true],['series','series/abc',false],['series','series/1/2',false],['series/1','series/12',false]])
    ('normalises only a single native numeric suffix %s %s', (a,b,expected)=>expect(sameJuniorReservationReference(a as string,b as string)).toBe(expected));
  it('reuses an existing exact reservation even with submissions disabled and no attempt record',async()=>{
    const f=fixture();f.confirm();f.deps.liveEnabled=()=>false;
    try{expect((await bookJuniorClass(f.scope,f.deps)).confirmed).toBe(true);expect(f.call.mock.calls.every(([m])=>m==='GET')).toBe(true);}
    finally{f.state.close();}
  });
  it('rejects duplicate provider reservations instead of assuming confirmation is unique',async()=>{
    const f=fixture(),original=f.call.getMockImplementation()!;
    f.call.mockImplementation(async(m,p,b)=>p.includes('include-others')?{bookings:[f.booking,f.booking]}:original(m,p,b));
    try{await expect(bookJuniorClass(f.scope,f.deps)).rejects.toThrow('JUNIOR_DUPLICATE_PROVIDER_BOOKING');expect(f.call.mock.calls.every(([m])=>m==='GET')).toBe(true);}finally{f.state.close();}
  });
  it('completes one free class without station calls and replays with GETs only', async () => {
    const f = fixture(); try {
      const result = await bookJuniorClass(f.scope, f.deps);
      expect(result).toMatchObject({ confirmed: true, start: '2026-11-23T18:10:00Z', end: '2026-11-23T19:10:00Z', pricePence: 0 });
      expect(f.call.mock.calls.filter(([m]) => m !== 'GET').map(([, p]) => p))
        .toEqual(['/purchases', '/clubs/42/classes/sessions/202/hold', '/members/me/purchases/303/prepare-for-payment?adyenDecomV2=true']);
      expect(f.call.mock.calls.find(([, p]) => p.endsWith('/hold'))?.[2]).toEqual({ purchaseId: 303, contactId: 'fixture-child', courseId: 101 });
      f.call.mockClear(); expect((await bookJuniorClass(f.scope, f.deps)).replay).toBe(true);
      expect(f.call.mock.calls.every(([m]) => m === 'GET')).toBe(true);
    } finally { f.state.close(); }
  });
  it.each(['adult','wrong-child','unlinked','inactive','age','club','title','station','fee','expiry','disabled','conflict'])
    ('blocks %s before mutation', async kind => {
      const f = fixture();
      if (kind === 'adult') f.child.isAdultMember = true;
      if (kind === 'wrong-child') f.child.fullName = 'Another Child';
      if (kind === 'unlinked') f.child.canBookFor = false;
      if (kind === 'inactive') f.child.currentMembershipStatus = 'INACTIVE';
      if (kind === 'age') f.child.dateOfBirth = '2010-01-01';
      if (kind === 'club') f.child.homeClubSiteId = 99;
      if (kind === 'title') f.session.name = 'Substitution';
      if (kind === 'station') f.session.usesStations = true;
      if (kind === 'fee') f.session.standardPrice = 1;
      if (kind === 'expiry') f.scope.expiresAt = '2026-11-15T09:59:59Z';
      if (kind === 'disabled') f.deps.liveEnabled = () => false;
      if (kind === 'conflict') f.deps.conflictCount = vi.fn(async () => 1);
      try { await expect(bookJuniorClass(f.scope, f.deps)).rejects.toThrow(); expect(f.call.mock.calls.every(([m]) => m === 'GET')).toBe(true); }
      finally { f.state.close(); }
    });
  it('never retries an unknown hold; reconciles later definitive proof with reads', async () => {
    const f = fixture(), original = f.call.getMockImplementation()!;
    f.call.mockImplementation(async (m,p,b) => {
      if (p.endsWith('/hold')) {
        expect(f.state.get(juniorBookingKey(f.scope))).toMatchObject({ phase: 'unknown', pending: 'hold' });
        throw Error('timeout');
      } return original(m,p,b);
    });
    try {
      await expect(bookJuniorClass(f.scope,f.deps)).rejects.toThrow('timeout'); f.call.mockClear();
      await expect(bookJuniorClass(f.scope,f.deps)).rejects.toThrow('JUNIOR_RECONCILIATION_REQUIRED');
      expect(f.call.mock.calls.every(([m])=>m==='GET')).toBe(true);
      f.confirm(); f.call.mockClear(); expect((await bookJuniorClass(f.scope,f.deps)).confirmed).toBe(true);
      expect(f.call.mock.calls.every(([m])=>m==='GET')).toBe(true);
    } finally { f.state.close(); }
  });
  it.each([undefined,100])('does not complete an unknown/nonzero held price %s',async price=>{
    const f=fixture(),original=f.call.getMockImplementation()!;
    f.call.mockImplementation(async(m,p,b)=>p.endsWith('/hold')?{classBookingId:404,bookingData:{bookingReference:'held'},price:price===undefined?undefined:{priceInPennies:price}}:original(m,p,b));
    try { await expect(bookJuniorClass(f.scope,f.deps)).rejects.toThrow('JUNIOR_FEE_NOT_APPROVED');expect(f.call.mock.calls.some(([,p])=>p.includes('prepare-for-payment'))).toBe(false); }
    finally{f.state.close();}
  });
  it('blocks unknown or charged completion without payment/cancellation or a false confirmed state',async()=>{
    const f=fixture(),original=f.call.getMockImplementation()!;
    f.call.mockImplementation(async(m,p,b)=>p.includes('prepare-for-payment')?{needsPayment:true,totalPriceInPennies:100}:original(m,p,b));
    try{await expect(bookJuniorClass(f.scope,f.deps)).rejects.toThrow('JUNIOR_PAYMENT_REQUIRED_STOPPED');expect(f.state.get(juniorBookingKey(f.scope))).toMatchObject({phase:'unknown',pending:'complete'});expect(f.call.mock.calls.every(([,p])=>!/cancel|make-payment|station-booking/.test(p))).toBe(true);}finally{f.state.close();}
  });
  it('rejects changed approval rather than resetting an unknown attempt',async()=>{
    const f=fixture();try{await bookJuniorClass(f.scope,f.deps);await expect(bookJuniorClass({...f.scope,title:'Changed'},f.deps)).rejects.toThrow('JUNIOR_APPROVAL_CHANGED_RECONCILE');}finally{f.state.close();}
  });
  it('uses London DST arithmetic and prohibits booking before release',async()=>{
    const f=fixture();f.scope.date='2027-03-29';f.scope.approvedAt='2027-03-01T00:00:00Z';f.scope.expiresAt='2027-03-29T12:00:00Z';f.deps.now=()=>Temporal.Instant.from('2027-03-20T18:09:59Z');
    try{await expect(bookJuniorClass(f.scope,f.deps)).rejects.toThrow('JUNIOR_TIME_OUTSIDE_APPROVAL');expect(f.call.mock.calls.every(([m])=>m==='GET')).toBe(true);}finally{f.state.close();}
  });
  it('binds actual capacity to the transport instead of the bike pilot capacity',async()=>{
    const evidence:any[]=[];let request:RequestInit|undefined;
    const api=new DirectClassTransport('fixture',evidence,async(_u,init)=>{request=init;return Response.json({ok:true});},{documentedHeaders:true,maxOccupancy:16});
    await api.call('POST','/clubs/42/classes/sessions/202/hold',{});expect(request?.headers).toMatchObject({'X-Session-Max-Occupancy':'16'});
  });
});
