import {afterEach,describe,expect,it,vi} from 'vitest';
import {State} from '../../src/state.js';
import type {Vault} from '../../src/security/vault.js';
import type {JuniorScope} from '../../src/classes/junior-booking.js';
import {prepareReviewedClassClient,prepareScheduledClassClient,weeklyAuthPolicyKey} from '../../src/classes/scheduled-client.js';
import {SafeError} from '../../src/security/errors.js';
const now=Date.parse('2026-11-28T17:10:00Z');
afterEach(()=>vi.useRealTimers());
function fixture(){
 vi.useFakeTimers({toFake:['Date']});vi.setSystemTime(now);
 const state=new State(':memory:');
 const scope:JuniorScope={siteId:42,date:'2026-12-07',startTime:'17:10',title:'Synthetic junior class',durationMinutes:60,
  courseId:100,courseInstanceId:200,encodedContactId:'synthetic-child',expectedFirstName:'Synthetic',minAge:3,maxAge:5,
  maxOccupancy:16,maxFeePence:0,source:'weekly-monday-release',approvedAt:new Date(now).toISOString(),expiresAt:new Date(now+900000).toISOString()};
 const credentials={clientId:'11111111-1111-4111-8111-111111111111',sessionId:'22222222-2222-4222-8222-222222222222',
  publicKey:'synthetic-own-public-key',secretKeyBase64:Buffer.from('synthetic-own-secret').toString('base64'),issuedAt:now,expiresAt:now+3600000};
 const values=new Map<string,unknown>([
  [weeklyAuthPolicyKey,{enabled:true,source:'explicit-user-cloud-weekly-fresh-token-and-own-device',approvedAt:'2026-11-22T23:00:00Z',
   child:scope.encodedContactId,siteId:42,forceTokenRefresh:true,recoverDeviceMismatch:true,maxFeePence:0}],
  ['weekly-junior-write-proof',{child:scope.encodedContactId,bookingKey:'synthetic-live-proof'}],
  ['david-lloyd-own-signing-key',credentials],
  ['david-lloyd-tokens',{accessToken:'synthetic-old-access',refreshToken:'synthetic-refresh',obtainedAt:now-60000,expiresAt:now+3600000}],
 ]);
 const vault:Vault={get:async<T>(k:string)=>values.get(k) as T|undefined,set:async(k,v)=>{values.set(k,v);},delete:async k=>{values.delete(k);}};
 state.set('synthetic-live-proof',{phase:'confirmed'});state.set('david-lloyd-own-client-registration',{phase:'registered'});
 const token={accessToken:'synthetic-fresh-access',refreshToken:'synthetic-rotated-refresh',obtainedAt:now,expiresAt:now+3600000};
 const loadTokens=vi.fn(async(_vault:Vault,_http?:typeof fetch,_now?:number,force?:boolean)=>{
  expect(force).toBe(true);expect(state.get<any>('scheduled-dl-token-refresh').phase).toBe('unknown');
  await vault.set('david-lloyd-tokens',token);return token;
 });
 const sent:boolean[]=[];
 const http=vi.fn<typeof fetch>(async(input,init)=>{
  const path=new URL(String(input)).pathname,headers=new Headers(init?.headers);
  expect(headers.get('X-Auth-Token')).toBe(token.accessToken);
  if(path==='/members/me')return Response.json({encodedContactId:'synthetic-member',homeClubSiteId:42,canBookClasses:true});
  if(path==='/register-device'){
   expect(headers.get('X-Device-Id')).toBe(credentials.clientId);expect(headers.get('X-Session-Id')).toBe(credentials.sessionId);
   sent.push(JSON.parse(String(init?.body)).isNewLogin);return new Response(null,{status:200});
  }
  throw Error('Unexpected auth route');
 });
 return{state,vault,values,scope,credentials,token,loadTokens,http,sent};
}
describe('standing weekly own-client authentication',()=>{
 it('renews and verifies the same device after a local exact selection, with no cloud policy dependency',async()=>{
  const f=fixture();f.values.delete(weeklyAuthPolicyKey);f.state.set('david-lloyd-own-client-registration',{phase:'declined',codes:['device_mismatch']});
  try{
   const scope={...f.scope,source:'self-service-exact-session-review' as const};
   const ready=await prepareReviewedClassClient(scope,f.vault,f.state,{loadTokens:f.loadTokens,http:f.http},now);
   expect(f.sent).toEqual([true,false]);
   expect(ready.evidence).toMatchObject({forcedTokenRefresh:true,identityVerified:true,recoveredMismatch:true,standingApprovalUsed:false});
   expect(ready.credentials.clientId).toBe(f.credentials.clientId);
  }finally{f.state.close();}
 });
 it('forces refresh even for an unexpired token, uses the fresh token and checks the stable own identity',async()=>{
  const f=fixture();try{
   const r=await prepareScheduledClassClient(f.scope,f.vault,f.state,{loadTokens:f.loadTokens,http:f.http},now);
   expect(f.loadTokens).toHaveBeenCalledTimes(1);expect(f.sent).toEqual([false]);
   expect(r.evidence).toMatchObject({forcedTokenRefresh:true,identityVerified:true,recoveredMismatch:false,bookingWrites:0});
   expect(r.credentials.clientId).toBe(f.credentials.clientId);
   expect(JSON.stringify(r.evidence)).not.toContain(f.token.accessToken);
  }finally{f.state.close();}
 });
 it.each(['declined','registered'])('recovers a verified mismatch once using standing approval from %s',async phase=>{
  const f=fixture();
  if(phase==='declined')f.state.set('david-lloyd-own-client-registration',{phase:'declined',codes:['device_mismatch']});
  else{const original=f.http.getMockImplementation()!;let declined=false;f.http.mockImplementation(async(input,init)=>{
   if(new URL(String(input)).pathname==='/register-device'&&!declined){declined=true;f.sent.push(false);return Response.json({errors:[{code:'device_mismatch'}]},{status:400});}
   return original(input,init);
  });}
  try{const r=await prepareScheduledClassClient(f.scope,f.vault,f.state,{loadTokens:f.loadTokens,http:f.http},now);
   expect(f.sent).toEqual(phase==='declined'?[true,false]:[false,true,false]);expect(r.evidence.recoveredMismatch).toBe(true);
   expect(f.state.get<any[]>('david-lloyd-own-client-registration-history')?.[0].previous.codes).toEqual(['device_mismatch']);
  }finally{f.state.close();}
 });
 it.each(['missing-policy','different-child','no-live-proof','unknown-client','unrelated-decline','missing-own-key','kill-switch','outside-release','wrong-source'])
 ('blocks %s before refreshing or registering',async kind=>{
  const f=fixture();
  if(kind==='missing-policy')f.values.delete(weeklyAuthPolicyKey);
  if(kind==='different-child')f.scope.encodedContactId='another-child';
  if(kind==='no-live-proof')f.state.remove('synthetic-live-proof');
  if(kind==='unknown-client')f.state.set('david-lloyd-own-client-registration',{phase:'unknown'});
  if(kind==='unrelated-decline')f.state.set('david-lloyd-own-client-registration',{phase:'declined',codes:['not_allowed']});
  if(kind==='missing-own-key')f.values.delete('david-lloyd-own-signing-key');
  if(kind==='kill-switch')f.state.set('live-booking-kill',true);
  if(kind==='wrong-source')f.scope.source='self-service-exact-session-review';
  try{await expect(prepareScheduledClassClient(f.scope,f.vault,f.state,{loadTokens:f.loadTokens,http:f.http},kind==='outside-release'?now+660000:now)).rejects.toThrow();
   expect(f.loadTokens).not.toHaveBeenCalled();expect(f.http).not.toHaveBeenCalled();
  }finally{f.state.close();}
 });
 it('never repeats an uncertain rotated refresh grant',async()=>{
  const f=fixture();f.loadTokens.mockRejectedValue(new SafeError('DL_AUTH_NETWORK_FAILED'));
  try{await expect(prepareScheduledClassClient(f.scope,f.vault,f.state,{loadTokens:f.loadTokens,http:f.http},now)).rejects.toThrow('DL_AUTH_NETWORK_FAILED');
   await expect(prepareScheduledClassClient(f.scope,f.vault,f.state,{loadTokens:f.loadTokens,http:f.http},now)).rejects.toThrow('DL_SCHEDULED_REFRESH_RECONCILIATION_REQUIRED');
   expect(f.loadTokens).toHaveBeenCalledTimes(1);expect(f.http).not.toHaveBeenCalled();
  }finally{f.state.close();}
 });
 it('records a declined refresh and requires genuine reauthentication instead of recurring retries',async()=>{
  const f=fixture();f.loadTokens.mockRejectedValue(new SafeError('DL_REFRESH_HTTP_400'));
  try{await expect(prepareScheduledClassClient(f.scope,f.vault,f.state,{loadTokens:f.loadTokens,http:f.http},now)).rejects.toThrow('DL_REFRESH_HTTP_400');
   await expect(prepareScheduledClassClient(f.scope,f.vault,f.state,{loadTokens:f.loadTokens,http:f.http},now)).rejects.toThrow('DL_REAUTHENTICATION_REQUIRED');
   expect(f.loadTokens).toHaveBeenCalledTimes(1);
  }finally{f.state.close();}
 });
 it('does not loop on a failed recovery or treat another error as device mismatch',async()=>{
  const f=fixture(),original=f.http.getMockImplementation()!;
  f.http.mockImplementation(async(input,init)=>new URL(String(input)).pathname==='/register-device'
   ?Response.json({errors:[{code:'device_mismatch'}]},{status:400}):original(input,init));
  try{await expect(prepareScheduledClassClient(f.scope,f.vault,f.state,{loadTokens:f.loadTokens,http:f.http},now)).rejects.toThrow('DL_CLIENT_REGISTRATION_HTTP_400');
   expect(f.http.mock.calls.filter(([url])=>String(url).endsWith('/register-device'))).toHaveLength(2);
  }finally{f.state.close();}
 });
});
