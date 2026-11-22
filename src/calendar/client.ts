import { calendar_v3 } from 'googleapis/build/src/apis/calendar/v3.js';
import { authorize } from './oauth.js';
import { CalendarService } from './service.js';
import type { Vault } from '../security/vault.js';
import type { State } from '../state.js';
import { createHash } from 'node:crypto';
import { SafeError } from '../security/errors.js';
import { SCOPES } from './oauth.js';
export async function connectCalendar(vault: Vault, state: State, openBrowser?: (url: string) => Promise<void>) {
  const auth = await authorize(vault, openBrowser);
  const api = new calendar_v3.Calendar({ auth, retry: false, timeout: 20_000 });
  const account = (await api.calendars.get({ calendarId: 'primary' })).data.id;
  if (!account) throw new SafeError('GOOGLE_ACCOUNT_UNVERIFIED');
  const accountHash = createHash('sha256').update(account).digest('hex');
  const connection = state.get<{ accountHash: string }>('calendar-connection');
  if (connection && connection.accountHash !== accountHash) throw new SafeError('GOOGLE_ACCOUNT_CHANGED: refusing to mix family calendars across owners');
  state.set('calendar-connection', { provider: 'google', accountHash, scopes: SCOPES, status: 'authorised' });
  return new CalendarService(api, state);
}
