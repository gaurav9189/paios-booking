import { Temporal } from '@js-temporal/polyfill';
import { SafeError } from '../security/errors.js';

export const mondayTimes = ['17:10', '18:10'] as const;
export type MondayTime = typeof mondayTimes[number];
const zone = 'Europe/London';

function saturdayRelease(saturday: Temporal.PlainDate, time: MondayTime) {
  const opens = saturday.toZonedDateTime({ timeZone: zone, plainTime: time });
  return { date: saturday.add({ days: 9 }).toString(), time, opens: opens.toInstant().toString(),
    deadline: opens.add({ minutes: 10 }).toInstant().toString() };
}

/** Each class has its own release and the existing ten-minute late-run allowance. */
export function nextMondayReleases(now: Temporal.Instant) {
  const today = now.toZonedDateTimeISO(zone).toPlainDate();
  const saturday = today.add({ days: (6 - today.dayOfWeek + 7) % 7 });
  return mondayTimes.map(time => {
    const first = saturdayRelease(saturday, time);
    return Temporal.Instant.compare(now, Temporal.Instant.from(first.deadline)) <= 0
      ? first : saturdayRelease(saturday.add({ weeks: 1 }), time);
  });
}

export function dueMondayRelease(now: Temporal.Instant, time: string) {
  const release = nextMondayReleases(now).find(slot => slot.time === time);
  if (!release || Temporal.Instant.compare(now, Temporal.Instant.from(release.opens)) < 0) {
    throw new SafeError('MONDAY_SLOT_NOT_DUE');
  }
  return release;
}
