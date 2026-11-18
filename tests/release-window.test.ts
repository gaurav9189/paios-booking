import { Temporal } from '@js-temporal/polyfill';
import { describe, expect, it } from 'vitest';
import { dueMondayRelease, nextMondayReleases } from '../src/classes/weekly-release.js';

const instant = (s: string) => Temporal.Instant.from(s);

describe('Monday junior class openings', () => {
  it('opens each class nine London calendar days ahead', () => {
    const releases = nextMondayReleases(instant('2026-11-18T12:00:00Z'));
    expect(releases.map(r => [r.date, r.opens])).toEqual([
      ['2026-11-30', '2026-11-21T17:10:00Z'],
      ['2026-11-30', '2026-11-21T18:10:00Z'],
    ]);
  });
  it('keeps the second slot closed while the first opens', () => {
    const at = instant('2026-11-21T17:10:00Z');
    expect(dueMondayRelease(at, '17:10').date).toBe('2026-11-30');
    expect(() => dueMondayRelease(at, '18:10')).toThrow('MONDAY_SLOT_NOT_DUE');
  });
  it('keeps weekly openings on London time over the March clock change', () => {
    const releases = nextMondayReleases(instant('2027-03-27T17:20:01Z'));
    expect(releases.map(r => r.opens)).toEqual(['2027-04-03T16:10:00Z', '2027-03-27T18:10:00Z']);
  });
});
