import { Temporal } from '@js-temporal/polyfill';
import { nextMondayReleases } from '../src/classes/weekly-release.js';

const openings = nextMondayReleases(Temporal.Now.instant());
console.log(JSON.stringify({ timeZone: 'Europe/London', openings }, null, 2));
