# PAIOS booking release planner

This package calculates the Saturday release times for Monday’s 17:10 and 18:10 age 3–5 classes at Edinburgh Corstorphine. It uses Europe/London across the GMT and BST changes. Each slot has its own opening nine days ahead.

With Node 24.4 or later, run `npm ci`, then `npm run classes:releases` to print the next dates and opening times. Verify with `npm run build` and `npm test`. The planner needs no account credentials. Availability, reservations and calendar updates require a separate provider integration.
