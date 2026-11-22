# PAIOS Monday cloud worker

The guarded direct API worker for the approved Monday junior classes. Both controlled junior transactions and explicit own-client recovery have real proof. This package supplies the release runner and mandatory fresh-token/device gate; deployment still requires a secure credential binding, verified persistent state, and a confirmed cloud schedule.

Install locked dependencies with Node 24.4+ and OpenSSL, then run npm run build and npm test. Preview without booking using npm run classes:monday -- preview YYYY-MM-DD. Read next releases with npm run classes:releases.

The two independent scheduled commands are npm run classes:monday -- release-slot 17:10 and npm run classes:monday -- release-slot 18:10, Saturdays at the matching Europe/London times. The runner rejects other times. Use one persistent cloud chat/worker and one durable state database. Set PAIOS_STATE_DIR to its existing private directory and PAIOS_BOOKING_CREDENTIALS_FILE to the managed secret binding. Keep live execution disabled until protected provider/Google reads, restart persistence and own-client readiness have been verified in cloud.

Standing authentication policy is private vault entry weekly-monday-auth-policy, source explicit-user-cloud-weekly-fresh-token-and-own-device. Every genuinely needed new release-slot booking force-refreshes the member token; independently checks/recover-verifies PAIOS’s own device identity; and fails closed on uncertainty. Device registration recovery is not a booking retry. Reconciliation of an already confirmed booking performs no new purchase/hold/completion.

No credentials or private identifiers are included. A schedule without managed credentials and durable state is not autonomous booking.
