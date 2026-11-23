# PAIOS Monday cloud worker

The guarded direct API worker for the approved Monday junior classes. Both controlled junior transactions and explicit own-client recovery have real proof. This package supplies the release runner and mandatory fresh-token/device gate; deployment still requires a secure credential binding, verified persistent state, and a confirmed cloud schedule.

Install locked dependencies with Node 24.4+, Bash and OpenSSL, then run npm run build and npm test. Preview without booking using npm run classes:monday -- preview YYYY-MM-DD. Read next releases with npm run classes:releases.

The two independent scheduled commands are npm run classes:monday -- release-slot 17:10 and npm run classes:monday -- release-slot 18:10, Saturdays at the matching Europe/London times. The runner rejects other times. Use one persistent cloud chat/worker and one durable state database. Set PAIOS_STATE_DIR to its existing private directory and PAIOS_BOOKING_CREDENTIALS_FILE to the managed secret binding. Keep live execution disabled until protected provider/Google reads, restart persistence and own-client readiness have been verified in cloud.

For an explicit David Lloyd sign-in with live booking disabled, run `npm run classes:monday -- cloud-login` in the configured worker. It accepts exactly one environment variable named with a leading `_` followed by the international phone digits and reads its exact value as the password. Only the leading `_` in the name becomes `+` in the username sent to the provider. The command requires the managed vault, existing state and verified child binding. It checks the protected member and linked-child reads before storing the new OAuth tokens, and does not verify signing identity or submit bookings. Scheduled release slots use forced token refresh and own-device verification separately.

Use `npm run classes:monday -- cloud-login-check` for a one-time cloud credential check with live booking disabled. It verifies sign-in, a forced refresh and protected member reads using transient tokens. Provider booking writes and persisted credentials are outside this check. For the current David Lloyd rollout, set `PAIOS_BOOKING_DL_ONLY=true` on the release-slot command to omit Google Calendar access and mirroring. The provider's overlap, eligibility, zero fee, idempotency, signed identity and confirmation checks still apply.

Standing authentication policy is private vault entry weekly-monday-auth-policy, source explicit-user-cloud-weekly-fresh-token-and-own-device. Every genuinely needed new release-slot booking force-refreshes the member token; independently checks/recover-verifies PAIOS’s own device identity; and fails closed on uncertainty. Device registration recovery is not a booking retry. Reconciliation of an already confirmed booking performs no new purchase/hold/completion.

No credentials or private identifiers are included. A schedule without managed credentials and durable state is not autonomous booking.
