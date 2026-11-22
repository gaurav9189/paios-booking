# PAIOS cloud booking worker

Direct David Lloyd APIs only. The user authorises both Monday 17:10/18:10 Edinburgh Corstorphine classes for the securely verified linked child, ages 3–5, £0 only. Titles may vary; require a unique eligible class. Europe/London always. Each slot opens nine days earlier, on Saturday at its corresponding time, with a ten-minute late-run guard.

Before every new automated booking, force an OAuth refresh, preserve PAIOS’s own client/device UUID and session, ensure fresh own-issued signing credentials, check identity and resolve device_mismatch using the recorded standing consent. Require successful identity verification before any purchase or hold. Never copy a phone or emulator identity/key/token or bypass provider security. One bounded recovery only; unknown registration, key issuance, refresh or booking results block retries pending reconciliation.

First reconcile provider bookings. A confirmed existing reservation needs no client recovery or duplicate booking. Keep eligibility, capacity, full-duration Family conflicts, idempotency, fee, kill-switch, release and provider read-back checks. Only definitive confirmation may create one busy Family event. No charges, waitlists, substitutions, provider cancellations or automatic rebooking of a user-cancelled class.

Use only the managed secret-file binding and an existing verified single-writer state database. Missing/unknown bindings or proof stop the job and report the blocker. Never create an empty ledger to bypass a previous result. Never print tokens, private child/member identifiers, reservation references, credentials or full provider payloads. No secrets in Git. No Mac Keychain/emulator dependency in cloud execution.

Use npm run classes:monday -- release-slot 17:10 or 18:10 only for the corresponding due slot. LIVE_BOOKING_ENABLED must be explicitly true after cloud acceptance. Preserve all attempt history, including rebooking generations and active-generation pointers. Historical one-date court-overlap consent is not a recurring conflict bypass.
