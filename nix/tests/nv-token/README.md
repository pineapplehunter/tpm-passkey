# NV token profile (x86_64-linux, swtpm + UHID)

| Evidence | Scope |
| --- | --- |
| Fresh, configured, post-reset GetInfo | Exact FIDO_2_1 / FIDO_2_0 versions, PIN protocols [2,1], clientPin and pinUvAuthToken follow configured state; no built-in uv. Default-backend GetInfo is checked by ctap-transport (fresh) and ctap-credentials (configured). |
| PIN protocols 1 and 2 | Each requests ClientPIN subcommand 0x09 and checks the permission/RP sent. Each uses mc for resident enrollment, verifies a ga signature and UP/UV flags, rejects an mc-only or other-RP token for ga, then rejects reuse after successful UP. |
| Credential management (both protocols) | Matching-RP updateUserInformation succeeds, wrong-RP update and scoped getCredsMetadata fail. |
| Protocol 2 lifecycle | Cancel a pending authorized assertion after UP_NEEDED, reject the prior token; reject previously usable CM tokens after changePIN and after reset. The pre-reset token is obtained after restarting the daemon. |
| Stock libfido2 (`fido2-token`) | Discovers the UHID device, reads version strings, enumerates and checks the RP ID and its hash and reads the expected count of two resident credentials with the configured PIN. No browser or python-fido2 is involved in these reads. |
| Token timeouts (separate, deterministic Rust tests) | `client_pin_wire_shape_and_permission_validation_follow_ctap22` rejects an unused token aged 31s. `management_does_not_consume_permissions_but_expiry_discards_continuation` rejects continuation after aging the used token to 601s. These do not time a live NV HID request. |

Stock libfido2 1.17.0 `fido2-token -L -k RP` is not interoperable here: its `credman_get_rk_wait` requests an RP-scoped token. CTAP 2.2 PS section 6.8.4 requires cm and *no* associated permissions RP ID for enumerateCredentialsBegin. The daemon rejects that request with PIN_AUTH_INVALID. The nv-serving VM tests successful per-RP enumeration with python-fido2 and an unscoped token.

This tests explicit CTAP commands, not every subcommand supported by python-fido2,
physical TPMs, certification or eligibility to advertise FIDO_2_2.
