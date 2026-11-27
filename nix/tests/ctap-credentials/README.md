# CTAP credentials

Checks registration and assertions, PIN protocols, signatures, RP scoping, exclusion, and newest-first ordering after restart. The hmac-secret cases verify signed outputs for two credentials across GetNextAssertion, PIN/UV protocols 1 and 2, one/two salts, and daemon restart. They also check distinct UV/non-UV results, required UP, authenticated salt input, and interruption of a pending assertion.
