# Credential Storage and Migration

## Compatibility and persistent state

This experimental authenticator stores TPM-generated P-256 WebAuthn passkeys. All
schema changes are new migrations. Migration `20261029090000` is deliberately
breaking: it deletes credentials and old migration/default-policy configuration
that cannot be safely transformed to the migration-key format. It preserves
`client_pin_state`. Users must register replacement passkeys with relying parties;
deleting local rows does not revoke website registrations. Old backups must not
be reused.

The following table layout describes the default SQLite store. The [opt-in NV
store](pin-nv.md) uses a separate authenticated SQLite payload, no local MAC-key
file, and TPM NV for PIN state. It cannot adopt data from the default store.

The default store contains `credentials.sqlite` and `integrity.hmac-key`. SQLite stores
credential metadata, TPM object blobs, PCR-policy packages, migration-key config,
encrypted migration-authority values, and client PIN state. The integrity key
MACs the PIN state, migration configuration and credential metadata. Credential loading
fails closed on missing or invalid integrity state. A client PIN is separate from
the migration passphrase; use `fido2-manage` to manage PINs.

Key initialization checks for all three kinds of dependent rows under the same
SQLite write transaction as the row update. A missing key is generated only if
none exist. In particular, authenticator reset retains migration configuration:
setting a new PIN cannot replace its missing key. First-time writers publish a
complete private-mode key without overwriting any existing entry. If setup
stops after publication but before the database commit, the next setup reuses
that key. Existing stores keep their key and MAC encodings. This protects
against accidental reinitialization, not live root, disclosure or replacement
of the local key, or rollback of the filesystem.

`credential_metadata` stores RP/user fields, `credProtect` policy, and counters; `credential_keyslots`
stores the primary and migration authority TPM objects and policy packages;
`credential_tokens` stores encrypted authority values and use counters;
`credential_hmac_secret` stores an optional companion's TPM public/private blobs,
signing-key Name, and format version. Credentials without `hmac-secret` need no companion.
`daemon_config` stores the migration-key configuration, default PCR selection,
and internal device identifier (rotated on authenticator reset).
TPM private blobs are bound to the original TPM and are not raw private scalars.

## Assertion counter exhaustion

Each successful assertion advances that credential’s 32-bit `signCount`, as
required for an implemented signature counter by WebAuthn Level 2 §6.1.1.
An assertion can issue `4294967295` once. After that, our local policy is to
return `CTAP2_ERR_OPERATION_DENIED` rather than sign with a repeated or wrapped
count. This is not a standard-mandated overflow status. The record remains
readable and manageable; other credentials’ counters are unaffected. Use another
authenticator or the RP’s account recovery and re-enrollment process to register
a new credential. Do not clear the existing counter.

## Migration key and enrollment

`tpm-passkey setup` is mandatory before registration.
Setup interactively selects the PCR default and creates a confirmed migration
passphrase. The private migration key is passphrase-protected. Its public-key
integrity is protected by the local config MAC. Per-credential authority secrets
are encrypted to the configured public key using P-256 ECDH, HKDF, and AES-GCM;
credential identity and authority data are authenticated as associated data.
Fresh ephemeral keys, salts, and nonces prevent deterministic envelopes.

Every new credential, including one with PCR binding disabled, is authorized by
the migration key. Enrollment uses the public key and does not unlock or prompt
for the migration passphrase. The PCR default only determines whether the
credential's authorized policy also binds use to selected PCRs. An unbound
credential therefore remains TPM-bound and migration-authorized; it is not an
ordinary TPM auth-value-only key.

## PCR policy operations

`config policy PCR... --yes` updates all existing credentials, including those
whose PCR binding was disabled, and then changes the default for future
registrations. `config policy --disable --yes` updates every existing credential
to the authorized PCR-disabled baseline and clears the default. Both are one
serialized daemon bulk request. Each credential can succeed or fail
independently; results report partial success, and the default changes only if
every selected update succeeds. A zero-credential operation is explicitly
reported and can still change the default after migration-passphrase
verification.

`migrate --yes` targets the daemon's current credential set in one bulk request.
It updates PCR-bound credentials and skips PCR-disabled credentials. It reports
per-credential outcomes; successful updates are not rolled back if another
credential fails. Passphrase rotation authenticates and re-encrypts migration
material atomically without changing passkeys. Registration, configuration
mutation, and migration serialize against one another; the TPM worker remains
the sole TPM command channel.

Policy changes require the supplied migration passphrase. Credential state and
policy/token-use metadata are committed atomically per successful update; a
failed update does not update its token-use history. The global default is stored
only after full bulk success. Setup writes the authenticated config and initial
default policy transactionally. PIN state survives the destructive schema
migration and is unaffected by migration operations.

## PCR security and limits

A PCR-bound signing key's fixed TPM policy trusts its signed policy authority via
`PolicyAuthorize`, restricting use to `TPM2_Sign`. Its sealed companion uses the
same authority and credential-specific policy reference but restricts use to
`TPM2_Unseal`. Migration approves a new PCR
state on the original TPM while keeping the registered passkey key/blob intact.
It cannot recover from TPM loss, replacement, clearing, or loss of credential
blobs. Users must decide whether a newly measured boot state is trustworthy.

Database disclosure permits offline passphrase guessing; use a strong phrase.
The metadata/config MAC key is stored beside the database and does not protect
against root or full-store rollback. Old snapshots may retain migration
material. Deleting rows is not secure erasure of SQLite free pages, WAL files,
SSDs, or backups. The NixOS service restricts its state directory; direct
development deployments must secure files and devices themselves.
