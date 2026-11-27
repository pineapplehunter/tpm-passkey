# Architecture

`tpm-passkey-daemon` owns the TPM, virtual HID authenticator, SQLite store, and
system-bus service. `tpm-passkey` is an unprivileged management CLI and the GTK
approval agent is a separate, unprivileged process. The shared protocol crate
contains wire types and transport only; it does not depend on TPM, SQLite, or
GTK.

## Runtime and serialization

The daemon's authenticator worker owns the sole TPM context and TPM command
channel. CTAPHID requests are bounded, parsed into CTAP operations, and submitted
to the worker. TPM private objects are generated and used on the original TPM;
the store holds blobs, public keys, metadata, PCR policy packages, and per-key
migration-authority envelopes.

For both storage backends, the HID transaction deadline is 60 seconds of
monotonic time from receipt of the first accepted initialization packet
(CTAP 2.2 §§11.2.5.1–2). This leaves room for the normal 30-second approval
interval plus transport and processing. Incomplete messages still time out
after 3 seconds from that packet. Continuations, worker queueing and KEEPALIVE
do not restart either clock. At expiry the HID loop emits `ERR_MSG_TIMEOUT`,
releases the channel and discards any late completion, even on the same CID.

The CTAP worker keeps one global continuation, not one per HID channel.
CTAP 2.2 section 6 permits assuming an uninterrupted sequence globally;
section 11.2.3 defines channels for routing, not separate token stores.
As product policy, switching CBOR channels drops any GetNextAssertion or
credential-management enumeration cursor, but not an otherwise valid token.
On the same channel a cursor requires consecutive matching commands (sections
6.3 and 6.8.3-4). Channel allocation, PING, inactive CANCEL, and INIT on a
different idle channel are not CTAP commands and do not interrupt it.
Resynchronizing its own channel clears worker state before the next CBOR.

Timeout does not start another TPM worker. PING remains available; at most two
CBOR requests can be awaiting worker completion (one abandoned request and its
successor, for example). Further CBOR requests receive `ERR_CHANNEL_BUSY` until
capacity returns. Before dispatch the worker checks cancellation and deadline,
so a request that expired in its queue cannot start a ceremony or mutate the
store. Volatile authorization/continuation state is cleared in worker order
before the next CBOR. Once dispatch has begun, cancellation is cooperative:
a blocked TPM call is not preempted, and a handler can still produce side
effects (for example, persisting the counter after signing an assertion).
Dropping the result does not undo those effects. A stalled TPM cannot service
another CBOR request until it recovers.

A process-wide credential mutation guard serializes registration against
management configuration changes and bulk migration. Registration uses a
nonblocking acquisition and fails closed if management already owns the guard;
management owns the guard while it snapshots the current credential set and
updates selected credentials. No client-side list is used as a bulk-operation
snapshot. Each credential update can succeed or fail independently. The global
PCR default commits only after every selected update succeeds; successful
per-credential changes remain committed on partial failure.

System-bus management requests are authorized against the actual caller before
deserializing the sealed bounded memfd. Migration, migration-passphrase, and
settings actions have distinct polkit treatment. Secret-bearing request types
use zeroizing values and the protocol transport uses guarded buffers. The
unprivileged CLI invokes one daemon bulk request for `migrate` and one for
`config policy`; it does not issue a list request followed by racing mutation
requests.

## Migration key and credentials

Mandatory `setup` creates the passphrase-protected P-256 migration key pair and
sets the initial PCR policy. The SQLite daemon-config entry stores the encrypted
private scalar and public key under an integrity MAC keyed by the local
integrity key. Setup writes the config and default policy in one database
transaction. It is one-time and rejects setup if credentials already exist.

Registration needs only the migration public key. It creates a TPM migration
authority and encrypts the authority authorization secret independently for
that credential using ephemeral P-256 ECDH, HKDF, and AES-256-GCM. Authenticated
data binds the envelope to the credential and authority. The migration private
key is not unlocked during enrollment. Every new credential is migration-
authorized even when its PCR selection is disabled; disabled policies use an
authorized baseline rather than bypassing authorization.

PCR-policy migration decrypts the per-credential authority secret with the
supplied phrase, then asks the same TPM authority to sign a new `PolicyAuthorize`
state. The registered passkey key/blob is unchanged. `migrate --yes` selects all
credentials on the daemon and skips PCR-disabled keys. `config policy` visits
all credentials, including PCR-disabled keys, and applies its default-policy
change only on full success. Passphrase rotation rewraps the same private key
and preserves the public key and authorization envelopes.

## Persistent state and destructive upgrade

SQLite migrations are append-only. The migration to the migration-key format is deliberately
lossy: it removes old credentials and previous migration/default-policy config
that cannot be transformed safely, while preserving the separate client PIN
state. The credential metadata and migration config are MACed; ciphertext
envelopes authenticate their own context. These controls do not provide
full-store rollback protection, secure erasure, or protection against root or
simultaneous replacement of database and integrity key.

The `store` layer owns SQLx persistence and integrity validation. PIN verifier
and retry state are separate from migration-key state. Use `fido2-manage` for
PIN management; the management CLI exposes no PIN API. Reset in the default SQLite backend clears
credentials and PIN state in a single SQLite transaction. In [NV mode](pin-nv.md),
the worker recovers durable TPM reset intent and authenticates the selected
SQLite generation before registering D-Bus or HID. Neither reset is a schema upgrade.

## Source map

- `daemon/src/ctap2.rs`, `daemon/src/ctaphid.rs`, `daemon/src/hid.rs`: CTAP and virtual HID.
- `daemon/src/tpm.rs`: TPM policy/key commands and sole TPM implementation.
- `daemon/src/migration_crypto.rs`: migration key encryption and per-credential envelopes.
- `daemon/src/store.rs`, `daemon/migrations/`: database schema, persistence, MACs, and PIN state.
- `daemon/src/management/`: serialized management dispatch and bulk results.
- `daemon/src/bus.rs`, `daemon/src/polkit.rs`: system-bus authorization and approval-agent lifecycle.
- `protocol/`: shared bus protocol and sealed-FD transport.
- `cli/`: unprivileged table/JSON management interface.
- `approval/`: separate GTK user-presence frontend.
- `nix/`, `nix/tests/`: NixOS packaging and software-TPM integration tests.
