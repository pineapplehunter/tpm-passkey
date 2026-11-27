//! Explicit provisioning primitive, not a CTAP storage backend. See docs/pin-nv.md.
use super::*;
#[cfg(test)]
mod tests;
use color_eyre::eyre::ensure;
use hmac::{Hmac, KeyInit, Mac};
use tss_esapi::{
    attributes::{NvIndexAttributesBuilder, SessionAttributesBuilder},
    handles::{NvIndexHandle, NvIndexTpmHandle, TpmHandle},
    interface_types::resource_handles::{NvAuth, Provision},
    structures::{
        KeyedHashScheme, MaxBuffer, MaxNvBuffer, NvPublic, NvPublicBuilder,
        PublicKeyedHashParameters, SymmetricDefinition,
    },
};

// Fixed size WRITEALL record: versioned magic, retries, streak, NULL hierarchy
// primary Name (SHA256), verifier, lifecycle, generation. Non-ORDERLY
// writes commit before success. Never reinterpret the shorter PNV1 index.
const LEN: usize = 4 + 1 + 1 + 34 + 32 + 1 + 32;
const EPOCH: std::ops::Range<usize> = 6..40;
const TAG: std::ops::Range<usize> = 40..72;
const STATE: usize = 72;
const GENERATION: std::ops::Range<usize> = 73..105;
const UNCONFIGURED: u8 = 0;
const CONFIGURED_UNKNOWN: u8 = 1; // Original PNV2 configured lifecycle.
const LENGTH_TAG: u8 = 0x80;

fn known_length(state: u8) -> Option<u8> {
    let length = state ^ LENGTH_TAG;
    (4..=63).contains(&length).then_some(length)
}

fn configured(state: u8) -> bool {
    state == CONFIGURED_UNKNOWN || known_length(state).is_some()
}
const RESETTING: u8 = 2;
const MAX: u8 = 8;
type Record = Zeroizing<[u8; LEN]>;
pub type PinHash = Zeroizing<[u8; 16]>;

/// Public credential namespace, not a bearer token. Must be authenticated
/// alongside each credential, not just placed in a separate SQLite row.
pub type Generation = [u8; 32];

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct PinStatus {
    pub generation: Generation,
    pub epoch: [u8; 34],
    pub configured: bool,
    pub pin_code_point_length: Option<u8>,
    pub retries: u8,
    pub power_cycle_required: bool,
}

fn generation(r: &Record) -> Generation {
    r[GENERATION].try_into().expect("fixed record layout")
}

fn rotate_generation(r: &mut Record) -> Result<()> {
    let previous = generation(r);
    getrandom::fill(&mut r[GENERATION])?;
    ensure!(
        r[GENERATION] != previous && r[GENERATION] != [0; 32],
        "invalid random generation"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PinResult {
    Verified,
    Invalid,
    PowerCycleRequired,
    Blocked,
}

fn public(index: NvIndexTpmHandle, written: bool) -> Result<NvPublic> {
    Ok(NvPublicBuilder::new()
        .with_nv_index(index)
        .with_index_name_algorithm(HashingAlgorithm::Sha256)
        .with_index_attributes(
            NvIndexAttributesBuilder::new()
                .with_auth_read(true)
                .with_auth_write(true)
                .with_no_da(true)
                .with_write_all(true)
                .with_written(written)
                .build()?,
        )
        .with_data_area_size(LEN)
        .build()?)
}
fn attributes(ctx: &mut Context, s: AuthSession, read: bool) -> Result<()> {
    let (attrs, mask) = SessionAttributesBuilder::new()
        .with_encrypt(read)
        .with_decrypt(!read)
        .build();
    Ok(ctx.tr_sess_set_attributes(s, attrs, mask)?)
}
fn verifier(auth: &Auth, hash: &PinHash) -> Hmac<Sha256> {
    let mut mac = Hmac::new_from_slice(auth.value()).expect("HMAC key");
    mac.update(b"tpm-passkey PIN verifier v1");
    mac.update(hash.as_slice());
    mac
}
fn set_verifier(r: &mut Record, auth: &Auth, hash: &PinHash, length: u8) -> Result<()> {
    ensure!((4..=63).contains(&length), "invalid PIN code point length");
    r[STATE] = LENGTH_TAG | length;
    let bytes = Zeroizing::new(verifier(auth, hash).finalize().into_bytes());
    r[TAG].copy_from_slice(&bytes);
    Ok(())
}
fn write(ctx: &mut Context, s: AuthSession, h: NvIndexHandle, r: &Record) -> Result<()> {
    attributes(ctx, s, false)?;
    ctx.execute_with_session(Some(s), |c| {
        c.nv_write(
            NvAuth::NvIndex(h),
            h,
            MaxNvBuffer::try_from(r.as_slice())?,
            0,
        )
    })?;
    Ok(())
}

impl Tpm {
    #[cfg(test)]
    pub(crate) fn connect_test_swtpm(port: u16) -> Result<Self> {
        let context = Context::new(format!("swtpm:host=127.0.0.1,port={port}").parse()?)?;
        let (pcr_selection_list, pcr_selection_name) = default_pcr_selection(None)?;
        Ok(Tpm {
            context,
            pcr_selection_list,
            pcr_selection_name,
        })
    }
    // Both primaries are deterministic for their hierarchy seed/template. The
    // owner seed survives reboot; the null seed changes on TPM Reset. No TPM
    // handle or secret is cached across calls and no TPM device is opened here.
    fn with_pin_keys<T>(
        &mut self,
        index: u32,
        instance: &[u8; 32],
        f: impl FnOnce(&mut Context, AuthSession, NvIndexTpmHandle, &Auth, &Name) -> Result<T>,
    ) -> Result<T> {
        let nv = NvIndexTpmHandle::new(index)?;
        let parent = self.create_storage_parent()?;
        let _parent = ObjectHandleGuard {
            context: &mut self.context,
            handle: parent.into(),
        };
        let session = self
            .context
            .start_auth_session(
                Some(parent),
                None,
                None,
                SessionType::Hmac,
                SymmetricDefinition::AES_256_CFB,
                HashingAlgorithm::Sha256,
            )?
            .ok_or_else(|| eyre!("missing PIN session"))?;
        let _session = ObjectHandleGuard {
            context: &mut self.context,
            handle: SessionHandle::from(session).into(),
        };
        let template = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::KeyedHash)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(
                ObjectAttributesBuilder::new()
                    .with_fixed_tpm(true)
                    .with_fixed_parent(true)
                    .with_sensitive_data_origin(true)
                    .with_sign_encrypt(true)
                    .with_user_with_auth(true)
                    .build()?,
            )
            .with_keyed_hash_parameters(PublicKeyedHashParameters::new(
                KeyedHashScheme::HMAC_SHA_256,
            ))
            .with_keyed_hash_unique_identifier(Digest::default())
            .build()?;
        let key = self
            .context
            .execute_with_nullauth_session(|ctx| {
                ctx.create_primary(Hierarchy::Owner, template.clone(), None, None, None, None)
            })?
            .key_handle;
        let auth = {
            let _guard = ObjectHandleGuard {
                context: &mut self.context,
                handle: key.into(),
            };
            attributes(&mut self.context, session, true)?;
            let mut label = b"tpm-passkey PIN NV authorization v1".to_vec();
            label.extend_from_slice(&index.to_be_bytes());
            label.extend_from_slice(instance);
            let digest = self.context.execute_with_session(Some(session), |ctx| {
                ctx.hmac(
                    key.into(),
                    MaxBuffer::try_from(label)?,
                    HashingAlgorithm::Sha256,
                )
            })?;
            Auth::try_from(digest.value())?
        };
        let epoch_key = self
            .context
            .execute_with_nullauth_session(|ctx| {
                ctx.create_primary(Hierarchy::Null, template, None, None, None, None)
            })?
            .key_handle;
        let _epoch = ObjectHandleGuard {
            context: &mut self.context,
            handle: epoch_key.into(),
        };
        let epoch = self.context.tr_get_name(epoch_key.into())?;
        ensure!(epoch.value().len() == 34, "invalid epoch Name");
        f(&mut self.context, session, nv, &auth, &epoch)
    }

    /// Explicit fresh define only. `instance` is a public random installation ID,
    /// never a PIN-derived value. A failed/uncertain first write can orphan an
    /// index; never reuse, repair, or undefine it implicitly.
    pub fn provision_pin_nv(&mut self, index: u32, instance: &[u8; 32]) -> Result<()> {
        self.with_pin_keys(index, instance, |ctx, s, nv, auth, epoch| {
            // Generate the initial record before DefineSpace: RNG failure must
            // not strand an unwritten index. Only the first NV write needs to
            // follow the define (a crash between these commands fails closed).
            let mut r = Zeroizing::new([0; LEN]);
            r[..4].copy_from_slice(b"PNV2");
            r[STATE] = UNCONFIGURED;
            rotate_generation(&mut r)?;
            r[4] = MAX;
            r[EPOCH].copy_from_slice(epoch.value());
            let public = public(nv, false)?;
            attributes(ctx, s, false)?;
            let h = ctx.execute_with_session(Some(s), |ctx| {
                ctx.nv_define_space(Provision::Owner, Some(auth.clone()), public)
            })?;
            let result = (|| {
                ctx.tr_set_auth(h.into(), auth.clone())?;
                write(ctx, s, h, &r)
            })();
            ctx.tr_close(&mut h.into())?;
            result
        })
    }
    fn with_pin_record<T>(
        &mut self,
        index: u32,
        instance: &[u8; 32],
        f: impl FnOnce(&mut Context, AuthSession, NvIndexHandle, &Auth, &mut Record) -> Result<T>,
    ) -> Result<T> {
        self.with_pin_keys(index, instance, |ctx, s, nv, auth, epoch| {
            let mut handle = ctx.tr_from_tpm_public(TpmHandle::NvIndex(nv))?;
            let h = NvIndexHandle::from(handle);
            let result = (|| {
                ensure!(
                    ctx.nv_read_public(h)?.0 == public(nv, true)?,
                    "unexpected PIN NV definition"
                );
                ctx.tr_set_auth(handle, auth.clone())?;
                attributes(ctx, s, true)?;
                let bytes = ctx.execute_with_session(Some(s), |ctx| {
                    ctx.nv_read(NvAuth::NvIndex(h), h, LEN as u16, 0)
                })?;
                let mut r = Zeroizing::new([0; LEN]);
                ensure!(bytes.value().len() == LEN, "invalid PIN NV length");
                r.copy_from_slice(bytes.value());
                ensure!(
                    &r[..4] == b"PNV2"
                        && r[GENERATION] != [0; 32]
                        && r[4] <= MAX
                        && r[5] <= 3
                        && match r[STATE] {
                            state if configured(state) => true,
                            UNCONFIGURED | RESETTING =>
                                r[4] == MAX && r[5] == 0 && r[TAG] == [0; 32],
                            _ => false,
                        },
                    "invalid PIN NV record"
                );
                if r[EPOCH] != *epoch.value() {
                    r[EPOCH].copy_from_slice(epoch.value());
                    r[5] = 0;
                }
                f(ctx, s, h, auth, &mut r)
            })();
            ctx.tr_close(&mut handle)?;
            result
        })
    }
    // This domain-separated key is neither the NV authValue nor the PIN verifier.
    // The namespace MAC covers generation as data so that pending recovery can
    // authenticate an old snapshot for erasure (never for use).
    fn namespace_key(auth: &Auth) -> Zeroizing<[u8; 32]> {
        let mut mac = Hmac::<Sha256>::new_from_slice(auth.value()).expect("HMAC key");
        mac.update(b"tpm-passkey SQLite namespace key v1");
        let bytes = Zeroizing::new(mac.finalize().into_bytes());
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&bytes);
        key
    }

    pub(crate) fn with_stable_namespace<T>(
        &mut self,
        index: u32,
        instance: &[u8; 32],
        f: impl FnOnce(Generation, &[u8; 32]) -> Result<T>,
    ) -> Result<T> {
        self.with_stable_pin_status(index, instance, |s, k| f(s.generation, k))
    }

    pub(crate) fn with_stable_pin_status<T>(
        &mut self,
        index: u32,
        instance: &[u8; 32],
        f: impl FnOnce(PinStatus, &[u8; 32]) -> Result<T>,
    ) -> Result<T> {
        self.with_pin_record(index, instance, |_, _, _, auth, r| {
            ensure!(r[STATE] != RESETTING, "PIN reset pending");
            let status = PinStatus {
                generation: generation(r),
                epoch: r[EPOCH].try_into()?,
                configured: configured(r[STATE]),
                pin_code_point_length: known_length(r[STATE]),
                retries: r[4],
                power_cycle_required: r[4] != 0 && r[5] == 3,
            };
            f(status, &Self::namespace_key(auth))
        })
    }

    /// Normal operations require a stable generation; a pending reset is an error.
    pub fn pin_nv_status(&mut self, index: u32, instance: &[u8; 32]) -> Result<(Generation, bool)> {
        self.with_pin_record(index, instance, |_, _, _, _, r| {
            ensure!(r[STATE] != RESETTING, "PIN reset pending");
            Ok((generation(r), configured(r[STATE])))
        })
    }

    /// The caller verifies the setPIN transcript and PIN policy before calling.
    pub fn set_pin_nv(
        &mut self,
        index: u32,
        instance: &[u8; 32],
        expected: Generation,
        hash: &PinHash,
        length: u8,
    ) -> Result<()> {
        self.with_pin_record(index, instance, |ctx, s, h, auth, r| {
            ensure!(
                r[STATE] == UNCONFIGURED && generation(r) == expected,
                "not an unconfigured current generation"
            );
            set_verifier(r, auth, hash, length)?;
            write(ctx, s, h, r)
        })
    }

    /// Only the reset coordinator may call this. It must check the reset window
    /// and obtain fresh UP. A stale request cannot rotate a later generation.
    pub fn begin_pin_nv_reset(
        &mut self,
        index: u32,
        instance: &[u8; 32],
        expected: Generation,
        authorize: impl FnOnce() -> Result<()>,
    ) -> Result<Generation> {
        self.with_pin_record(index, instance, |ctx, s, h, _, r| {
            ensure!(
                r[STATE] != RESETTING && generation(r) == expected,
                "reset already pending or stale generation"
            );
            authorize()?;
            rotate_generation(r)?;
            r[STATE] = RESETTING;
            r[4] = MAX;
            r[5] = 0;
            r[TAG].fill(0);
            write(ctx, s, h, r)?;
            Ok(generation(r))
        })
    }

    /// Recovery-only observation. Never use this generation to serve normal commands.
    pub fn pending_pin_nv_reset(
        &mut self,
        index: u32,
        instance: &[u8; 32],
    ) -> Result<Option<Generation>> {
        self.with_pin_record(index, instance, |_, _, _, _, r| {
            Ok((r[STATE] == RESETTING).then(|| generation(r)))
        })
    }

    /// Cleanup must be durable, generation-bound and idempotent. A crash or
    /// error before the final NV write leaves the marker for the next worker.
    pub fn finish_pin_nv_reset(
        &mut self,
        index: u32,
        instance: &[u8; 32],
        pending: Generation,
        commit_cleanup: impl FnOnce(Generation) -> Result<()>,
    ) -> Result<()> {
        self.finish_pin_nv_reset_with_namespace(index, instance, pending, |g, _| commit_cleanup(g))
    }

    pub(crate) fn finish_pin_nv_reset_with_namespace(
        &mut self,
        index: u32,
        instance: &[u8; 32],
        pending: Generation,
        commit_cleanup: impl FnOnce(Generation, &[u8; 32]) -> Result<()>,
    ) -> Result<()> {
        self.with_pin_record(index, instance, |ctx, s, h, auth, r| {
            ensure!(
                r[STATE] == RESETTING && generation(r) == pending,
                "no matching reset intent"
            );
            commit_cleanup(pending, &Self::namespace_key(auth))?;
            r[STATE] = UNCONFIGURED;
            write(ctx, s, h, r)
        })
    }

    pub fn pin_nv_retries(&mut self, index: u32, instance: &[u8; 32]) -> Result<(u8, bool)> {
        self.with_pin_record(index, instance, |_, _, _, _, r| {
            ensure!(r[STATE] != RESETTING, "PIN reset pending");
            Ok((r[4], r[4] != 0 && r[5] == 3))
        })
    }
    /// The old PIN hash (or decryption failure) is obtained only AFTER the
    /// durable charge. Replace the verifier only on a successful comparison.
    pub fn verify_pin_nv(
        &mut self,
        index: u32,
        instance: &[u8; 32],
        decrypt: impl FnOnce() -> Option<PinHash>,
        replacement: Option<(PinHash, u8)>,
    ) -> Result<PinResult> {
        self.verify_pin_nv_deferred(index, instance, decrypt, || replacement)
    }

    /// Called only after the old PIN matches. The caller can retain any new-PIN
    /// validation error and report it after retry restoration has committed.
    pub(crate) fn verify_pin_nv_deferred(
        &mut self,
        index: u32,
        instance: &[u8; 32],
        decrypt: impl FnOnce() -> Option<PinHash>,
        replacement: impl FnOnce() -> Option<(PinHash, u8)>,
    ) -> Result<PinResult> {
        self.with_pin_record(index, instance, |ctx, s, h, auth, r| {
            ensure!(configured(r[STATE]), "PIN not configured or reset pending");
            if r[4] == 0 {
                return Ok(PinResult::Blocked);
            }
            if r[5] == 3 {
                return Ok(PinResult::PowerCycleRequired);
            }
            r[4] -= 1;
            r[5] += 1;
            write(ctx, s, h, r)?;
            if decrypt().is_some_and(|pin| verifier(auth, &pin).verify_slice(&r[TAG]).is_ok()) {
                r[4] = MAX;
                r[5] = 0;
                write(ctx, s, h, r)?;
                // CTAP changePIN checks the replacement only after old-PIN
                // success and durable retry restoration. A lost final reply
                // never authorizes a token or a host-side retry/repair.
                if let Some((new, length)) = replacement() {
                    set_verifier(r, auth, &new, length)?;
                    write(ctx, s, h, r)?;
                }
                Ok(PinResult::Verified)
            } else if r[4] == 0 {
                Ok(PinResult::Blocked)
            } else if r[5] == 3 {
                Ok(PinResult::PowerCycleRequired)
            } else {
                Ok(PinResult::Invalid)
            }
        })
    }
}
