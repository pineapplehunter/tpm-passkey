//! Worker-only adapter for a fresh, explicitly selected NV installation.
//! A digest binds indexes in continuations and compare-before-write to the
//! authenticated view. It is NOT a monotonic version: replay of an authentic
//! database within the current NV generation is not prevented.
use super::*;
use color_eyre::eyre::{Result, ensure, eyre};
use store::nv_namespace::{Contents, NvNamespace};
use tpm::pin_nv::{PinHash, PinResult, PinStatus};

pub(super) struct Binding {
    namespace: NvNamespace,
    pub(super) status: PinStatus,
    stamp: [u8; 32],
    pub(super) last_local_id: i64,
    uncertain: bool,
}

fn stamp(c: &Contents) -> Result<[u8; 32]> {
    // Only fields used by CTAP; separate management-only audit fields may
    // change when the namespace commits a credential mutation.
    let mut bytes = Vec::new();
    ciborium::into_writer(&(&c.credentials, &c.default_pcrs, &c.migration), &mut bytes)?;
    Ok(Sha256::digest(bytes).into())
}

pub(super) fn pin_hash(pin: &[u8]) -> PinHash {
    let digest = Zeroizing::new(Sha256::digest(pin));
    Zeroizing::new(digest[..16].try_into().unwrap())
}

impl Binding {
    fn update<T>(
        &mut self,
        tpm: &mut tpm::Tpm,
        f: impl FnOnce(&mut Contents) -> Result<T>,
    ) -> Result<T> {
        let (result, after) =
            self.namespace
                .transaction(tpm, true, None, Some(self.status), |c, _, _| {
                    ensure!(stamp(c)? == self.stamp, "namespace changed before commit");
                    let result = f(c)?;
                    Ok((result, stamp(c)?))
                })?;
        self.stamp = after;
        Ok(result)
    }

    pub(super) fn check_pin_attempt(&self) -> std::result::Result<(), ErrorStatus> {
        if !self.status.configured {
            Err(ErrorStatus::PinNotSet)
        } else if self.status.retries == 0 {
            Err(ErrorStatus::PinBlocked)
        } else if self.status.power_cycle_required {
            Err(ErrorStatus::PinAuthBlocked)
        } else {
            Ok(())
        }
    }
}

impl Authenticator {
    pub(crate) fn new_with_nv_namespace(
        namespace: NvNamespace,
        mut tpm: tpm::Tpm,
        approval: Box<dyn approval::UserApproval>,
    ) -> Result<Self> {
        let (index, id) = namespace.selector();
        if let Some(pending) = tpm.pending_pin_nv_reset(index, &id)? {
            namespace.finish_pending_reset(&mut tpm, pending)?;
        }
        let (status, stamp, last_local_id) = namespace
            .read_with_pin_status(&mut tpm, |status, c| {
                Ok((status, stamp(c)?, c.last_local_id))
            })?;
        let store_dir = namespace.directory().to_owned();
        Ok(Self {
            nv: Some(Binding {
                namespace,
                status,
                stamp,
                last_local_id,
                uncertain: false,
            }),
            // Never open or create a legacy store/context from this constructor.
            store_dir,
            tpm_path: None,
            tpm: Some(tpm),
            approval,
            credentials: Vec::new(),
            credential_load_failed: false,
            client_pin: None,
            client_pin_load_failed: false,
            pending_assertion: None,
            key_agreement: AgreementKeys::fresh(),
            pin_uv_auth_token: None,
            consecutive_pin_mismatches: 0,
            management: None,
            powered_up_at: Instant::now(),
            operation_cancelled: None,
            operation_deadline: None,
            operation_status: None,
        })
    }

    /// Sole-worker entry point for a separately authorized management request.
    /// No management operation is valid on a pending/unreadable namespace. A
    /// management call is an interruption even when its TPM/SQL outcome is lost.
    pub(crate) fn with_nv_management<T>(
        &mut self,
        run: impl FnOnce(&NvNamespace, &mut tpm::Tpm) -> Result<T>,
    ) -> Result<T> {
        self.cancel_pending();
        let n = self
            .nv
            .as_ref()
            .ok_or_else(|| eyre!("not an NV installation"))?;
        let t = self
            .tpm
            .as_mut()
            .ok_or_else(|| eyre!("missing worker TPM"))?;
        n.namespace.read(t, |_| Ok(()))?;
        run(&n.namespace, t)
    }

    pub(super) fn pin_configured(&self) -> bool {
        self.nv
            .as_ref()
            .map_or_else(|| self.client_pin.is_some(), |n| n.status.configured)
    }

    fn with_nv<T>(
        &mut self,
        f: impl FnOnce(&mut Binding, &mut tpm::Tpm) -> Result<T>,
    ) -> std::result::Result<T, ErrorStatus> {
        let binding = self.nv.as_mut().expect("selected NV installation");
        let result = self
            .tpm
            .as_mut()
            .ok_or_else(|| eyre!("NV worker lost TPM"))
            .and_then(|t| f(binding, t));
        result.map_err(|error| {
            log::warn!("NV authority unavailable: {error:?}");
            binding.uncertain = true;
            ErrorStatus::IntegrityFailure
        })
    }

    pub(super) fn handle_nv_cbor(&mut self, payload: &[u8], reset_window_open: bool) -> Vec<u8> {
        let response = match self.with_nv(|n, t| {
            let (status, stamp, last_local_id, creds) =
                n.namespace.read_with_pin_status(t, |status, c| {
                    Ok((status, stamp(c)?, c.last_local_id, c.credentials.clone()))
                })?;
            let changed = stamp != n.stamp
                || status.generation != n.status.generation
                || status.epoch != n.status.epoch
                || status.configured != n.status.configured;
            n.stamp = stamp;
            n.last_local_id = last_local_id;
            n.status = status;
            n.uncertain = false;
            Ok((changed, creds))
        }) {
            Ok((changed, creds)) => {
                if changed {
                    self.cancel_pending();
                }
                self.credentials = creds.into_iter().map(Credential::from).collect();
                self.dispatch_cbor(payload, reset_window_open)
            }
            Err(e) => error_response(e),
        };
        self.credentials.clear();
        if self.nv.as_ref().unwrap().uncertain {
            self.cancel_pending();
            return error_response(ErrorStatus::IntegrityFailure);
        }
        // TPM signing/enrollment errors in the common CTAP handlers are
        // intentionally opaque (OPERATION_DENIED); discard volatile authority
        // conservatively rather than resume a ceremony after transport loss.
        if response.first() == Some(&u8::from(ErrorStatus::OperationDenied)) {
            self.cancel_pending();
        }
        response
    }

    pub(super) fn read_nv<T>(
        &mut self,
        f: impl FnOnce(&Contents) -> Result<T>,
    ) -> std::result::Result<T, ErrorStatus> {
        self.with_nv(|n, t| {
            n.namespace.read_with_pin_status(t, |status, c| {
                ensure!(
                    status == n.status && stamp(c)? == n.stamp,
                    "namespace changed during command"
                );
                f(c)
            })
        })
    }
    pub(super) fn update_nv<T>(
        &mut self,
        f: impl FnOnce(&mut Contents) -> Result<T>,
    ) -> std::result::Result<T, ErrorStatus> {
        self.with_nv(|n, t| n.update(t, f))
    }

    pub(super) fn update_nv_credentials(
        &mut self,
        f: impl FnOnce(&mut Contents) -> Result<()>,
    ) -> std::result::Result<(), ErrorStatus> {
        self.with_nv(|n, t| {
            match n.update(t, f) {
                Ok(()) => Ok(Ok(())),
                // A rejected credential save has a known outcome. Do not latch
                // uncertainty (which overrides the common dispatcher's response).
                Err(e) if e.is::<store::StorageFull>() => Ok(Err(ErrorStatus::KeyStoreFull)),
                Err(e) => Err(e),
            }
        })?
    }

    pub(super) fn persist_sign_count(&mut self, id: &[u8], sign_count: u32) -> Result<()> {
        if self.nv.is_none() {
            return store::update_ctap2_sign_count_in_dir(&self.store_dir, id, sign_count);
        }
        self.update_nv(|c| {
            let previous = sign_count
                .checked_sub(1)
                .ok_or_else(|| eyre!("invalid assertion count"))?;
            c.record_assertion(id, previous)
        })
        .map_err(|_| eyre!("NV counter commit failed"))
    }

    pub(super) fn reset_nv(&mut self) -> std::result::Result<Vec<u8>, ErrorStatus> {
        // The common reset handler has checked request arrival time, fresh UP
        // and cancellation. Compare against that command's original generation.
        self.cancel_pending();
        let cancelled = self.operation_cancelled.clone();
        let deadline = self.operation_deadline;
        self.with_nv(|n, t| {
            let (index, id) = n.namespace.selector();
            let g = t.begin_pin_nv_reset(index, &id, n.status.generation, || {
                ensure!(
                    !cancelled.as_ref().is_some_and(|c| c.load(Ordering::SeqCst))
                        && !deadline.is_some_and(|d| Instant::now() >= d),
                    "reset cancelled"
                );
                Ok(())
            })?;
            n.namespace.finish_pending_reset(t, g)?;
            (n.status, n.stamp) = n
                .namespace
                .read_with_pin_status(t, |s, c| Ok((s, stamp(c)?)))?;
            Ok(())
        })?;
        Ok(vec![0])
    }

    pub(super) fn set_nv_pin(
        &mut self,
        pin: &[u8],
        length: u8,
    ) -> std::result::Result<Vec<u8>, ErrorStatus> {
        self.with_nv(|n, t| {
            let (index, id) = n.namespace.selector();
            t.set_pin_nv(index, &id, n.status.generation, &pin_hash(pin), length)?;
            n.status.pin_code_point_length = Some(length);
            n.status.configured = true;
            Ok(())
        })?;
        Ok(encode_empty_response())
    }

    pub(super) fn verify_nv_pin(
        &mut self,
        protocol: u64,
        decrypt: impl FnOnce() -> std::result::Result<Zeroizing<Vec<u8>>, ErrorStatus>,
        replace: impl FnOnce() -> std::result::Result<Option<(PinHash, u8)>, ErrorStatus>,
    ) -> std::result::Result<(), ErrorStatus> {
        let mut validation = Ok(());
        let result = self.with_nv(|n, t| {
            let (index, id) = n.namespace.selector();
            t.verify_pin_nv_deferred(
                index,
                &id,
                || {
                    let hash = decrypt().ok()?;
                    Some(Zeroizing::new(hash.as_slice().try_into().ok()?))
                },
                || match replace() {
                    Ok(r) => r,
                    Err(e) => {
                        validation = Err(e);
                        None
                    }
                },
            )
        })?;
        if result == PinResult::Verified {
            return validation;
        }
        self.key_agreement.regenerate(protocol)?;
        Err(match result {
            PinResult::Invalid => ErrorStatus::PinInvalid,
            PinResult::Blocked => ErrorStatus::PinBlocked,
            PinResult::PowerCycleRequired => ErrorStatus::PinAuthBlocked,
            PinResult::Verified => unreachable!(),
        })
    }
}
