use super::*;

// Run by daemon/tests/swtpm-pin-nv.sh across cold starts of the SAME
// swtpm state directory. Never accept a caller-selected device TCTI.
#[test]
#[ignore = "needs dedicated swtpm; see daemon/tests/swtpm-pin-nv.sh"]
fn swtpm_pin_nv() -> Result<()> {
    let port = std::env::var("PIN_NV_TEST_PORT")?.parse::<u16>()?;
    let connect = || Tpm::connect_test_swtpm(port);
    let mut tpm = connect()?;
    let index = 0x0150_0068;
    let id_file = PathBuf::from(std::env::var("PIN_NV_TEST_DIR")?).join("installation-id");
    let id = [0x31; 32];
    let dir = id_file.with_extension("store");
    use crate::store::nv_namespace::NvNamespace;
    let run = id_file.parent().unwrap();
    let ns = NvNamespace::acquire(dir.clone(), index, id, run)?;
    assert!(
        NvNamespace::acquire(id_file.with_extension("elsewhere"), index, [0; 32], run).is_err()
    );
    let db = crate::store::credentials_database_path_in_dir(&dir);
    let backup_db = id_file.with_extension("backup-sqlite");
    let old = || Some(Zeroizing::new([0x83; 16]));
    let new = || Some(Zeroizing::new([0x42; 16]));
    let wrong = || Some(Zeroizing::new([0x67; 16]));
    match std::env::var("PIN_NV_TEST_PHASE")?.as_str() {
        "initialize" => {
            crate::management::nv_tests::exercise(&mut tpm, run)?;
            std::fs::write(&id_file, id)?;
            let backup = std::fs::read(&id_file)?;
            ns.provision_fresh(&mut tpm)?;
            std::fs::write(
                id_file.with_extension("original-identifier"),
                ns.identifier(&mut tpm)?,
            )?;
            assert!(ns.provision_fresh(&mut tpm).is_err());
            // Re-opening with another store path must still refuse the already
            // occupied index even after the original lock is released.
            drop(ns);
            let other = NvNamespace::acquire(id_file.with_extension("occupied"), index, id, run)?;
            assert!(other.provision_fresh(&mut tpm).is_err());
            drop(other);
            let ns = NvNamespace::acquire(dir.clone(), index, id, run)?;
            ns.update(&mut tpm, |state| {
                state.credentials.push(crate::store::StoredCtap2Credential {
                    id: vec![1],
                    rp_id: "snapshot.example".into(),
                    discoverable: true,
                    cred_protect: Some(3),
                    user_handle: vec![2],
                    user_name: None,
                    user_display_name: None,
                    key: crate::store::StoredTpmKey {
                        private: vec![3],
                        public: vec![4],
                        public_key_x: vec![5],
                        public_key_y: vec![6],
                    },
                    policy: None,
                    sealed: None,
                    migration_authority: None,
                    sign_count: 12,
                    integrity_mac: None,
                });
                state.default_pcrs = Some(vec![7]);
                Ok(())
            })?;
            assert_eq!(ns.read(&mut tpm, |s| Ok(s.credentials[0].sign_count))?, 12);
            std::fs::copy(&db, &backup_db)?;
            assert!(crate::store::load_client_pin_state_from_dir(&dir).is_err());
            let alias = id_file.with_extension("alias");
            std::fs::create_dir(&alias)?;
            std::fs::copy(&db, crate::store::credentials_database_path_in_dir(&alias))?;
            assert!(crate::store::load_ctap2_credentials_from_dir(&alias).is_err());
            let (initial, configured) = tpm.pin_nv_status(index, &id)?;
            assert!(!configured);
            assert!(
                tpm.verify_pin_nv(index, &id, || panic!("unconfigured PIN decrypted"), None)
                    .is_err()
            );
            drop(tpm);
            let mut tpm = connect()?;
            assert_eq!(tpm.pin_nv_status(index, &id)?, (initial, false));
            assert!(
                tpm.set_pin_nv(index, &id, [0; 32], &old().unwrap(), 4)
                    .is_err()
            );
            tpm.set_pin_nv(index, &id, initial, &old().unwrap(), 4)?;
            // Recreate a historical PNV2 without changing its verifier.
            tpm.with_pin_record(index, &id, |ctx, s, h, _, r| {
                assert_eq!(known_length(r[STATE]), Some(4));
                r[STATE] = CONFIGURED_UNKNOWN;
                write(ctx, s, h, r)
            })?;
            std::fs::write(id_file.with_extension("initial"), initial)?;
            drop(tpm);
            std::fs::write(&id_file, &backup)?;
            let mut tpm = connect()?;
            assert_eq!(tpm.pin_nv_status(index, &id)?, (initial, true));
            assert_eq!(
                tpm.with_stable_pin_status(index, &id, |s, _| Ok(s.pin_code_point_length))?,
                None
            );
            assert!(
                tpm.set_pin_nv(index, &id, initial, &wrong().unwrap(), 4)
                    .is_err()
            );
            assert!(tpm.provision_pin_nv(index, &id).is_err());
            assert!(tpm.pin_nv_retries(index, &[0; 32]).is_err());
            assert!(tpm.pin_nv_retries(index + 1, &id).is_err());
            let foreign = public(NvIndexTpmHandle::new(index + 1)?, false)?;
            let foreign_handle = tpm.context.execute_with_nullauth_session(|ctx| {
                ctx.nv_define_space(Provision::Owner, None, foreign)
            })?;
            tpm.context.tr_close(&mut foreign_handle.into())?;
            assert!(tpm.pin_nv_retries(index + 1, &id).is_err());
            let foreign_handle = tpm
                .context
                .tr_from_tpm_public(TpmHandle::NvIndex(NvIndexTpmHandle::new(index + 1)?))?
                .into();
            // Same public template after first write, different authValue.
            tpm.context.execute_with_nullauth_session(|ctx| {
                ctx.nv_write(
                    NvAuth::NvIndex(foreign_handle),
                    foreign_handle,
                    MaxNvBuffer::try_from(&[0; LEN][..])?,
                    0,
                )
            })?;
            tpm.context.tr_close(&mut foreign_handle.into())?;
            assert!(
                tpm.verify_pin_nv(index + 1, &id, || panic!("foreign PIN decrypted"), None)
                    .is_err()
            );
            // Matching owner auth derivation, but the old experimental PNV1
            // NV public size. No API may adopt, upgrade or overwrite it.
            tpm.with_pin_keys(index + 3, &id, |ctx, s, nv, auth, epoch| {
                let legacy = NvPublicBuilder::new()
                    .with_nv_index(nv)
                    .with_index_name_algorithm(HashingAlgorithm::Sha256)
                    .with_index_attributes(public(nv, false)?.attributes())
                    .with_data_area_size(72)
                    .build()?;
                attributes(ctx, s, false)?;
                let h = ctx.execute_with_session(Some(s), |ctx| {
                    ctx.nv_define_space(Provision::Owner, Some(auth.clone()), legacy)
                })?;
                ctx.tr_set_auth(h.into(), auth.clone())?;
                let mut old_record = Zeroizing::new([0u8; 72]);
                old_record[..4].copy_from_slice(b"PNV1");
                old_record[4] = 3;
                old_record[EPOCH].copy_from_slice(epoch.value());
                let tag = Zeroizing::new(verifier(auth, &old().unwrap()).finalize().into_bytes());
                old_record[TAG].copy_from_slice(&tag);
                ctx.execute_with_session(Some(s), |ctx| {
                    ctx.nv_write(
                        NvAuth::NvIndex(h),
                        h,
                        MaxNvBuffer::try_from(old_record.as_slice())?,
                        0,
                    )
                })?;
                ctx.tr_close(&mut h.into())?;
                Ok(())
            })?;
            assert!(tpm.pin_nv_status(index + 3, &id).is_err());
            assert!(tpm.pending_pin_nv_reset(index + 3, &id).is_err());
            assert!(tpm.provision_pin_nv(index + 3, &id).is_err());
            // Even authenticated contents are not a supported record if their
            // version is unknown. Do not overwrite them on open or verify.
            tpm.provision_pin_nv(index + 2, &id)?;
            tpm.with_pin_record(index + 2, &id, |ctx, s, h, _, r| {
                r[3] = b'1';
                write(ctx, s, h, r)
            })?;
            assert!(
                tpm.verify_pin_nv(index + 2, &id, || panic!("unknown record decrypted"), None)
                    .is_err()
            );
            assert_eq!(tpm.pin_nv_retries(index, &id)?, (8, false));
            assert_eq!(
                tpm.verify_pin_nv(index, &id, old, new().map(|hash| (hash, 9)))?,
                PinResult::Verified
            );
            // Interrupt at the decryption boundary: on reopening, even an
            // attempt that never produced a candidate must have been charged.
            let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tpm.verify_pin_nv(index, &id, || panic!("interrupted decrypt"), None)
            }));
            assert!(interrupted.is_err());
            drop(tpm);
            std::fs::write(&id_file, backup)?;
            let restored = std::fs::read(&id_file)?.try_into().unwrap();
            let mut tpm = connect()?;
            assert_eq!(tpm.pin_nv_retries(index, &restored)?, (7, false));
            assert_eq!(
                tpm.with_stable_pin_status(index, &restored, |s, _| Ok(s.pin_code_point_length))?,
                Some(9)
            );
            assert_eq!(
                tpm.verify_pin_nv(index, &restored, old, None)?,
                PinResult::Invalid
            );
            assert_eq!(
                tpm.verify_pin_nv(index, &restored, new, None)?,
                PinResult::Verified
            );
            for expected in [
                PinResult::Invalid,
                PinResult::Invalid,
                PinResult::PowerCycleRequired,
            ] {
                assert_eq!(tpm.verify_pin_nv(index, &restored, wrong, None)?, expected);
            }
            drop(tpm);
            let mut tpm = connect()?;
            assert_eq!(
                tpm.verify_pin_nv(index, &id, || panic!("blocked attempt decrypted"), None)?,
                PinResult::PowerCycleRequired
            );
            assert_eq!(tpm.pin_nv_retries(index, &id)?, (5, true));
        }
        "power-cycle" => {
            assert_eq!(tpm.pin_nv_retries(index, &id)?, (5, false));
            for expected in [
                PinResult::Invalid,
                PinResult::Invalid,
                PinResult::PowerCycleRequired,
            ] {
                assert_eq!(tpm.verify_pin_nv(index, &id, wrong, None)?, expected);
            }
        }
        "exhaust" => {
            assert_eq!(tpm.pin_nv_retries(index, &id)?, (2, false));
            for expected in [PinResult::Invalid, PinResult::Blocked] {
                assert_eq!(tpm.verify_pin_nv(index, &id, wrong, None)?, expected);
            }
        }
        "blocked" => {
            assert_eq!(tpm.pin_nv_retries(index, &id)?.0, 0);
            assert_eq!(
                tpm.verify_pin_nv(
                    index,
                    &id,
                    || panic!("permanently blocked attempt decrypted"),
                    None
                )?,
                PinResult::Blocked
            );
            let initial = std::fs::read(id_file.with_extension("initial"))?
                .try_into()
                .unwrap();
            assert!(
                tpm.finish_pin_nv_reset(index, &id, initial, |_| panic!("no reset intent"))
                    .is_err()
            );
            assert!(
                tpm.begin_pin_nv_reset(index, &id, initial, || Err(eyre!("UP denied")))
                    .is_err()
            );
            assert_eq!(tpm.pin_nv_retries(index, &id)?.0, 0);
            let pending = tpm.begin_pin_nv_reset(index, &id, initial, || Ok(()))?;
            assert_ne!(pending, initial);
            std::fs::write(id_file.with_extension("pending"), pending)?;
        }
        "pending" => {
            let pending = std::fs::read(id_file.with_extension("pending"))?
                .try_into()
                .unwrap();
            let initial = std::fs::read(id_file.with_extension("initial"))?
                .try_into()
                .unwrap();
            assert_eq!(tpm.pending_pin_nv_reset(index, &id)?, Some(pending));
            assert!(
                ns.read(&mut tpm, |_| -> Result<()> { panic!("pending read") })
                    .is_err()
            );
            assert!(
                ns.update(&mut tpm, |_| -> Result<()> { panic!("pending write") })
                    .is_err()
            );
            assert!(tpm.pin_nv_status(index, &id).is_err());
            assert!(tpm.pin_nv_retries(index, &id).is_err());
            assert!(
                tpm.set_pin_nv(index, &id, pending, &new().unwrap(), 4)
                    .is_err()
            );
            assert!(
                tpm.verify_pin_nv(
                    index,
                    &id,
                    || panic!("reset pending"),
                    new().map(|hash| (hash, 9))
                )
                .is_err()
            );
            assert!(
                tpm.begin_pin_nv_reset(index, &id, initial, || panic!("duplicate reset"))
                    .is_err()
            );
            assert!(
                tpm.finish_pin_nv_reset(index, &id, initial, |_| panic!("stale cleanup"))
                    .is_err()
            );
            assert!(
                tpm.finish_pin_nv_reset(index, &id, pending, |_| Err(eyre!("store unavailable")))
                    .is_err()
            );
            // Model committed cleanup followed by lost coordinator process before finish.
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    tpm.finish_pin_nv_reset_with_namespace(index, &id, pending, |g, k| {
                        ns.commit_reset(g, k)?;
                        std::fs::copy(&db, id_file.with_extension("cleaned"))?;
                        panic!("cleanup committed but NV still pending")
                    })
                }))
                .is_err()
            );
        }
        "finish" => {
            let pending = tpm.pending_pin_nv_reset(index, &id)?.unwrap();
            assert!(tpm.pin_nv_status(index, &id).is_err());
            // Disk rollback between committed SQL cleanup and NV completion.
            std::fs::copy(&backup_db, &db)?;
            ns.finish_pending_reset(&mut tpm, pending)?;
            let rotated = ns.identifier(&mut tpm)?;
            assert_ne!(
                rotated.as_slice(),
                std::fs::read(id_file.with_extension("original-identifier"))?
            );
            std::fs::write(id_file.with_extension("rotated"), rotated)?;
            assert_eq!(
                ns.read(&mut tpm, |s| Ok((
                    s.credentials.len(),
                    s.default_pcrs.clone()
                )))?,
                (0, Some(vec![7]))
            );
        }
        "finished" => {
            let pending = std::fs::read(id_file.with_extension("pending"))?
                .try_into()
                .unwrap();
            let initial = std::fs::read(id_file.with_extension("initial"))?
                .try_into()
                .unwrap();
            std::fs::write(&id_file, id)?;
            assert_eq!(tpm.pending_pin_nv_reset(index, &id)?, None);
            assert_eq!(tpm.pin_nv_status(index, &id)?, (pending, false));
            assert!(
                tpm.begin_pin_nv_reset(index, &id, initial, || panic!("stale replay"))
                    .is_err()
            );
            assert!(
                tpm.finish_pin_nv_reset(index, &id, pending, |_| panic!("duplicate cleanup"))
                    .is_err()
            );
            std::fs::copy(&backup_db, &db)?;
            assert!(
                ns.read(&mut tpm, |_| -> Result<()> {
                    panic!("accepted prior generation")
                })
                .is_err()
            );
            assert!(
                ns.update(&mut tpm, |_| -> Result<()> {
                    panic!("blessed prior generation")
                })
                .is_err()
            );
            std::fs::copy(id_file.with_extension("cleaned"), &db)?;
            assert_eq!(ns.read(&mut tpm, |s| Ok(s.credentials.len()))?, 0);
            assert_eq!(
                ns.identifier(&mut tpm)?.as_slice(),
                std::fs::read(id_file.with_extension("rotated"))?
            );
            tpm.set_pin_nv(index, &id, pending, &wrong().unwrap(), 4)?;
            assert_eq!(
                tpm.verify_pin_nv(index, &id, new, None)?,
                PinResult::Invalid
            );
            assert_eq!(
                tpm.verify_pin_nv(index, &id, wrong, None)?,
                PinResult::Verified
            );
        }
        _ => panic!("unexpected test phase"),
    }
    Ok(())
}
