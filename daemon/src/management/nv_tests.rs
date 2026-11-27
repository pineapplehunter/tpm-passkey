//! Invoked only by the dedicated loopback swtpm lifecycle test.
use super::*;
use crate::{
    migration_crypto,
    store::{self, nv_namespace::NvNamespace},
    tpm,
};
use color_eyre::Result;
use std::{
    path::Path,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(crate) fn exercise(tpm: &mut tpm::Tpm, run: &Path) -> Result<()> {
    use ManagementRequest::*;
    let index = 0x0150_1071;
    let installation = [0x72; 32];
    let ns = NvNamespace::acquire(run.join("management"), index, installation, run)?;
    ns.provision_fresh(tpm)?;
    let phrase = |s: &str| Zeroizing::new(s.to_owned());
    let rpc = |tpm: &mut tpm::Tpm, req| {
        dispatch_nv_until(&ns, tpm, &req, Instant::now() + Duration::from_secs(60))
    };
    let setup = || SetupMigration {
        passphrase: phrase("old"),
        pcr_indices: None,
    };
    assert!(!dispatch_nv_until(&ns, tpm, &setup(), Instant::now()).ok);
    assert!(
        !rpc(
            tpm,
            SetDefaultPcrPolicy {
                pcr_indices: vec![7]
            }
        )
        .ok
    );
    assert!(rpc(tpm, setup()).ok);
    assert!(!rpc(tpm, setup()).ok);
    assert!(
        !rpc(
            tpm,
            SetDefaultPcrPolicy {
                pcr_indices: vec![24]
            }
        )
        .ok
    );
    let pubkey = ns.read(tpm, |s| {
        Ok(s.migration.as_ref().unwrap().public_key.clone())
    })?;
    let id = vec![0xa3; 32];
    let authority = tpm.create_migration_authority()?;
    let policy_ref = tpm::credential_policy_ref(&id);
    let p = tpm.create_authorized_baseline_policy(&authority, &policy_ref)?;
    let key = tpm.create_credential_key_with_policy(Some(&p))?;
    let ctx = migration_crypto::authorization_context(&id, &authority.public, &policy_ref)?;
    let encrypted_auth =
        migration_crypto::encrypt(&pubkey, &ctx, authority.auth_value.as_ref().unwrap())?;
    let stored_key = |k: &tpm::TpmCredential| store::StoredTpmKey {
        private: k.private.clone(),
        public: k.public.clone(),
        public_key_x: k.public_key_x.clone(),
        public_key_y: k.public_key_y.clone(),
    };
    let cred = store::StoredCtap2Credential {
        id: id.clone(),
        rp_id: "management.example".into(),
        discoverable: true,
        cred_protect: None,
        user_handle: vec![0x12],
        user_name: None,
        user_display_name: None,
        key: stored_key(&key),
        sealed: None,
        sign_count: 0,
        integrity_mac: None,
        policy: Some(store::StoredPcrPolicy {
            selection: p.selection,
            digest: p.digest,
            policy_ref: p.policy_ref,
            authority_name: p.authority_name,
            authority_signature: p.authority_signature,
            policy_version: 1,
        }),
        migration_authority: Some(store::StoredMigrationAuthority {
            label: None,
            encrypted_auth,
            key: stored_key(&authority),
            last_used: None,
            used_count: 0,
        }),
    };
    ns.update(tpm, |s| {
        s.credentials.push(cred.clone());
        Ok(())
    })?;
    assert!(rpc(tpm, ListCredentials).ok);
    let old_info = rpc(tpm, CredentialInfo { local_id: 1 }).result.unwrap();
    assert_eq!(
        value_get(&old_info, "last_used_at"),
        Some(&ciborium::Value::Null)
    );
    assert!(ns.update(tpm, |s| s.record_assertion(&id, 7)).is_err());
    ns.update(tpm, |s| s.record_assertion(&id, 0))?;
    let info = rpc(tpm, CredentialInfo { local_id: 1 }).result.unwrap();
    assert_eq!(
        value_get(&old_info, "created_at"),
        value_get(&info, "created_at")
    );
    assert!(
        value_get(&info, "last_used_at")
            .unwrap()
            .as_text()
            .is_some()
    );
    let rotate = |old| UpdateMigrationPassphrase {
        old_passphrase: Some(phrase(old)),
        new_passphrase: phrase("new"),
    };
    assert!(!rpc(tpm, rotate("incorrect")).ok);
    assert!(rpc(tpm, rotate("old")).ok);
    assert!(
        !rpc(
            tpm,
            VerifyMigrationPassphrase {
                passphrase: phrase("old")
            }
        )
        .ok
    );
    assert!(
        rpc(
            tpm,
            VerifyMigrationPassphrase {
                passphrase: phrase("new")
            }
        )
        .ok
    );
    let migrate = |ids| UpdatePcrPolicy {
        passphrase: phrase("new"),
        pcr_indices: vec![7],
        credential_target: CredentialTarget::Ids {
            credential_ids: ids,
        },
        default_policy_change: DefaultPcrPolicyChange::Set {
            pcr_indices: vec![7],
        },
    };
    let partial = rpc(tpm, migrate(vec![hex::encode(&id), "ff".into()]))
        .result
        .unwrap();
    assert_eq!(
        value_get(&partial, "default_updated").unwrap().as_bool(),
        Some(false)
    );
    ns.read(tpm, |s| {
        assert_eq!(s.default_pcrs, None);
        assert_eq!(
            s.credentials[0]
                .migration_authority
                .as_ref()
                .unwrap()
                .used_count,
            1
        );
        Ok(())
    })?;
    let ok = rpc(tpm, migrate(vec![hex::encode(&id)])).result.unwrap();
    assert_eq!(
        value_get(&ok, "default_updated").unwrap().as_bool(),
        Some(true)
    );
    let p = ns.read(tpm, |s| Ok(s.credentials[0].policy.clone().unwrap()))?;
    let binding = tpm::PcrPolicyBinding {
        selection: p.selection,
        digest: p.digest,
        policy_ref: p.policy_ref,
        authority_name: p.authority_name,
        authority_signature: p.authority_signature,
    };
    assert!(
        !tpm.sign_digest_with_policy(&key, Some(&binding), Some(&authority), &[33; 32])?
            .is_empty()
    );
    let stale = |tpm: &mut tpm::Tpm| {
        let list = rpc(tpm, ListCredentials).result.unwrap();
        let row = &value_get(&list, "credentials").unwrap().as_array().unwrap()[0];
        value_get(row, "pcr_stale").unwrap().as_bool()
    };
    assert_eq!(stale(tpm), Some(false));
    let port: u16 = std::env::var("PIN_NV_TEST_PORT")?.parse()?;
    assert!(
        std::process::Command::new("tpm2_pcrextend")
            .args([
                "-T",
                &format!("swtpm:host=127.0.0.1,port={port}"),
                &format!("7:sha256={}", "42".repeat(32))
            ])
            .status()?
            .success()
    );
    assert_eq!(stale(tpm), Some(true));
    assert!(
        rpc(
            tpm,
            MigratePcrReference {
                passphrase: phrase("new")
            }
        )
        .ok
    );
    assert_eq!(stale(tpm), Some(false));
    ns.update(tpm, |s| s.delete_credential(&id))?;
    assert!(!rpc(tpm, CredentialInfo { local_id: 1 }).ok);
    ns.update(tpm, |s| {
        s.credentials.push(cred.clone());
        Ok(())
    })?;
    assert!(rpc(tpm, CredentialInfo { local_id: 2 }).ok);
    let db = store::credentials_database_path_in_dir(&run.join("management"));
    let old_snapshot = std::fs::read(&db)?;
    let (g, _) = tpm.pin_nv_status(index, &installation)?;
    let pending = tpm.begin_pin_nv_reset(index, &installation, g, || Ok(()))?;
    assert!(!rpc(tpm, ShowConfig).ok);
    assert!(!rpc(tpm, DisableDefaultPcrPolicy).ok);
    ns.finish_pending_reset(tpm, pending)?;
    assert!(!rpc(tpm, CredentialInfo { local_id: 2 }).ok);
    ns.update(tpm, |s| {
        s.credentials.push(cred);
        Ok(())
    })?;
    assert!(rpc(tpm, CredentialInfo { local_id: 3 }).ok);
    std::fs::write(&db, &old_snapshot)?;
    for request in [
        ListCredentials,
        ShowConfig,
        setup(),
        DisableDefaultPcrPolicy,
    ] {
        assert!(!rpc(tpm, request).ok);
    }
    assert_eq!(std::fs::read(db)?, old_snapshot);
    Ok(())
}
