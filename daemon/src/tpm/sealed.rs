use super::*;
use tss_esapi::{
    attributes::SessionAttributesBuilder,
    handles::KeyHandle,
    structures::{KeyedHashScheme, PublicKeyedHashParameters, SensitiveData, SymmetricDefinition},
};

/// Persist as one integrity-protected record alongside the signing key. Contains no plaintext.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SealedCredRandom {
    pub version: u32,
    pub signing_key_name: Vec<u8>,
    pub private: Vec<u8>,
    pub public: Vec<u8>,
}

impl std::fmt::Debug for SealedCredRandom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedCredRandom")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[test]
#[ignore = "run daemon/tests/swtpm-cred-random.sh with swtpm on PATH"]
fn swtpm_sealed_cred_random() -> Result<()> {
    let port = std::env::var("CRED_RANDOM_TEST_PORT")?.parse::<u16>()?;
    let context = Context::new(format!("swtpm:host=127.0.0.1,port={port}").parse()?)?;
    let (pcr_selection_list, pcr_selection_name) = default_pcr_selection(None)?;
    let mut tpm = Tpm {
        context,
        pcr_selection_list,
        pcr_selection_name,
    };
    let authority = tpm.create_migration_authority()?;
    let id = b"sealed data test";
    let pcr = tpm.create_secure_boot_policy()?;
    let policy = tpm.create_authorized_policy(&pcr, &authority, &credential_policy_ref(id))?;
    let key = tpm.create_credential_key_with_policy(Some(&policy))?;
    let sealed = tpm.seal_cred_random(id, &key, &policy, &authority)?;
    let open = |tpm: &mut Tpm, id: &[u8], record: &SealedCredRandom| {
        tpm.open_cred_random(id, &key, &policy, &authority, record)
    };
    let first = open(&mut tpm, id, &sealed)?;
    assert!(first[..32] != first[32..]);
    assert!(first == open(&mut tpm, id, &sealed)?);
    assert!(open(&mut tpm, b"other", &sealed).is_err());
    let mut wrong = sealed.clone();
    wrong.version += 1;
    assert!(open(&mut tpm, id, &wrong).is_err());
    let other_key = tpm.create_credential_key_with_policy(Some(&policy))?;
    assert!(
        tpm.open_cred_random(id, &other_key, &policy, &authority, &sealed)
            .is_err()
    );
    let parent = tpm.create_storage_parent()?;
    let handle = tpm.context.execute_with_nullauth_session(|ctx| {
        ctx.load(
            parent,
            Private::try_from(sealed.private.as_slice())?,
            Public::unmarshall(&sealed.public)?,
        )
    })?;
    assert!(
        tpm.context
            .execute_with_nullauth_session(|ctx| ctx.unseal(handle.into()))
            .is_err()
    );
    tpm.context.flush_context(handle.into())?;
    tpm.context.flush_context(parent.into())?;
    // Signing still works through the shared PolicyAuthorize prefix.
    tpm.sign_digest_with_policy(&key, Some(&policy), Some(&authority), &[1; 32])?;
    let mut extend = tss_esapi::structures::DigestValues::new();
    extend.set(
        HashingAlgorithm::Sha256,
        Digest::try_from(&[0x55u8; 32][..])?,
    );
    tpm.context.execute_with_nullauth_session(|ctx| {
        ctx.pcr_extend(tss_esapi::handles::PcrHandle::Pcr7, extend)
    })?;
    assert!(open(&mut tpm, id, &sealed).is_err());
    // An authenticated migration changes the approvedPolicy but not the
    // per-credential authority/ref or either object's immutable authPolicy.
    let baseline = tpm.create_authorized_baseline_policy(&authority, &credential_policy_ref(id))?;
    assert!(first == tpm.open_cred_random(id, &key, &baseline, &authority, &sealed)?);
    Ok(())
}

fn command_digest(base: &Digest, command: CommandCode) -> Vec<u8> {
    Sha256::new()
        .chain_update(base.value())
        .chain_update(u32::from(CommandCode::PolicyCommandCode).to_be_bytes())
        .chain_update(u32::from(command).to_be_bytes())
        .finalize()
        .to_vec()
}

fn template(policy: Digest, unique: Digest) -> Result<Public> {
    Ok(PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(
            ObjectAttributesBuilder::new()
                .with_fixed_parent(true)
                .with_fixed_tpm(true)
                .with_user_with_auth(false)
                .build()?,
        )
        .with_auth_policy(policy)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(unique)
        .build()?)
}

impl Tpm {
    // The signing credential's digest ends in PolicyCommandCode(Sign); using
    // that digest literally on a data object would make unseal impossible.
    fn companion_policy(
        &mut self,
        parent: KeyHandle,
        id: &[u8],
        credential: &TpmCredential,
        policy: &PcrPolicyBinding,
        authority: &TpmCredential,
    ) -> Result<(PolicySessionGuard, Digest)> {
        if policy.policy_ref.as_deref() != Some(credential_policy_ref(id).as_slice()) {
            return Err(eyre!("credential policyRef mismatch"));
        }
        let key = Public::unmarshall(&credential.public)?;
        let guard = self.authorized_session(parent, policy, authority)?;
        let base = self.context.policy_get_digest(guard.session)?;
        let sign = command_digest(&base, CommandCode::Sign);
        if !matches!(key, Public::Ecc { .. })
            || key.object_attributes().user_with_auth()
            || key.auth_policy().value() != sign
            || policy.digest != sign
        {
            return Err(eyre!("signing key policy mismatch"));
        }
        self.context
            .policy_command_code(guard.session, CommandCode::Unseal)?;
        let digest = self.context.policy_get_digest(guard.session)?;
        Ok((guard, digest))
    }

    pub fn seal_cred_random(
        &mut self,
        id: &[u8],
        credential: &TpmCredential,
        policy: &PcrPolicyBinding,
        authority: &TpmCredential,
    ) -> Result<SealedCredRandom> {
        let parent = self.create_storage_parent()?;
        let _parent = ObjectHandleGuard {
            context: &mut self.context,
            handle: parent.into(),
        };
        let (guard, digest) = self.companion_policy(parent, id, credential, policy, authority)?;
        drop(guard);
        let public = template(digest, Digest::default())?;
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
            .ok_or_else(|| eyre!("missing salted create session"))?;
        let _session = ObjectHandleGuard {
            context: &mut self.context,
            handle: SessionHandle::from(session).into(),
        };
        let (attrs, mask) = SessionAttributesBuilder::new().with_decrypt(true).build();
        self.context.tr_sess_set_attributes(session, attrs, mask)?;
        let mut random = Zeroizing::new([0u8; 64]);
        getrandom::fill(random.as_mut_slice())?;
        let secret = SensitiveData::try_from(random.as_slice())?;
        let result = self.context.execute_with_session(Some(session), |ctx| {
            ctx.create(parent, public, None, Some(secret), None, None)
        })?;
        Ok(SealedCredRandom {
            version: 1,
            signing_key_name: public_name(&credential.public)?,
            private: result.out_private.value().to_vec(),
            public: result.out_public.marshall()?,
        })
    }

    pub fn open_cred_random(
        &mut self,
        id: &[u8],
        credential: &TpmCredential,
        policy: &PcrPolicyBinding,
        authority: &TpmCredential,
        sealed: &SealedCredRandom,
    ) -> Result<Zeroizing<[u8; 64]>> {
        if sealed.version != 1 || sealed.signing_key_name != public_name(&credential.public)? {
            return Err(eyre!("sealed credential identity mismatch"));
        }
        let parent = self.create_storage_parent()?;
        let _parent = ObjectHandleGuard {
            context: &mut self.context,
            handle: parent.into(),
        };
        let (guard, digest) = self.companion_policy(parent, id, credential, policy, authority)?;
        let public = Public::unmarshall(&sealed.public)?;
        let Public::KeyedHash { ref unique, .. } = public else {
            return Err(eyre!("invalid sealed object type"));
        };
        if public != template(digest, unique.clone())? || public.marshall()? != sealed.public {
            return Err(eyre!("sealed object template mismatch"));
        }
        let handle = self.context.execute_with_nullauth_session(|ctx| {
            ctx.load(
                parent,
                Private::try_from(sealed.private.as_slice())?,
                public,
            )
        })?;
        let _object = ObjectHandleGuard {
            context: &mut self.context,
            handle: handle.into(),
        };
        let session = AuthSession::from(guard.session);
        let (attrs, mask) = SessionAttributesBuilder::new().with_encrypt(true).build();
        self.context.tr_sess_set_attributes(session, attrs, mask)?;
        let secret = self
            .context
            .execute_with_session(Some(session), |ctx| ctx.unseal(handle.into()))?;
        if secret.value().len() != 64 {
            return Err(eyre!("invalid sealed CredRandom length"));
        }
        let mut result = Zeroizing::new([0; 64]);
        result.copy_from_slice(secret.value());
        Ok(result)
    }
}
