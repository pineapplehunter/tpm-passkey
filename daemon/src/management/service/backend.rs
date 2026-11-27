//! Storage and TPM operations behind the common management request semantics.
//! Legacy dispatch runs on the bus thread. NV dispatch runs entirely on the
//! owner worker, inside one authenticated namespace transaction.
use super::*;
use crate::migration_crypto::{self, MigrationConfig};
use store::{StoredCredentialSummary, StoredCtap2Credential, StoredPcrPolicy};

pub(super) trait Backend {
    fn credentials(&self) -> Result<Vec<StoredCtap2Credential>>;
    fn summaries(&self) -> Result<Vec<StoredCredentialSummary>>;
    fn config(&self) -> Result<Option<MigrationConfig>>;
    fn default_pcrs(&self) -> Result<Option<Vec<u32>>>;
    fn set_default(&mut self, indices: Option<&[u32]>) -> Result<()>;
    fn setup(&mut self, config: MigrationConfig, indices: Option<&[u32]>) -> Result<()>;
    fn verify(&self, phrase: &str, deadline: Instant) -> Result<()>;
    fn rotate(&mut self, old: Option<&str>, new: &str, deadline: Instant) -> Result<()>;
    fn stale(&mut self, c: &StoredCtap2Credential, deadline: Instant) -> Option<bool>;
    fn update_policy(
        &mut self,
        id: Vec<u8>,
        indices: Option<Vec<u32>>,
        phrase: &str,
        deadline: Instant,
    ) -> Result<()>;
}

pub(super) struct Legacy<'a> {
    pub(super) dir: &'a Path,
    pub(super) tx: Option<&'a ctap2::TpmCmdSender>,
}
impl Backend for Legacy<'_> {
    fn credentials(&self) -> Result<Vec<StoredCtap2Credential>> {
        store::load_ctap2_credentials_from_dir(self.dir)
    }
    fn summaries(&self) -> Result<Vec<StoredCredentialSummary>> {
        store::load_credential_summaries_from_dir(self.dir)
    }
    fn config(&self) -> Result<Option<MigrationConfig>> {
        store::load_migration_config(self.dir)
    }
    fn default_pcrs(&self) -> Result<Option<Vec<u32>>> {
        store::load_default_pcr_policy(self.dir)
    }
    fn set_default(&mut self, indices: Option<&[u32]>) -> Result<()> {
        match indices {
            Some(i) => store::save_default_pcr_policy(self.dir, i),
            None => store::clear_default_pcr_policy(self.dir),
        }
    }
    fn setup(&mut self, config: MigrationConfig, indices: Option<&[u32]>) -> Result<()> {
        store::save_migration_setup(self.dir, &config, indices)
    }
    fn verify(&self, phrase: &str, deadline: Instant) -> Result<()> {
        execute(
            self.tx,
            ctap2::TpmCommand::VerifyMigrationPassphrase {
                passphrase: Zeroizing::new(phrase.to_owned()),
            },
            deadline,
        )
    }
    fn rotate(&mut self, old: Option<&str>, new: &str, deadline: Instant) -> Result<()> {
        execute(
            self.tx,
            ctap2::TpmCommand::SetMigrationPassphrase {
                old_passphrase: old.map(|s| Zeroizing::new(s.to_owned())),
                new_passphrase: Zeroizing::new(new.to_owned()),
            },
            deadline,
        )
    }
    fn stale(&mut self, c: &StoredCtap2Credential, deadline: Instant) -> Option<bool> {
        check_pcr_stale(self.tx, c.policy.as_ref()?, deadline)
    }
    fn update_policy(
        &mut self,
        id: Vec<u8>,
        indices: Option<Vec<u32>>,
        phrase: &str,
        deadline: Instant,
    ) -> Result<()> {
        execute(
            self.tx,
            ctap2::TpmCommand::PcrPolicyUpdate(ctap2::PcrPolicyUpdateCommand {
                credential_id: id,
                pcr_indices: indices,
                passphrase: Zeroizing::new(phrase.to_owned()),
            }),
            deadline,
        )
    }
}

pub(super) struct Nv<'a> {
    pub(super) state: &'a mut store::nv_namespace::Contents,
    pub(super) tpm: &'a mut tpm::Tpm,
    pub(super) now: &'a str,
}
impl Backend for Nv<'_> {
    fn credentials(&self) -> Result<Vec<StoredCtap2Credential>> {
        Ok(self.state.credentials.clone())
    }
    fn summaries(&self) -> Result<Vec<StoredCredentialSummary>> {
        self.state
            .credentials
            .iter()
            .map(|c| self.state.summary(c))
            .collect()
    }
    fn config(&self) -> Result<Option<MigrationConfig>> {
        Ok(self.state.migration.clone())
    }
    fn default_pcrs(&self) -> Result<Option<Vec<u32>>> {
        Ok(self.state.default_pcrs.clone())
    }
    fn set_default(&mut self, indices: Option<&[u32]>) -> Result<()> {
        self.state.default_pcrs = indices.map(<[_]>::to_vec);
        Ok(())
    }
    fn setup(&mut self, config: MigrationConfig, indices: Option<&[u32]>) -> Result<()> {
        self.state.migration = Some(config);
        self.set_default(indices)
    }
    fn verify(&self, phrase: &str, deadline: Instant) -> Result<()> {
        let config = self
            .state
            .migration
            .as_ref()
            .ok_or(ManagementError::SetupRequired)?;
        migration_crypto::verify_passphrase(config, phrase)
            .map_err(|_| ManagementError::Authentication)?;
        check_deadline(deadline)
    }
    fn rotate(&mut self, old: Option<&str>, new: &str, deadline: Instant) -> Result<()> {
        let config = self
            .state
            .migration
            .as_ref()
            .ok_or(ManagementError::SetupRequired)?;
        let changed = migration_crypto::change_passphrase(
            config,
            old.ok_or(ManagementError::Authentication)?,
            new,
        )
        .map_err(|_| ManagementError::Authentication)?;
        check_deadline(deadline)?;
        self.state.migration = Some(changed);
        Ok(())
    }
    fn stale(&mut self, c: &StoredCtap2Credential, deadline: Instant) -> Option<bool> {
        check_deadline(deadline).ok()?;
        let p = c.policy.as_ref()?;
        if p.selection == "none" || !StoredPcrPolicy::is_version_supported(p.policy_version) {
            return None;
        }
        let binding = tpm::PcrPolicyBinding {
            selection: p.selection.clone(),
            digest: p.digest.clone(),
            policy_ref: p.policy_ref.clone(),
            authority_name: p.authority_name.clone(),
            authority_signature: p.authority_signature.clone(),
        };
        self.tpm
            .authorized_pcr_stale(&binding, &c.migration_authority.as_ref()?.authority())
            .ok()
    }
    fn update_policy(
        &mut self,
        id: Vec<u8>,
        indices: Option<Vec<u32>>,
        phrase: &str,
        deadline: Instant,
    ) -> Result<()> {
        let config = self
            .state
            .migration
            .as_ref()
            .ok_or(ManagementError::SetupRequired)?;
        let c = self
            .state
            .credentials
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or(ManagementError::NotFound)?;
        let p = c.policy.as_ref().ok_or(ManagementError::Integrity)?;
        if !StoredPcrPolicy::is_version_supported(p.policy_version) {
            return Err(ManagementError::InvalidPolicy.into());
        }
        let policy_ref = p.policy_ref.as_deref().ok_or(ManagementError::Integrity)?;
        let name = p
            .authority_name
            .as_deref()
            .ok_or(ManagementError::Integrity)?;
        let slot = c
            .migration_authority
            .as_mut()
            .ok_or(ManagementError::Integrity)?;
        let count = slot
            .used_count
            .checked_add(1)
            .ok_or(ManagementError::Integrity)?;
        let authority = slot.unlock(&c.id, policy_ref, config, phrase)?;
        check_deadline(deadline)?;
        let new = if let Some(indices) = indices {
            self.tpm.set_pcr_indices(&indices)?;
            self.tpm
                .update_authorized_policy(&authority, name, policy_ref)?
        } else {
            self.tpm
                .create_authorized_baseline_policy(&authority, policy_ref)?
        };
        check_deadline(deadline)?;
        c.policy = Some(StoredPcrPolicy {
            selection: new.selection,
            digest: new.digest,
            policy_ref: new.policy_ref,
            authority_name: new.authority_name,
            authority_signature: new.authority_signature,
            policy_version: StoredPcrPolicy::current_version(),
        });
        slot.last_used = Some(self.now.to_owned());
        slot.used_count = count;
        Ok(())
    }
}
