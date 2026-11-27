use std::{
    collections::HashMap,
    fs,
    future::Future,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

use color_eyre::{
    Result,
    eyre::{WrapErr, eyre},
};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};

use p256::PublicKey;
use p256::elliptic_curve::sec1::ToSec1Point;

use crate::{
    management::ManagementError,
    migration_crypto::{self, MigrationConfig, MigrationEnvelope},
    tpm,
};

pub mod nv_namespace;
type HmacSha256 = Hmac<Sha256>;

pub const DEV_STORE_DIR: &str = ".tpm-passkey-store";
const CREDENTIALS_DATABASE_FILE: &str = "credentials.sqlite";
const HMAC_KEY_FILE: &str = "integrity.hmac-key";
static CREDENTIAL_MUTATION_LOCK: Mutex<()> = Mutex::new(());

/// Serialize configuration and registration without outliving a request's
/// deadline while another management operation owns the lock.
pub fn credential_mutation_guard_until(
    deadline: std::time::Instant,
) -> Result<MutexGuard<'static, ()>> {
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(ManagementError::Timeout.into());
        }
        match CREDENTIAL_MUTATION_LOCK.try_lock() {
            Ok(guard) if std::time::Instant::now() < deadline => return Ok(guard),
            Ok(_) => return Err(ManagementError::Timeout.into()),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(eyre!("credential mutation lock poisoned"));
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::sleep(remaining.min(std::time::Duration::from_millis(5)));
            }
        }
    }
}

/// The TPM owner thread must never block on this lock: management may hold it
/// while waiting for a command on that same thread.
pub fn try_credential_mutation_guard() -> Result<MutexGuard<'static, ()>> {
    CREDENTIAL_MUTATION_LOCK
        .try_lock()
        .map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => eyre!("credential mutation already in progress"),
            std::sync::TryLockError::Poisoned(_) => eyre!("credential mutation lock poisoned"),
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCredentialSummary {
    pub local_id: i64,
    pub id: Vec<u8>,
    pub rp_id: String,
    pub user_name: Option<String>,
    pub registered_at: String,
    pub last_used_at: Option<String>,
    pub policy_selection: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCtap2Credential {
    pub id: Vec<u8>,
    pub rp_id: String,
    pub discoverable: bool,
    /// None preserves legacy level-1 semantics and the historical MAC encoding.
    pub cred_protect: Option<u8>,
    pub user_handle: Vec<u8>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub key: StoredTpmKey,
    pub policy: Option<StoredPcrPolicy>,
    pub sealed: Option<tpm::SealedCredRandom>,
    pub migration_authority: Option<StoredMigrationAuthority>,
    pub sign_count: u32,
    pub integrity_mac: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPcrPolicy {
    pub selection: String,
    pub digest: Vec<u8>,
    pub policy_ref: Option<Vec<u8>>,
    pub authority_name: Option<Vec<u8>>,
    pub authority_signature: Option<Vec<u8>>,
    pub policy_version: u32,
}

impl StoredPcrPolicy {
    pub fn current_version() -> u32 {
        1
    }

    pub fn is_version_supported(version: u32) -> bool {
        let supported: &[u32] = &[1];
        supported.contains(&version)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMigrationAuthority {
    pub label: Option<String>,
    pub encrypted_auth: MigrationEnvelope,
    pub key: StoredTpmKey,
    pub last_used: Option<String>,
    pub used_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredTpmKey {
    pub private: Vec<u8>,
    pub public: Vec<u8>,
    pub public_key_x: Vec<u8>,
    pub public_key_y: Vec<u8>,
}

impl StoredMigrationAuthority {
    pub fn authority(&self) -> tpm::TpmCredential {
        tpm::TpmCredential {
            private: self.key.private.clone(),
            public: self.key.public.clone(),
            public_key_x: self.key.public_key_x.clone(),
            public_key_y: self.key.public_key_y.clone(),
            auth_value: None,
        }
    }

    pub fn unlock(
        &self,
        credential_id: &[u8],
        policy_ref: &[u8],
        config: &MigrationConfig,
        passphrase: &str,
    ) -> Result<tpm::TpmCredential> {
        let context =
            migration_crypto::authorization_context(credential_id, &self.key.public, policy_ref)
                .map_err(|error| eyre!("invalid migration authorization context: {error}"))?;
        let auth = migration_crypto::decrypt(config, passphrase, &self.encrypted_auth, &context)
            .map_err(|_| ManagementError::Authentication)?;
        let mut authority = self.authority();
        authority.auth_value = Some(auth);
        Ok(authority)
    }
}

fn sec1_encode_point(x: &[u8], y: &[u8]) -> String {
    let mut encoded = vec![0x04u8];
    encoded.extend_from_slice(x);
    encoded.extend_from_slice(y);
    PublicKey::from_sec1_bytes(&encoded)
        .expect("valid P-256 SEC.1 point")
        .to_string()
}

fn sec1_decode_point(data: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let pk: PublicKey = data
        .parse()
        .map_err(|e| eyre!("invalid PEM public key: {e}"))?;
    let point = pk.to_sec1_point(false);
    let x: &[u8] = point.x().ok_or_else(|| eyre!("SEC.1 point missing x"))?;
    let y: &[u8] = point.y().ok_or_else(|| eyre!("SEC.1 point missing y"))?;
    Ok((x.to_vec(), y.to_vec()))
}

#[derive(Serialize, Deserialize)]
struct TpmKeyBlob {
    private: Vec<u8>,
    public: Vec<u8>,
}

fn tpm_key_to_blob(key: &StoredTpmKey) -> Vec<u8> {
    let blob = TpmKeyBlob {
        private: key.private.clone(),
        public: key.public.clone(),
    };
    let mut buf = Vec::new();
    ciborium::into_writer(&blob, &mut buf).expect("serializing TPM key blob");
    buf
}

fn tpm_key_from_blob(data: &[u8], public_key: &str) -> Result<StoredTpmKey> {
    let blob: TpmKeyBlob = ciborium::from_reader(data).wrap_err("deserializing TPM key blob")?;
    let (public_key_x, public_key_y) =
        sec1_decode_point(public_key).wrap_err("decoding SEC.1 public key point")?;
    Ok(StoredTpmKey {
        private: blob.private,
        public: blob.public,
        public_key_x,
        public_key_y,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredClientPinState {
    pub pin_salt: Vec<u8>,
    pub pin_verifier: Vec<u8>,
    pub pin_code_point_length: Option<u8>,
    pub retries: u32,
    pub integrity_mac: Option<Vec<u8>>,
}

pub fn dev_store_dir() -> PathBuf {
    PathBuf::from(DEV_STORE_DIR)
}

pub fn credentials_database_path() -> PathBuf {
    credentials_database_path_in_dir(dev_store_dir())
}

pub fn load_ctap2_credentials() -> Result<Vec<StoredCtap2Credential>> {
    load_ctap2_credentials_from_dir(dev_store_dir())
}

pub fn load_ctap2_credentials_from_dir(
    dir: impl AsRef<Path>,
) -> Result<Vec<StoredCtap2Credential>> {
    load_credentials_with_highest_id(dir.as_ref()).map(|(credentials, _)| credentials)
}

pub(crate) fn load_credentials_with_highest_id(
    dir: &Path,
) -> Result<(Vec<StoredCtap2Credential>, i64)> {
    block_on_store(load_ctap2_credentials_async(dir))
}

pub fn load_credential_summaries_from_dir(
    dir: impl AsRef<Path>,
) -> Result<Vec<StoredCredentialSummary>> {
    block_on_store(load_credential_summaries_async(dir.as_ref()))
}

/// Known capacity rejection before writing (size limit or exhausted local
/// listing IDs), or SQLITE_FULL from a
/// credential write statement whose transaction has been rolled back.
#[derive(Debug)]
pub(crate) struct StorageFull;

impl std::fmt::Display for StorageFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("insufficient credential storage")
    }
}

impl std::error::Error for StorageFull {}

async fn classify_write_error(
    tx: sqlx::Transaction<'_, sqlx::Sqlite>,
    error: color_eyre::Report,
) -> color_eyre::Report {
    // SQLx exposes the numeric SQLITE_FULL result code as a decimal string.
    if let Some(sqlx::Error::Database(db)) = error.downcast_ref::<sqlx::Error>()
        && db.code().as_deref() == Some("13")
    {
        return match tx.rollback().await {
            Ok(()) => StorageFull.into(),
            Err(e) => color_eyre::Report::new(e).wrap_err("credential write rollback failed"),
        };
    }
    error
}

pub fn save_ctap2_credentials(credentials: &[StoredCtap2Credential]) -> Result<()> {
    save_ctap2_credentials_to_dir(dev_store_dir(), credentials)
}

pub fn save_ctap2_credentials_to_dir(
    dir: impl AsRef<Path>,
    credentials: &[StoredCtap2Credential],
) -> Result<()> {
    block_on_store(save_ctap2_credentials_async(dir.as_ref(), credentials))
}

pub fn update_ctap2_sign_count_in_dir(
    dir: impl AsRef<Path>,
    credential_id: &[u8],
    sign_count: u32,
) -> Result<()> {
    block_on_store(update_ctap2_sign_count_async(
        dir.as_ref(),
        credential_id,
        sign_count,
    ))
}

/// Commit a migration-authorized policy and its token usage together.
pub fn update_ctap2_policy_in_dir(
    dir: impl AsRef<Path>,
    credential_id: &[u8],
    policy: &StoredPcrPolicy,
) -> Result<(String, u64)> {
    block_on_store(update_ctap2_policy_async(
        dir.as_ref(),
        credential_id,
        policy,
    ))
}

pub fn load_client_pin_state_from_dir(
    dir: impl AsRef<Path>,
) -> Result<Option<StoredClientPinState>> {
    block_on_store(load_client_pin_state_async(dir.as_ref()))
}

pub fn transition_client_pin_state(
    dir: &Path,
    expected: Option<&StoredClientPinState>,
    next: &StoredClientPinState,
) -> Result<()> {
    block_on_store(async {
        let (mut tx, key) = if expected.is_some() {
            let pool = open_existing_database(dir)
                .await?
                .ok_or_else(|| eyre!("missing configured clientPIN database"))?;
            let tx = pool.begin_with("BEGIN IMMEDIATE").await?;
            (tx, read_hmac_key(dir)?)
        } else {
            begin_integrity_write(&open_database(dir).await?, dir).await?
        };

        match (expected, read_client_pin_row(&mut tx).await?) {
            (None, None) => (),
            (Some(prior), Some(row)) => {
                verify_client_pin_mac(&key, &row)?;
                if prior.pin_salt != row.pin_salt
                    || prior.pin_verifier != row.pin_verifier
                    || prior.pin_code_point_length != row.pin_code_point_length
                    || prior.retries != row.retries
                {
                    return Err(eyre!("configured clientPIN state changed"));
                }
            }
            _ => return Err(eyre!("unexpected clientPIN configuration")),
        }
        write_client_pin_row(&mut tx, &key, next).await?;
        tx.commit().await?;
        Ok(())
    })
}

#[cfg(test)]
fn save_client_pin_state_to_dir(dir: impl AsRef<Path>, state: &StoredClientPinState) -> Result<()> {
    let dir = dir.as_ref();
    block_on_store(async {
        let (mut tx, key) = begin_integrity_write(&open_database(dir).await?, dir).await?;
        write_client_pin_row(&mut tx, &key, state).await?;
        tx.commit().await?;
        Ok(())
    })
}

pub fn delete_client_pin_state_from_dir(dir: impl AsRef<Path>) -> Result<()> {
    block_on_store(delete_client_pin_state_async(dir.as_ref()))
}

/// Factory reset must not clear PIN protection before credential deletion commits,
/// nor depend on which credential rows the daemon successfully loaded into memory.
pub fn reset_authenticator_state_from_dir(dir: impl AsRef<Path>) -> Result<()> {
    block_on_store(async {
        let pool = open_database(dir.as_ref()).await?;
        let mut identifier = [0u8; 16];
        getrandom::fill(&mut identifier).wrap_err("generating CTAP reset device identifier")?;
        let mut transaction = pool.begin().await?;
        sqlx::query("INSERT INTO daemon_config (key, value) VALUES ('ctap_device_identifier', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP")
            .bind(identifier.as_slice())
            .execute(&mut *transaction)
            .await?;
        sqlx::query!("DELETE FROM credential_metadata")
            .execute(&mut *transaction)
            .await?;
        sqlx::query!("DELETE FROM client_pin_state")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(())
    })
}

pub fn credentials_database_path_in_dir(dir: impl AsRef<Path>) -> PathBuf {
    dir.as_ref().join(CREDENTIALS_DATABASE_FILE)
}

pub fn load_default_pcr_policy(dir: impl AsRef<Path>) -> Result<Option<Vec<u32>>> {
    block_on_store(load_default_pcr_policy_async(dir.as_ref()))
}

async fn load_default_pcr_policy_async(dir: &Path) -> Result<Option<Vec<u32>>> {
    let pool = open_database(dir).await?;
    let row = sqlx::query("SELECT value FROM daemon_config WHERE key = 'default_pcr_policy'")
        .fetch_optional(&pool)
        .await
        .wrap_err("loading default PCR policy from database")?;

    match row {
        Some(r) => {
            let blob: Vec<u8> = r.get("value");
            let indices: Vec<u32> = ciborium::from_reader(&blob[..])
                .wrap_err("deserializing default PCR policy from database")?;
            tpm::pcr_selection_for_indices(&indices)
                .wrap_err("invalid saved default PCR selection")?;
            Ok(Some(indices))
        }
        None => Ok(None),
    }
}

pub fn save_default_pcr_policy(dir: impl AsRef<Path>, indices: &[u32]) -> Result<()> {
    tpm::pcr_selection_for_indices(indices)?;
    block_on_store(save_default_pcr_policy_async(dir.as_ref(), indices))
}

async fn save_default_pcr_policy_async(dir: &Path, indices: &[u32]) -> Result<()> {
    let pool = open_database(dir).await?;
    let mut blob = Vec::new();
    ciborium::into_writer(indices, &mut blob).wrap_err("serializing default PCR policy")?;
    sqlx::query(
        "INSERT OR REPLACE INTO daemon_config (key, value, updated_at) VALUES ('default_pcr_policy', ?, datetime('now'))",
    )
    .bind(blob)
    .execute(&pool)
    .await
    .wrap_err("saving default PCR policy to database")?;
    Ok(())
}

/// Disabling binding removes only the default for future registrations.
pub fn clear_default_pcr_policy(dir: impl AsRef<Path>) -> Result<()> {
    block_on_store(async {
        let pool = open_database(dir.as_ref()).await?;
        sqlx::query!("DELETE FROM daemon_config WHERE key = 'default_pcr_policy'")
            .execute(&pool)
            .await?;
        Ok(())
    })
}

/// Persisted passphrase-encrypted migration key plus a same-host integrity MAC.
/// The MAC detects config-only edits while `integrity.hmac-key` remains trusted;
/// it does not defend against root or simultaneous database/key replacement.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthenticatedMigrationConfig {
    config: MigrationConfig,
    mac: Vec<u8>,
}

pub fn load_migration_config(dir: impl AsRef<Path>) -> Result<Option<MigrationConfig>> {
    block_on_store(async {
        let pool = open_database(dir.as_ref()).await?;
        let row = sqlx::query("SELECT value FROM daemon_config WHERE key = 'migration_encryption'")
            .fetch_optional(&pool)
            .await?;
        let Some(row) = row else { return Ok(None) };
        let bytes: Vec<u8> = row.try_get("value")?;
        if bytes.len() > 8192 {
            return Err(ManagementError::Integrity.into());
        }
        let stored: AuthenticatedMigrationConfig =
            ciborium::from_reader(bytes.as_slice()).map_err(|_| ManagementError::Integrity)?;
        let hmac_key = read_hmac_key(dir.as_ref()).map_err(|_| ManagementError::Integrity)?;
        let expected = migration_config_mac(&hmac_key, &stored.config)?;
        if !constant_time_equal(&expected, &stored.mac) {
            return Err(ManagementError::Integrity.into());
        }
        Ok(Some(stored.config))
    })
}

pub fn save_migration_config(dir: impl AsRef<Path>, config: &MigrationConfig) -> Result<()> {
    block_on_store(save_migration_setup_async(
        dir.as_ref(),
        config,
        None,
        false,
    ))
}

pub fn save_migration_setup(
    dir: impl AsRef<Path>,
    config: &MigrationConfig,
    pcr_indices: Option<&[u32]>,
) -> Result<()> {
    if let Some(indices) = pcr_indices {
        tpm::pcr_selection_for_indices(indices)?;
    }
    block_on_store(save_migration_setup_async(
        dir.as_ref(),
        config,
        pcr_indices,
        true,
    ))
}

async fn save_migration_setup_async(
    dir: &Path,
    config: &MigrationConfig,
    pcr_indices: Option<&[u32]>,
    update_default: bool,
) -> Result<()> {
    let pool = open_database(dir).await?;
    let (mut tx, hmac_key) = begin_integrity_write(&pool, dir).await?;
    let stored = AuthenticatedMigrationConfig {
        config: config.clone(),
        mac: migration_config_mac(&hmac_key, config)?,
    };
    let mut bytes = Vec::new();
    ciborium::into_writer(&stored, &mut bytes).wrap_err("encoding migration key configuration")?;
    if update_default {
        let exists: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM daemon_config WHERE key = 'migration_encryption'",
        )
        .fetch_one(&mut *tx)
        .await?;
        if exists != 0 {
            return Err(ManagementError::AlreadyConfigured.into());
        }
    }
    sqlx::query("INSERT INTO daemon_config (key, value) VALUES ('migration_encryption', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP")
        .bind(bytes)
        .execute(&mut *tx)
        .await?;
    if update_default {
        if let Some(indices) = pcr_indices {
            let mut blob = Vec::new();
            ciborium::into_writer(indices, &mut blob)?;
            sqlx::query("INSERT INTO daemon_config (key, value) VALUES ('default_pcr_policy', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP")
                .bind(blob)
                .execute(&mut *tx)
                .await?;
        } else {
            sqlx::query("DELETE FROM daemon_config WHERE key = 'default_pcr_policy'")
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

fn migration_config_mac(key: &[u8; 32], config: &MigrationConfig) -> Result<Vec<u8>> {
    let mut encoded = Vec::new();
    ciborium::into_writer(config, &mut encoded).wrap_err("encoding migration config for MAC")?;
    let mut mac = HmacSha256::new_from_slice(key).wrap_err("creating migration config MAC")?;
    mac.update(b"tpm-passkey/migration-config-integrity/v1\0");
    mac.update(&(encoded.len() as u64).to_be_bytes());
    mac.update(&encoded);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Rotate all encrypted authorization values and their unlock configuration
/// together. A missing slot or failed write rolls back the entire change.
async fn load_credential_summaries_async(dir: &Path) -> Result<Vec<StoredCredentialSummary>> {
    let Some(pool) = open_existing_database(dir).await? else {
        return Ok(Vec::new());
    };
    let database_path = credentials_database_path_in_dir(dir);
    let rows = sqlx::query!(
        "SELECT m.local_id, m.credential_id, m.rp_id, m.user_name, m.created_at, m.last_used_at, \
                p.policy_selection \
         FROM credential_metadata m \
         JOIN credential_keyslots p \
           ON p.credential_id = m.credential_id AND p.slot_kind = 'primary' \
         ORDER BY m.rp_id, m.credential_id",
    )
    .fetch_all(&pool)
    .await
    .wrap_err_with(|| {
        format!(
            "loading credential summaries from {}",
            database_path.display()
        )
    })?;

    Ok(rows
        .into_iter()
        .map(|row| StoredCredentialSummary {
            local_id: row.local_id,
            id: row.credential_id,
            rp_id: row.rp_id,
            user_name: row.user_name,
            registered_at: row.created_at,
            last_used_at: row.last_used_at,
            policy_selection: row.policy_selection,
        })
        .collect())
}

async fn load_ctap2_credentials_async(dir: &Path) -> Result<(Vec<StoredCtap2Credential>, i64)> {
    let Some(pool) = open_existing_database(dir).await? else {
        return Ok((Vec::new(), 0));
    };
    let database_path = credentials_database_path_in_dir(dir);
    // The assertion path reverses this oldest-first order (section 6.2.2).
    let rows = sqlx::QueryBuilder::new(CREDENTIAL_SELECT)
        .push(" ORDER BY m.local_id")
        .build()
        .fetch_all(&pool)
        .await
        .wrap_err_with(|| format!("loading credentials from {}", database_path.display()))?;
    let Some(last) = rows.last() else {
        return Ok((Vec::new(), 0));
    };
    let highest = last.try_get("local_id")?;
    let key = read_hmac_key(dir).map_err(|_| ManagementError::Integrity)?;
    let credentials = rows
        .into_iter()
        .map(|row| authenticated_credential(row, &key))
        .collect::<Result<_>>()?;
    Ok((credentials, highest))
}

const CREDENTIAL_SELECT: &str = "SELECT m.local_id, m.credential_id, m.rp_id, m.discoverable, m.user_handle, m.user_name, m.user_display_name, \
                m.sign_count, m.integrity_mac, m.cred_protect, h.format_version AS sealed_version, h.signing_key_name, \
                h.tpm_private AS sealed_private, h.tpm_public AS sealed_public, \
                 p.policy_selection, p.policy_digest, p.policy_ref, p.authority_name, p.authority_signature, p.policy_version, \
                p.tpm_key AS primary_tpm_key, p.public_key AS primary_public_key, \
                r.slot_label AS migration_label, \
                r.tpm_key AS migration_tpm_key, r.public_key AS migration_public_key, \
                 t.encrypted_auth, t.last_used AS token_last_used, t.used_count AS token_used_count \
         FROM credential_metadata m \
         LEFT JOIN credential_hmac_secret h ON h.credential_id = m.credential_id \
         LEFT JOIN credential_keyslots p \
           ON p.credential_id = m.credential_id AND p.slot_kind = 'primary' \
         LEFT JOIN credential_keyslots r \
           ON r.credential_id = m.credential_id AND r.slot_kind = 'migration' \
         LEFT JOIN credential_tokens t ON t.keyslot_id = r.keyslot_id";

fn authenticated_credential(
    row: sqlx::sqlite::SqliteRow,
    key: &[u8; 32],
) -> Result<StoredCtap2Credential> {
    let sign_count: i64 = row.try_get("sign_count")?;
    let policy_selection: Option<String> = row.try_get("policy_selection")?;
    let policy_digest: Option<Vec<u8>> = row.try_get("policy_digest")?;
    let policy_ref: Option<Vec<u8>> = row.try_get("policy_ref")?;
    let authority_name: Option<Vec<u8>> = row.try_get("authority_name")?;
    let authority_signature: Option<Vec<u8>> = row.try_get("authority_signature")?;
    let policy_version: u32 = row
        .try_get::<i64, _>("policy_version")?
        .try_into()
        .wrap_err("invalid policy_version")?;
    let migration_label: Option<String> = row.try_get("migration_label")?;
    let primary_tpm_key: Vec<u8> = row.try_get("primary_tpm_key")?;
    let primary_public_key: String = row.try_get("primary_public_key")?;
    let migration_tpm_key: Option<Vec<u8>> = row.try_get("migration_tpm_key")?;
    let migration_public_key: Option<String> = row.try_get("migration_public_key")?;
    let encrypted_auth: Option<Vec<u8>> = row.try_get("encrypted_auth")?;
    let integrity_mac: Option<Vec<u8>> = row.try_get("integrity_mac")?;

    let primary_key = tpm_key_from_blob(&primary_tpm_key, &primary_public_key)?;

    let migration_authority = match (
        migration_label,
        migration_tpm_key,
        migration_public_key,
        encrypted_auth,
    ) {
        (label, Some(tpm_key_data), Some(pub_key_data), Some(encrypted)) => {
            if encrypted.len() > 4096 {
                return Err(eyre!("migration envelope exceeds size limit"));
            }
            let encrypted_auth = ciborium::from_reader(encrypted.as_slice())
                .wrap_err("decoding encrypted migration authorization")?;
            let key = tpm_key_from_blob(&tpm_key_data, &pub_key_data)?;
            Some(StoredMigrationAuthority {
                label,
                encrypted_auth,
                key,
                last_used: row.try_get("token_last_used")?,
                used_count: u64::try_from(row.try_get::<i64, _>("token_used_count")?)
                    .wrap_err("invalid migration token use count")?,
            })
        }
        (None, None, None, None) => None,
        _ => return Err(eyre!("incomplete migration slot")),
    };

    let stored = StoredCtap2Credential {
        id: row.try_get("credential_id")?,
        rp_id: row.try_get("rp_id")?,
        discoverable: row.try_get::<i64, _>("discoverable")? != 0,
        cred_protect: row
            .try_get::<Option<i64>, _>("cred_protect")?
            .map(|value| match value {
                1..=3 => Ok(value as u8),
                _ => Err(ManagementError::Integrity),
            })
            .transpose()?,
        user_handle: row.try_get("user_handle")?,
        user_name: row.try_get("user_name")?,
        user_display_name: row.try_get("user_display_name")?,
        key: primary_key,
        policy: match (policy_selection, policy_digest) {
            (Some(selection), Some(digest)) => Some(StoredPcrPolicy {
                selection,
                digest,
                policy_ref,
                authority_name,
                authority_signature,
                policy_version,
            }),
            _ => None,
        },
        sealed: match row.try_get::<Option<i64>, _>("sealed_version")? {
            None => None,
            Some(1) => Some(tpm::SealedCredRandom {
                version: 1,
                signing_key_name: row.try_get("signing_key_name")?,
                private: row.try_get("sealed_private")?,
                public: row.try_get("sealed_public")?,
            }),
            _ => return Err(eyre!("unsupported sealed data format")),
        },
        migration_authority,
        sign_count: u32::try_from(sign_count)
            .wrap_err_with(|| format!("invalid sign_count {}", sign_count))?,
        integrity_mac,
    };

    let expected_mac = stored
        .integrity_mac
        .as_ref()
        .ok_or(ManagementError::Integrity)?;
    let computed = compute_credential_mac(key, &stored)?;
    if !constant_time_equal(&computed, expected_mac) {
        return Err(ManagementError::Integrity.into());
    }

    Ok(stored)
}

/// Authenticate just the target in the transaction that will modify it.
async fn management_target(
    dir: &Path,
    expected: &StoredCtap2Credential,
) -> Result<(
    sqlx::Transaction<'static, sqlx::Sqlite>,
    [u8; 32],
    StoredCtap2Credential,
)> {
    let pool = open_existing_database(dir)
        .await?
        .ok_or(ManagementError::Integrity)?;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let key = read_hmac_key(dir).map_err(|_| ManagementError::Integrity)?;
    let row = sqlx::QueryBuilder::new(CREDENTIAL_SELECT)
        .push(" WHERE m.credential_id = ")
        .push_bind(&expected.id)
        .build()
        .fetch_one(&mut *tx)
        .await?;
    let mut current = authenticated_credential(row, &key)?;
    // The CTAP cache omits the persistence MAC.
    current.integrity_mac = None;
    if !current.discoverable || &current != expected {
        return Err(ManagementError::Integrity.into());
    }
    Ok((tx, key, current))
}

pub(crate) fn delete_ctap2_credential_from_dir(
    dir: &Path,
    expected: &StoredCtap2Credential,
) -> Result<()> {
    block_on_store(async {
        let (mut tx, _, current) = management_target(dir, expected).await?;
        let result = sqlx::query!(
            "DELETE FROM credential_metadata WHERE credential_id = ?1",
            current.id
        )
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(ManagementError::Integrity.into());
        }
        Ok(tx.commit().await?)
    })
}

pub(crate) fn update_user_names(
    dir: &Path,
    expected: &StoredCtap2Credential,
    name: Option<&str>,
    display: Option<&str>,
) -> Result<()> {
    block_on_store(async {
        let (mut tx, key, mut current) = management_target(dir, expected).await?;
        current.user_name = name.map(str::to_owned);
        current.user_display_name = display.map(str::to_owned);
        let mac = compute_credential_mac(&key, &current)?;
        let result = sqlx::query("UPDATE credential_metadata SET user_name = ?, user_display_name = ?, integrity_mac = ? WHERE credential_id = ?")
            .bind(name).bind(display).bind(mac).bind(&current.id).execute(&mut *tx).await;
        match result {
            Ok(result) if result.rows_affected() == 1 => Ok(tx.commit().await?),
            Ok(_) => Err(ManagementError::Integrity.into()),
            Err(error) => Err(classify_write_error(tx, error.into()).await),
        }
    })
}

pub(crate) fn enroll_credential(
    dir: &Path,
    credential: &StoredCtap2Credential,
    expected: Option<&StoredCtap2Credential>,
) -> Result<()> {
    block_on_store(async {
        let pool = open_database(dir).await?;
        // Enrollment already requires authenticated migration settings.
        let key = read_hmac_key(dir).map_err(|_| ManagementError::Integrity)?;
        let mut tx = pool.begin().await?;
        let current = if credential.discoverable {
            let row = sqlx::QueryBuilder::new(CREDENTIAL_SELECT)
                .push(" WHERE m.discoverable != 0 AND m.rp_id = ")
                .push_bind(&credential.rp_id)
                .push(" AND m.user_handle = ")
                .push_bind(&credential.user_handle)
                .push(" ORDER BY m.local_id LIMIT 1")
                .build()
                .fetch_optional(&mut *tx)
                .await?;
            row.map(|row| authenticated_credential(row, &key))
                .transpose()?
        } else {
            None
        };
        let current = current.map(|mut c| {
            c.integrity_mac = None;
            c
        });
        if current.as_ref() != expected {
            return Err(ManagementError::Integrity.into());
        }

        // Allocate before removing the old slot, even if it was the newest.
        let highest: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(local_id), 0) FROM credential_metadata")
                .fetch_one(&mut *tx)
                .await?;
        let Some(local_id) = highest.checked_add(1) else {
            // Verify the row that bounds allocation in this transaction. A
            // corrupt credential or colliding CTAP ID is not a capacity error.
            let row = sqlx::QueryBuilder::new(CREDENTIAL_SELECT)
                .push(" WHERE m.local_id = ")
                .push_bind(highest)
                .build()
                .fetch_one(&mut *tx)
                .await?;
            authenticated_credential(row, &key)?;
            let collision: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM credential_metadata WHERE credential_id = ?)",
            )
            .bind(&credential.id)
            .fetch_one(&mut *tx)
            .await?;
            if collision {
                return Err(ManagementError::Integrity.into());
            }
            return Err(StorageFull.into());
        };
        // Plain INSERT rejects any existing credential ID, including the slot
        // to replace. Both changes are visible only on successful commit.
        if let Err(error) = insert_credential(&mut tx, credential, &key, None, None, local_id).await
        {
            return Err(classify_write_error(tx, error).await);
        }
        if let Some(old) = current {
            match sqlx::query!(
                "DELETE FROM credential_metadata WHERE credential_id = ?1",
                old.id
            )
            .execute(&mut *tx)
            .await
            {
                Ok(r) if r.rows_affected() == 1 => (),
                Ok(_) => return Err(ManagementError::Integrity.into()),
                Err(e) => return Err(classify_write_error(tx, e.into()).await),
            }
        }
        Ok(tx.commit().await?)
    })
}

async fn save_ctap2_credentials_async(
    dir: &Path,
    credentials: &[StoredCtap2Credential],
) -> Result<()> {
    let pool = open_database(dir).await?;
    let (mut tx, integrity_key) = begin_integrity_write(&pool, dir).await?;
    let existing_timestamps: HashMap<Vec<u8>, (String, Option<String>, i64)> = sqlx::query!(
        "SELECT credential_id, created_at, last_used_at, local_id FROM credential_metadata"
    )
    .fetch_all(&mut *tx)
    .await
    .wrap_err("loading existing credential timestamps")?
    .into_iter()
    .map(|row| {
        (
            row.credential_id,
            (row.created_at, row.last_used_at, row.local_id),
        )
    })
    .collect();

    if let Err(error) =
        replace_credential_rows(&mut tx, credentials, &integrity_key, existing_timestamps).await
    {
        return Err(classify_write_error(tx, error).await);
    }
    tx.commit()
        .await
        .wrap_err("committing credential store transaction")
}

async fn replace_credential_rows(
    tx: &mut sqlx::SqliteConnection,
    credentials: &[StoredCtap2Credential],
    integrity_key: &[u8; 32],
    existing_timestamps: HashMap<Vec<u8>, (String, Option<String>, i64)>,
) -> Result<()> {
    sqlx::query!("DELETE FROM credential_metadata")
        .execute(&mut *tx)
        .await
        .wrap_err("clearing credential rows")?;

    let mut next_local_id = existing_timestamps
        .values()
        .map(|(_, _, local_id)| *local_id)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    for credential in credentials {
        let (registered_at, last_used_at, local_id) = existing_timestamps
            .get(&credential.id)
            .map(|(registered_at, last_used_at, local_id)| {
                (
                    Some(registered_at.as_str()),
                    last_used_at.as_deref(),
                    *local_id,
                )
            })
            .unwrap_or_else(|| {
                let id = next_local_id;
                next_local_id = next_local_id.saturating_add(1);
                (None, None, id)
            });
        insert_credential(
            tx,
            credential,
            integrity_key,
            registered_at,
            last_used_at,
            local_id,
        )
        .await?;
    }
    Ok(())
}

async fn insert_credential(
    tx: &mut sqlx::SqliteConnection,
    credential: &StoredCtap2Credential,
    integrity_key: &[u8; 32],
    registered_at: Option<&str>,
    last_used_at: Option<&str>,
    local_id: i64,
) -> Result<()> {
    let key = Some(compute_credential_mac(integrity_key, credential)?);
    sqlx::query(
            "INSERT INTO credential_metadata \
             (credential_id, rp_id, discoverable, cred_protect, user_handle, user_name, user_display_name, sign_count, integrity_mac, created_at, last_used_at, local_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, COALESCE(?10, CURRENT_TIMESTAMP), ?11, ?12)",
        )
        .bind(&credential.id)
        .bind(&credential.rp_id)
        .bind(i64::from(credential.discoverable))
        .bind(credential.cred_protect.map(i64::from))
        .bind(&credential.user_handle)
        .bind(credential.user_name.as_deref())
        .bind(credential.user_display_name.as_deref())
        .bind(i64::from(credential.sign_count))
        .bind(key.as_deref())
        .bind(registered_at)
        .bind(last_used_at)
        .bind(local_id)
        .execute(&mut *tx)
        .await
        .wrap_err_with(|| format!("saving credential metadata for rp_id={}", credential.rp_id))?;

    let primary_tpm_key_blob = tpm_key_to_blob(&credential.key);
    let primary_public_key_blob =
        sec1_encode_point(&credential.key.public_key_x, &credential.key.public_key_y);
    sqlx::query(
            "INSERT INTO credential_keyslots \
             (credential_id, slot_kind, slot_label, policy_selection, policy_digest, policy_ref, authority_name, authority_signature, policy_version, tpm_key, public_key) \
             VALUES (?1, 'primary', NULL, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8)",
        )
        .bind(&credential.id)
        .bind(credential.policy.as_ref().map(|policy| policy.selection.as_str()))
        .bind(credential.policy.as_ref().map(|policy| policy.digest.as_slice()))
        .bind(credential.policy.as_ref().and_then(|policy| policy.policy_ref.as_deref()))
        .bind(credential.policy.as_ref().and_then(|policy| policy.authority_name.as_deref()))
        .bind(credential.policy.as_ref().and_then(|policy| policy.authority_signature.as_deref()))
        .bind(primary_tpm_key_blob)
        .bind(primary_public_key_blob)
        .execute(&mut *tx)
        .await
        .wrap_err_with(|| format!("saving primary keyslot for rp_id={}", credential.rp_id))?;

    if let Some(sealed) = &credential.sealed {
        sqlx::query("INSERT INTO credential_hmac_secret (credential_id, tpm_private, tpm_public, signing_key_name, format_version) VALUES (?, ?, ?, ?, ?)")
                .bind(&credential.id).bind(&sealed.private).bind(&sealed.public).bind(&sealed.signing_key_name).bind(i64::from(sealed.version))
                .execute(&mut *tx).await.wrap_err("saving sealed credential material")?;
    }

    if let Some(migration_authority) = &credential.migration_authority {
        let migration_tpm_key_blob = tpm_key_to_blob(&migration_authority.key);
        let migration_public_key_blob = sec1_encode_point(
            &migration_authority.key.public_key_x,
            &migration_authority.key.public_key_y,
        );
        let migration_keyslot_id = sqlx::query(
                "INSERT INTO credential_keyslots \
                 (credential_id, slot_kind, slot_label, policy_selection, policy_digest, tpm_key, public_key) \
                 VALUES (?1, 'migration', ?2, NULL, NULL, ?3, ?4)",
            )
            .bind(&credential.id)
            .bind(migration_authority.label.as_deref())
            .bind(migration_tpm_key_blob)
            .bind(migration_public_key_blob)
            .execute(&mut *tx)
            .await
            .wrap_err_with(|| format!("saving migration keyslot for rp_id={}", credential.rp_id))?
            .last_insert_rowid();

        let mut encrypted_auth = Vec::new();
        ciborium::into_writer(&migration_authority.encrypted_auth, &mut encrypted_auth)
            .wrap_err("encoding encrypted migration authorization")?;
        sqlx::query!(
            "INSERT INTO credential_tokens \
                 (keyslot_id, token_type, label, encrypted_auth, last_used, used_count) \
                 VALUES (?1, 'passphrase', ?2, ?3, ?4, ?5)",
            migration_keyslot_id,
            migration_authority.label,
            encrypted_auth,
            migration_authority.last_used,
            i64::try_from(migration_authority.used_count)
                .wrap_err("migration token count exceeds SQLite range")?,
        )
        .execute(&mut *tx)
        .await
        .wrap_err_with(|| format!("saving migration token for rp_id={}", credential.rp_id))?;
    }

    Ok(())
}

async fn update_ctap2_sign_count_async(
    dir: &Path,
    credential_id: &[u8],
    sign_count: u32,
) -> Result<()> {
    let pool = open_database(dir).await?;
    let result = sqlx::query!(
        "UPDATE credential_metadata \
         SET sign_count = ?1, updated_at = CURRENT_TIMESTAMP, last_used_at = CURRENT_TIMESTAMP \
         WHERE credential_id = ?2 AND sign_count + 1 = ?1 AND ?1 > 0",
        i64::from(sign_count),
        credential_id,
    )
    .execute(&pool)
    .await
    .wrap_err("updating CTAP2 credential sign_count")?;

    if result.rows_affected() != 1 {
        return Err(eyre!(
            "updated {} rows while updating sign_count for credential ID length {}; expected 1",
            result.rows_affected(),
            credential_id.len()
        ));
    }

    Ok(())
}

async fn update_ctap2_policy_async(
    dir: &Path,
    credential_id: &[u8],
    policy: &StoredPcrPolicy,
) -> Result<(String, u64)> {
    let pool = open_database(dir).await?;
    let mut tx = pool.begin().await?;
    let result = sqlx::query!(
        "UPDATE credential_keyslots \
         SET policy_selection = ?1, policy_digest = ?2, policy_ref = ?3, \
             authority_name = ?4, authority_signature = ?5, updated_at = CURRENT_TIMESTAMP \
         WHERE credential_id = ?6 AND slot_kind = 'primary'",
        policy.selection,
        policy.digest,
        policy.policy_ref,
        policy.authority_name,
        policy.authority_signature,
        credential_id,
    )
    .execute(&mut *tx)
    .await
    .wrap_err("updating CTAP2 credential PCR policy")?;
    if result.rows_affected() != 1 {
        return Err(eyre!(
            "primary credential slot not found during policy update"
        ));
    }
    let usage = sqlx::query!(
        "UPDATE credential_tokens \
         SET last_used = CURRENT_TIMESTAMP, used_count = used_count + 1, updated_at = CURRENT_TIMESTAMP \
         WHERE keyslot_id = (SELECT keyslot_id FROM credential_keyslots \
                            WHERE credential_id = ?1 AND slot_kind = 'migration') \
           AND token_type = 'passphrase' AND used_count < 9223372036854775807 \
         RETURNING last_used, used_count",
        credential_id,
    ).fetch_optional(&mut *tx).await?
        .ok_or_else(|| eyre!("migration token missing or use count exhausted"))?;
    let last_used = usage
        .last_used
        .ok_or_else(|| eyre!("missing migration use timestamp"))?;
    let used_count = u64::try_from(usage.used_count).wrap_err("invalid migration use count")?;
    tx.commit().await?;
    Ok((last_used, used_count))
}

async fn load_client_pin_state_async(dir: &Path) -> Result<Option<StoredClientPinState>> {
    let Some(pool) = open_existing_database(dir).await? else {
        return Ok(None);
    };
    let state = read_client_pin_row(&mut *pool.acquire().await?).await?;
    if let Some(state) = &state {
        verify_client_pin_mac(&read_hmac_key(dir)?, state)?;
    }
    Ok(state)
}

async fn read_client_pin_row(
    conn: &mut sqlx::SqliteConnection,
) -> Result<Option<StoredClientPinState>> {
    let Some(row) = sqlx::query(
        "SELECT pin_salt, pin_verifier, retries, integrity_mac, pin_code_point_length \
         FROM client_pin_state WHERE state_id = 1",
    )
    .fetch_optional(conn)
    .await
    .wrap_err("loading clientPIN state")?
    else {
        return Ok(None);
    };

    let retries: i64 = row.try_get("retries")?;
    let state = StoredClientPinState {
        pin_salt: row.try_get("pin_salt")?,
        pin_verifier: row.try_get("pin_verifier")?,
        pin_code_point_length: row
            .try_get::<Option<i64>, _>("pin_code_point_length")?
            .map(u8::try_from)
            .transpose()?,
        retries: u32::try_from(retries).wrap_err("invalid clientPIN retry count")?,
        integrity_mac: row.try_get("integrity_mac")?,
    };

    if state.pin_salt.len() != 32 || state.pin_verifier.len() != 32 || state.retries > 8 {
        return Err(eyre!("invalid stored clientPIN state"));
    }
    Ok(Some(state))
}

fn verify_client_pin_mac(key: &[u8; 32], state: &StoredClientPinState) -> Result<()> {
    let expected_mac = state
        .integrity_mac
        .as_ref()
        .ok_or_else(|| eyre!("clientPIN state is missing its integrity MAC"))?;
    let computed = compute_client_pin_mac(key, state)?;
    if !constant_time_equal(&computed, expected_mac) {
        return Err(eyre!("clientPIN state integrity check failed"));
    }

    Ok(())
}

async fn write_client_pin_row(
    conn: &mut sqlx::SqliteConnection,
    key: &[u8; 32],
    state: &StoredClientPinState,
) -> Result<()> {
    if state.pin_salt.len() != 32 || state.pin_verifier.len() != 32 || state.retries > 8 {
        return Err(eyre!("invalid clientPIN state"));
    }

    let integrity_mac = compute_client_pin_mac(key, state)?;
    sqlx::query(
        "INSERT INTO client_pin_state \
         (state_id, pin_salt, pin_verifier, retries, integrity_mac, pin_code_point_length, updated_at) \
         VALUES (1, ?1, ?2, ?3, ?4, ?5, CURRENT_TIMESTAMP)\
          ON CONFLICT(state_id) DO UPDATE SET \
            pin_salt = excluded.pin_salt, \
            pin_verifier = excluded.pin_verifier, \
            pin_code_point_length = excluded.pin_code_point_length, \
            retries = excluded.retries, \
            integrity_mac = excluded.integrity_mac, \
           updated_at = CURRENT_TIMESTAMP",
    )
    .bind(&state.pin_salt)
    .bind(&state.pin_verifier)
    .bind(i64::from(state.retries))
    .bind(integrity_mac)
    .bind(state.pin_code_point_length.map(i64::from))
    .execute(conn)
    .await
    .wrap_err("saving clientPIN state")?;
    Ok(())
}

async fn delete_client_pin_state_async(dir: &Path) -> Result<()> {
    let pool = open_database(dir).await?;
    sqlx::query("DELETE FROM client_pin_state WHERE state_id = 1")
        .execute(&pool)
        .await
        .wrap_err("deleting clientPIN state")?;
    Ok(())
}

fn database_present(dir: &Path) -> Result<bool> {
    nv_namespace::reject_marked_directory(dir)?;
    let path = credentials_database_path_in_dir(dir);
    // Inspect the entry itself: a dangling database symlink is not a fresh store.
    match fs::symlink_metadata(&path) {
        Ok(entry) => {
            let file = if entry.is_symlink() {
                fs::metadata(&path).wrap_err_with(|| format!("inspecting {}", path.display()))?
            } else {
                entry
            };
            if !file.is_file() {
                return Err(eyre!("credential store is not a file: {}", path.display()));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).wrap_err_with(|| format!("inspecting {}", path.display())),
    }
}

async fn open_existing_database(dir: &Path) -> Result<Option<SqlitePool>> {
    if !database_present(dir)? {
        return Ok(None);
    }
    connect_database(dir, false).await.map(Some)
}

async fn open_database(dir: &Path) -> Result<SqlitePool> {
    let create = !database_present(dir)?;
    if create {
        fs::create_dir_all(dir).wrap_err_with(|| format!("creating {}", dir.display()))?;
    }
    connect_database(dir, create).await
}

async fn connect_database(dir: &Path, create: bool) -> Result<SqlitePool> {
    // SQLite itself recognizes a leading "file:" as a URI. Prefix relative
    // paths, and pass the filename directly (SQLx requires valid UTF-8).
    let database_path = Path::new(".").join(credentials_database_path_in_dir(dir));
    let options = SqliteConnectOptions::new()
        .filename(&database_path)
        .create_if_missing(create)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .wrap_err_with(|| {
            format!(
                "opening SQLite credential store {}",
                database_path.display()
            )
        })?;

    // Never migrate or interpret an NV-only database as a legacy store.
    nv_namespace::reject_nv_database(&pool).await?;
    // This introspects migration metadata, which does not exist in a fresh DB.
    let has_history: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations')",
    )
    .fetch_one(&pool)
    .await?;
    if !create && !has_history {
        return Err(eyre!(
            "existing SQLite credential store has no migration history"
        ));
    }
    if has_history {
        let upgraded: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM _sqlx_migrations WHERE version = 20261029090000 AND success = 1)",
        )
        .fetch_one(&pool)
        .await?;
        if !upgraded {
            log::warn!(
                "applying destructive migration-key upgrade: existing credentials and migration/default-policy configuration will be deleted; client PIN state is preserved. Run tpm-passkey setup and re-register passkeys with sites afterward"
            );
        }
    }
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .wrap_err_with(|| format!("running migrations for {}", database_path.display()))?;

    Ok(pool)
}

fn read_hmac_key(dir: &Path) -> Result<[u8; 32]> {
    let path = dir.join(HMAC_KEY_FILE);
    let metadata = fs::metadata(&path).wrap_err("inspecting integrity key")?;
    if !metadata.is_file() || metadata.len() != 32 {
        return Err(eyre!("invalid integrity key file"));
    }
    let raw =
        fs::read(&path).wrap_err_with(|| format!("reading HMAC key from {}", path.display()))?;
    let length = raw.len();
    raw.try_into().map_err(|_| {
        eyre!(
            "HMAC key file {} has wrong length (expected 32, got {})",
            path.display(),
            length
        )
    })
}

// Reserve SQLite's writer slot before inspecting either the file or the rows.
// Keep it through the caller's update, without taking the TPM/management lock.
async fn begin_integrity_write(
    pool: &SqlitePool,
    dir: &Path,
) -> Result<(sqlx::Transaction<'static, sqlx::Sqlite>, [u8; 32])> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let path = dir.join(HMAC_KEY_FILE);
    match fs::symlink_metadata(&path) {
        Ok(_) => return Ok((tx, read_hmac_key(dir)?)),
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e).wrap_err("inspecting integrity key path"),
    }

    let protected: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM client_pin_state) OR \
         EXISTS(SELECT 1 FROM credential_metadata) OR \
         EXISTS(SELECT 1 FROM daemon_config WHERE key = 'migration_encryption')",
    )
    .fetch_one(&mut *tx)
    .await?;
    if protected {
        return Err(eyre!("missing integrity key for established store"));
    }

    let mut key = [0; 32];
    getrandom::fill(&mut key).wrap_err("generating integrity key")?;
    let mut staged = tempfile::NamedTempFile::new_in(dir)?;
    staged.write_all(&key)?;
    staged.as_file().sync_all()?;
    staged
        .persist_noclobber(path)
        .wrap_err("publishing integrity key")?;
    fs::File::open(dir)?.sync_all()?;
    Ok((tx, key))
}

fn compute_credential_mac(key: &[u8; 32], credential: &StoredCtap2Credential) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).wrap_err("creating HMAC-SHA256")?;

    mac.update(&(credential.id.len() as u64).to_be_bytes());
    mac.update(&credential.id);
    mac.update(&(credential.rp_id.len() as u64).to_be_bytes());
    mac.update(credential.rp_id.as_bytes());
    mac.update(&[u8::from(credential.discoverable)]);
    if let Some(level) = credential.cred_protect {
        if !(1..=3).contains(&level) {
            return Err(ManagementError::Integrity.into());
        }
        mac.update(b"tpm-passkey:credProtect:v1\0");
        mac.update(&[level]);
    }
    mac.update(&(credential.user_handle.len() as u64).to_be_bytes());
    mac.update(&credential.user_handle);

    let user_name = credential.user_name.as_deref().unwrap_or("");
    mac.update(&(user_name.len() as u64).to_be_bytes());
    mac.update(user_name.as_bytes());

    let display_name = credential.user_display_name.as_deref().unwrap_or("");
    mac.update(&(display_name.len() as u64).to_be_bytes());
    mac.update(display_name.as_bytes());

    // Legacy records retain their MAC. Presence and the entire companion record
    // are authenticated, so deleting/replacing a companion is not a downgrade.
    if let Some(sealed) = &credential.sealed {
        mac.update(b"tpm-passkey/hmac-secret");
        mac.update(&sealed.version.to_be_bytes());
        for blob in [&sealed.signing_key_name, &sealed.private, &sealed.public] {
            mac.update(&(blob.len() as u64).to_be_bytes());
            mac.update(blob);
        }
    }

    Ok(mac.finalize().into_bytes().to_vec())
}

fn compute_client_pin_mac(key: &[u8; 32], state: &StoredClientPinState) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).wrap_err("creating HMAC-SHA256")?;
    mac.update(&(state.pin_salt.len() as u64).to_be_bytes());
    mac.update(&state.pin_salt);
    mac.update(&(state.pin_verifier.len() as u64).to_be_bytes());
    mac.update(&state.pin_verifier);
    mac.update(&state.retries.to_be_bytes());
    // NULL retains exactly the historical transcript (no guessed/backfilled length).
    if let Some(length) = state.pin_code_point_length {
        if !(4..=63).contains(&length) {
            return Err(eyre!("invalid clientPIN code point length"));
        }
        mac.update(b"PINCodePointLength v1");
        mac.update(&[length]);
    }
    Ok(mac.finalize().into_bytes().to_vec())
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |difference, (left, right)| difference | (left ^ right))
            == 0
}

fn block_on_store<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .wrap_err("creating SQLite store runtime")?
        .block_on(future)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env, fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn point_1() -> (Vec<u8>, Vec<u8>) {
        let sk = p256::SecretKey::from_slice(&[1u8; 32]).expect("valid secret key");
        let pk = sk.public_key();
        let point = pk.to_sec1_point(false);
        (point.x().unwrap().to_vec(), point.y().unwrap().to_vec())
    }

    fn point_2() -> (Vec<u8>, Vec<u8>) {
        let sk = p256::SecretKey::from_slice(&[2u8; 32]).expect("valid secret key");
        let pk = sk.public_key();
        let point = pk.to_sec1_point(false);
        (point.x().unwrap().to_vec(), point.y().unwrap().to_vec())
    }

    fn point_3() -> (Vec<u8>, Vec<u8>) {
        let sk = p256::SecretKey::from_slice(&[3u8; 32]).expect("valid secret key");
        let pk = sk.public_key();
        let point = pk.to_sec1_point(false);
        (point.x().unwrap().to_vec(), point.y().unwrap().to_vec())
    }

    fn point_4() -> (Vec<u8>, Vec<u8>) {
        let sk = p256::SecretKey::from_slice(&[4u8; 32]).expect("valid secret key");
        let pk = sk.public_key();
        let point = pk.to_sec1_point(false);
        (point.x().unwrap().to_vec(), point.y().unwrap().to_vec())
    }

    fn point_5() -> (Vec<u8>, Vec<u8>) {
        let sk = p256::SecretKey::from_slice(&[5u8; 32]).expect("valid secret key");
        let pk = sk.public_key();
        let point = pk.to_sec1_point(false);
        (point.x().unwrap().to_vec(), point.y().unwrap().to_vec())
    }

    #[test]
    fn pcr_defaults_are_absent_or_explicit_and_invalid_saves_do_not_disable_them() {
        let dir = test_store_dir("optional-pcr-default");
        assert_eq!(load_default_pcr_policy(&dir).unwrap(), None);
        save_default_pcr_policy(&dir, &[1, 7]).unwrap();
        assert_eq!(load_default_pcr_policy(&dir).unwrap(), Some(vec![1, 7]));
        assert!(save_default_pcr_policy(&dir, &[]).is_err());
        assert!(save_default_pcr_policy(&dir, &[24]).is_err());
        assert_eq!(load_default_pcr_policy(&dir).unwrap(), Some(vec![1, 7]));
        clear_default_pcr_policy(&dir).unwrap();
        assert_eq!(load_default_pcr_policy(&dir).unwrap(), None);
        fs::remove_dir_all(dir).unwrap();
    }

    fn test_pin_state() -> StoredClientPinState {
        StoredClientPinState {
            pin_salt: vec![1; 32],
            pin_verifier: vec![2; 32],
            pin_code_point_length: Some(4),
            retries: 8,
            integrity_mac: None,
        }
    }

    #[test]
    fn configured_pin_transition_requires_the_authenticated_expected_row() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let pin = test_pin_state();
        transition_client_pin_state(dir, None, &pin).unwrap();
        let saved = load_client_pin_state_from_dir(dir).unwrap();
        let mut next = pin.clone();
        next.retries -= 1;
        for field in 0..4 {
            let mut stale = pin.clone();
            match field {
                0 => stale.pin_salt[0] ^= 1,
                1 => stale.pin_verifier[0] ^= 1,
                2 => stale.pin_code_point_length = None,
                _ => stale.retries -= 1,
            }
            assert!(transition_client_pin_state(dir, Some(&stale), &next).is_err());
            assert_eq!(load_client_pin_state_from_dir(dir).unwrap(), saved);
        }

        // An unreadable MAC must not be replaced, even when all fields match.
        let key = dir.join(HMAC_KEY_FILE);
        let original = fs::read(&key).unwrap();
        fs::write(&key, [0; 32]).unwrap();
        assert!(transition_client_pin_state(dir, Some(&pin), &next).is_err());
        fs::write(&key, original).unwrap();
        assert_eq!(load_client_pin_state_from_dir(dir).unwrap(), saved);

        delete_client_pin_state_from_dir(dir).unwrap();
        assert!(transition_client_pin_state(dir, Some(&pin), &next).is_err());
        fs::remove_file(&key).unwrap();
        assert!(transition_client_pin_state(dir, Some(&pin), &next).is_err());
        assert!(!key.exists());
        assert_eq!(load_client_pin_state_from_dir(dir).unwrap(), None);
    }

    #[test]
    fn first_pin_and_migration_setup_share_a_private_key() {
        use std::os::unix::fs::PermissionsExt;

        let pin = test_pin_state();
        let config = migration_crypto::create_configuration("store test phrase").unwrap();
        for order in 0..3 {
            let store = tempfile::tempdir().unwrap();
            let dir = store.path();
            let save_pin = || save_client_pin_state_to_dir(dir, &pin).unwrap();
            let setup = || save_migration_setup(dir, &config, None).unwrap();
            match order {
                0 => {
                    save_pin();
                    setup();
                }
                1 => {
                    setup();
                    save_pin();
                }
                _ => {
                    // Empty, migrated schema; start two independent store connections.
                    save_default_pcr_policy(dir, &[7]).unwrap();
                    let barrier = std::sync::Barrier::new(2);
                    std::thread::scope(|s| {
                        s.spawn(|| {
                            barrier.wait();
                            save_pin();
                        });
                        barrier.wait();
                        setup();
                    });
                }
            }
            let path = dir.join(HMAC_KEY_FILE);
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
            let original_pin = load_client_pin_state_from_dir(dir).unwrap().unwrap();
            assert_eq!(original_pin.retries, pin.retries);
            assert!(load_migration_config(dir).unwrap().as_ref() == Some(&config));

            // Move aside the trusted key; failed writes must leave both MACs valid.
            let backup = dir.join("saved-key");
            fs::rename(&path, &backup).unwrap();
            let updated = StoredClientPinState {
                retries: 7,
                ..pin.clone()
            };
            assert!(save_client_pin_state_to_dir(dir, &updated).is_err());
            assert!(save_migration_config(dir, &config).is_err());
            assert!(save_ctap2_credentials_to_dir(dir, &[]).is_err());
            assert!(!path.try_exists().unwrap());
            fs::rename(&backup, &path).unwrap();
            assert!(load_client_pin_state_from_dir(dir).unwrap().unwrap() == original_pin);
            assert!(load_migration_config(dir).unwrap().as_ref() == Some(&config));

            // Migration configuration remains protected even without a PIN row.
            reset_authenticator_state_from_dir(dir).unwrap();
            fs::rename(&path, &backup).unwrap();
            assert!(save_client_pin_state_to_dir(dir, &pin).is_err());
            assert!(!path.try_exists().unwrap());
            fs::rename(&backup, &path).unwrap();
            assert!(load_migration_config(dir).unwrap().as_ref() == Some(&config));
            assert!(load_client_pin_state_from_dir(dir).unwrap().is_none());
        }
    }

    #[test]
    fn setup_reuses_key_after_rollback_but_never_replaces_invalid_entries() {
        let store = tempfile::tempdir().unwrap();
        let dir = store.path();
        let path = dir.join(HMAC_KEY_FILE);
        let target = dir.join("absent");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let pin = test_pin_state();
        assert!(save_client_pin_state_to_dir(dir, &pin).is_err());
        assert!(path.is_symlink() && !target.try_exists().unwrap());
        fs::remove_file(&path).unwrap();
        fs::write(&path, [0; 31]).unwrap();
        assert!(save_client_pin_state_to_dir(dir, &pin).is_err());
        assert_eq!(fs::metadata(&path).unwrap().len(), 31);
        fs::remove_file(&path).unwrap();

        let key = block_on_store(async {
            let pool = open_database(dir).await?;
            let (tx, key) = begin_integrity_write(&pool, dir).await?;
            tx.rollback().await?;
            Ok(key)
        })
        .unwrap();
        save_client_pin_state_to_dir(dir, &pin).unwrap();
        assert!(read_hmac_key(dir).unwrap() == key);
        assert!(load_client_pin_state_from_dir(dir).unwrap().is_some());
    }

    #[test]
    fn pin_loading_rejects_malformed_or_unauthenticated_state_without_creating_keys() {
        let dir = test_store_dir("pin-load-integrity");
        let valid = StoredClientPinState {
            pin_salt: vec![0x11; 32],
            pin_verifier: vec![0x22; 32],
            pin_code_point_length: None,
            retries: 8,
            integrity_mac: None,
        };
        for fault in 0..4 {
            save_client_pin_state_to_dir(&dir, &valid).unwrap();
            let mut state = load_client_pin_state_from_dir(&dir).unwrap().unwrap();
            match fault {
                0 => state.integrity_mac = None,
                1 => state.integrity_mac = Some(vec![0; 32]),
                _ => {
                    if fault == 2 {
                        state.pin_salt.pop();
                    } else {
                        state.pin_verifier.pop();
                    }
                    // Even correctly authenticated malformed fields are rejected.
                    state.integrity_mac = Some(
                        compute_client_pin_mac(&read_hmac_key(&dir).unwrap(), &state).unwrap(),
                    );
                }
            }
            block_on_store(async {
                let pool = open_database(&dir).await?;
                let salt = &state.pin_salt;
                let verifier = &state.pin_verifier;
                let mac = state.integrity_mac.as_deref();
                sqlx::query!("UPDATE client_pin_state SET pin_salt = ?1, pin_verifier = ?2, integrity_mac = ?3 WHERE state_id = 1", salt, verifier, mac)
                    .execute(&pool).await?;
                Ok(())
            }).unwrap();
            assert!(load_client_pin_state_from_dir(&dir).is_err());
        }
        // Neither adding a guessed length to a historical row nor changing or
        // removing a known length may authenticate under the original MAC.
        for (saved, tampered) in [(None, Some(4)), (Some(4), Some(5)), (Some(4), None)] {
            let mut state = valid.clone();
            state.pin_code_point_length = saved;
            save_client_pin_state_to_dir(&dir, &state).unwrap();
            block_on_store(async {
                let pool = open_database(&dir).await?;
                sqlx::query(
                    "UPDATE client_pin_state SET pin_code_point_length = ? WHERE state_id = 1",
                )
                .bind(tampered)
                .execute(&pool)
                .await?;
                Ok(())
            })
            .unwrap();
            assert!(load_client_pin_state_from_dir(&dir).is_err());
        }
        save_client_pin_state_to_dir(&dir, &valid).unwrap();
        fs::remove_file(dir.join(HMAC_KEY_FILE)).unwrap();
        assert!(load_client_pin_state_from_dir(&dir).is_err());
        assert!(save_client_pin_state_to_dir(&dir, &valid).is_err());
        assert!(
            !dir.join(HMAC_KEY_FILE).exists(),
            "reads must not generate replacement keys"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn protected_policy_round_trips_and_tampering_is_rejected() {
        let dir = test_store_dir("cred-protect");
        let mut row = test_credential(vec![1], "example.test", 0);
        // Pre-extension MAC encoding, independently calculated from its length-prefixed fields.
        assert_eq!(
            hex::encode(compute_credential_mac(&[0; 32], &row).unwrap()),
            "01f887a035d41969b8dd94b51d941e95844a5f01f70faabb50c548e3ca13cf61"
        );
        for (original, changed) in [
            (None, Some(3)),
            (Some(3), None),
            (Some(3), Some(2)),
            (Some(2), Some(1)),
        ] {
            row.cred_protect = original;
            save_ctap2_credentials_to_dir(&dir, std::slice::from_ref(&row)).unwrap();
            assert_eq!(
                load_ctap2_credentials_from_dir(&dir).unwrap()[0].cred_protect,
                original
            );
            block_on_store(async {
                let pool = open_database(&dir).await?;
                sqlx::query("UPDATE credential_metadata SET cred_protect = ?")
                    .bind(changed)
                    .execute(&pool)
                    .await?;
                Ok(())
            })
            .unwrap();
            assert!(load_ctap2_credentials_from_dir(&dir).is_err());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sealed_row_survives_rewrite_and_is_authenticated() {
        let dir = test_store_dir("sealed-row");
        let mut row = test_credential(vec![1], "example.test", 0);
        row.cred_protect = Some(3);
        row.sealed = Some(tpm::SealedCredRandom {
            version: 1,
            signing_key_name: vec![2; 34],
            private: vec![3],
            public: vec![4],
        });
        save_ctap2_credentials_to_dir(&dir, &[row.clone()]).unwrap();
        let loaded = load_ctap2_credentials_from_dir(&dir).unwrap();
        save_ctap2_credentials_to_dir(&dir, &loaded).unwrap();
        let rewritten = load_ctap2_credentials_from_dir(&dir).unwrap();
        assert_eq!(rewritten[0].cred_protect, Some(3));
        assert_eq!(rewritten[0].sealed, row.sealed);
        block_on_store(async {
            let pool = open_database(&dir).await?;
            sqlx::query("DELETE FROM credential_hmac_secret")
                .execute(&pool)
                .await?;
            Ok(())
        })
        .unwrap();
        assert!(load_ctap2_credentials_from_dir(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn credential_loading_rejects_missing_macs_keys_and_primary_slots() {
        for missing_primary in [false, true] {
            let dir = test_store_dir("credential-load-integrity");
            save_ctap2_credentials_to_dir(&dir, &[test_credential(vec![1], "example.test", 0)])
                .unwrap();
            block_on_store(async {
                let pool = open_database(&dir).await?;
                if missing_primary {
                    sqlx::query!("DELETE FROM credential_keyslots WHERE slot_kind = 'primary'")
                        .execute(&pool)
                        .await?;
                } else {
                    sqlx::query!("UPDATE credential_metadata SET integrity_mac = NULL")
                        .execute(&pool)
                        .await?;
                }
                Ok(())
            })
            .unwrap();
            assert!(load_ctap2_credentials_from_dir(&dir).is_err());
            reset_authenticator_state_from_dir(&dir).unwrap();
            assert!(load_ctap2_credentials_from_dir(&dir).unwrap().is_empty());
            fs::remove_dir_all(dir).unwrap();
        }
        let dir = test_store_dir("credential-missing-key");
        save_ctap2_credentials_to_dir(&dir, &[test_credential(vec![1], "example.test", 0)])
            .unwrap();
        fs::remove_file(dir.join(HMAC_KEY_FILE)).unwrap();
        assert!(load_ctap2_credentials_from_dir(&dir).is_err());
        assert!(save_ctap2_credentials_to_dir(&dir, &[]).is_err());
        assert!(
            !dir.join(HMAC_KEY_FILE).exists(),
            "reads must not replace integrity keys"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reset_is_atomic_and_removes_rows_not_loaded_by_the_daemon() {
        fn device_identifier(dir: &Path) -> Vec<u8> {
            block_on_store(async {
                let pool = open_database(dir).await?;
                Ok(sqlx::query_scalar(
                    "SELECT value FROM daemon_config WHERE key = 'ctap_device_identifier'",
                )
                .fetch_one(&pool)
                .await?)
            })
            .unwrap()
        }

        let dir = test_store_dir("atomic-reset");
        save_ctap2_credentials_to_dir(&dir, &[test_credential(vec![1], "example.test", 0)])
            .unwrap();
        save_client_pin_state_to_dir(
            &dir,
            &StoredClientPinState {
                pin_salt: vec![1; 32],
                pin_verifier: vec![2; 32],
                pin_code_point_length: Some(4),
                retries: 8,
                integrity_mac: None,
            },
        )
        .unwrap();
        save_default_pcr_policy(&dir, &[7]).unwrap();
        block_on_store(async {
            let pool = open_database(&dir).await?;
            sqlx::query!("CREATE TRIGGER stop_pin_reset BEFORE DELETE ON client_pin_state BEGIN SELECT RAISE(ABORT, 'test reset failure'); END")
                .execute(&pool).await?;
            Ok(())
        }).unwrap();
        let original_id = device_identifier(&dir);
        assert_eq!(original_id.len(), 16);
        assert!(reset_authenticator_state_from_dir(&dir).is_err());
        assert_eq!(device_identifier(&dir), original_id);
        assert_eq!(load_ctap2_credentials_from_dir(&dir).unwrap().len(), 1);
        assert!(load_client_pin_state_from_dir(&dir).unwrap().is_some());
        block_on_store(async {
            let pool = open_database(&dir).await?;
            sqlx::query!("DROP TRIGGER IF EXISTS stop_pin_reset")
                .execute(&pool)
                .await?;
            Ok(())
        })
        .unwrap();
        reset_authenticator_state_from_dir(&dir).unwrap();
        assert!(load_ctap2_credentials_from_dir(&dir).unwrap().is_empty());
        assert!(load_client_pin_state_from_dir(&dir).unwrap().is_none());
        assert_eq!(load_default_pcr_policy(&dir).unwrap(), Some(vec![7]));
        let new_id = device_identifier(&dir);
        assert_eq!(new_id.len(), 16);
        assert_ne!(new_id, original_id);
        reset_authenticator_state_from_dir(&dir).unwrap();
        assert_ne!(device_identifier(&dir), new_id);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_integer_ids_are_persistent_and_monotonic() {
        let dir = test_store_dir("local-credential-ids");
        let first = test_credential(vec![1], "first.example", 0);
        let second = test_credential(vec![2], "second.example", 0);
        save_ctap2_credentials_to_dir(&dir, &[first.clone(), second.clone()]).unwrap();
        let summaries = load_credential_summaries_from_dir(&dir).unwrap();
        let first_id = summaries
            .iter()
            .find(|item| item.id == first.id)
            .unwrap()
            .local_id;
        let second_id = summaries
            .iter()
            .find(|item| item.id == second.id)
            .unwrap()
            .local_id;
        assert_ne!(first_id, second_id);

        save_ctap2_credentials_to_dir(&dir, std::slice::from_ref(&second)).unwrap();
        save_ctap2_credentials_to_dir(
            &dir,
            &[second, test_credential(vec![3], "third.example", 0)],
        )
        .unwrap();
        let summaries = load_credential_summaries_from_dir(&dir).unwrap();
        assert_eq!(
            summaries
                .iter()
                .find(|item| item.id == vec![2])
                .unwrap()
                .local_id,
            second_id
        );
        assert!(
            summaries
                .iter()
                .find(|item| item.id == vec![3])
                .unwrap()
                .local_id
                > second_id
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn credential_reload_preserves_creation_order_not_credential_id_order() {
        let dir = test_store_dir("credential-creation-order");
        // IDs and RP names deliberately sort opposite to creation order. Local
        // IDs break ties even when registrations share SQLite's timestamp.
        let oldest = test_credential(vec![3], "z.example", 0);
        let middle = test_credential(vec![2], "a.example", 0);
        let newest = test_credential(vec![1], "a.example", 0);
        save_ctap2_credentials_to_dir(&dir, &[oldest.clone(), middle.clone()]).unwrap();
        save_ctap2_credentials_to_dir(&dir, &[middle, oldest, newest]).unwrap();
        let loaded = load_ctap2_credentials_from_dir(&dir).unwrap();
        assert_eq!(
            loaded
                .iter()
                .map(|credential| credential.id.clone())
                .collect::<Vec<_>>(),
            vec![vec![3], vec![2], vec![1]],
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn absent_store_reads_do_not_create_state() {
        let dir = test_store_dir("missing");
        assert!(load_ctap2_credentials_from_dir(&dir).unwrap().is_empty());
        assert!(load_credential_summaries_from_dir(&dir).unwrap().is_empty());
        assert!(load_client_pin_state_from_dir(&dir).unwrap().is_none());
        assert!(!dir.try_exists().unwrap());
        fs::create_dir(&dir).unwrap();
        // Simulate the open step after a previously observed file disappeared.
        assert!(block_on_store(connect_database(&dir, false)).is_err());
        assert!(!credentials_database_path_in_dir(&dir).try_exists().unwrap());
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn malformed_store_is_not_absent_or_reinitialized() {
        let dir = test_store_dir("malformed-store");
        let expect_failure = || {
            assert!(load_client_pin_state_from_dir(&dir).is_err());
            assert!(load_credential_summaries_from_dir(&dir).is_err());
            assert!(load_ctap2_credentials_from_dir(&dir).is_err());
        };
        fs::write(&dir, b"not a directory").unwrap();
        expect_failure();
        assert_eq!(fs::read(&dir).unwrap(), b"not a directory");
        fs::remove_file(&dir).unwrap();
        fs::create_dir(&dir).unwrap();
        let db = credentials_database_path_in_dir(&dir);
        for bytes in [b"".as_slice(), b"not a database"] {
            fs::write(&db, bytes).unwrap();
            expect_failure();
            assert_eq!(fs::read(&db).unwrap(), bytes);
        }
        fs::remove_file(&db).unwrap();
        let missing = dir.join("missing.db");
        std::os::unix::fs::symlink(&missing, &db).unwrap();
        expect_failure();
        assert!(!missing.try_exists().unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn credential_with_authority_round_trips_through_rename_and_delete() {
        let dir = test_store_dir("ctap2-round-trip");
        let credentials = vec![StoredCtap2Credential {
            id: vec![1, 2, 3, 4],
            rp_id: "example.com".to_owned(),
            discoverable: true,
            cred_protect: None,
            user_handle: vec![5, 6, 7, 8],
            user_name: Some("user".to_owned()),
            user_display_name: Some("Test User".to_owned()),
            key: StoredTpmKey {
                private: vec![9, 10],
                public: vec![11, 12],
                public_key_x: point_1().0,
                public_key_y: point_1().1,
            },
            policy: Some(StoredPcrPolicy {
                selection: "sha256:7".to_owned(),
                digest: vec![15; 32],
                policy_ref: None,
                authority_name: None,
                authority_signature: None,
                policy_version: 1,
            }),
            sealed: Some(tpm::SealedCredRandom {
                version: 1,
                signing_key_name: vec![31],
                private: vec![32],
                public: vec![33],
            }),
            migration_authority: Some(StoredMigrationAuthority {
                label: Some("backup".to_owned()),
                last_used: None,
                used_count: 0,
                encrypted_auth: {
                    let config =
                        migration_crypto::create_configuration("round trip phrase").unwrap();
                    let context = migration_crypto::authorization_context(
                        &[1, 2, 3, 4],
                        &[20, 21],
                        b"round-trip",
                    )
                    .unwrap();
                    migration_crypto::encrypt(config.public_key(), &context, &[17; 32]).unwrap()
                },
                key: StoredTpmKey {
                    private: vec![18, 19],
                    public: vec![20, 21],
                    public_key_x: point_2().0,
                    public_key_y: point_2().1,
                },
            }),
            sign_count: 10,
            integrity_mac: None,
        }];

        save_ctap2_credentials_to_dir(&dir, &credentials).expect("save CTAP2 credentials");
        let loaded = load_ctap2_credentials_from_dir(&dir).expect("load CTAP2 credentials");

        assert_eq!(loaded.len(), 1);
        assert!(loaded[0].integrity_mac.is_some());
        assert_eq!(loaded[0].integrity_mac.as_ref().map(Vec::len), Some(32));
        // Compare metadata excluding integrity_mac (which is computed at save time)
        let mut loaded_meta = loaded[0].clone();
        loaded_meta.integrity_mac = None;
        let mut saved_meta = credentials[0].clone();
        saved_meta.integrity_mac = None;
        assert_eq!(loaded_meta, saved_meta);
        let slot_ids = || {
            block_on_store(async {
            Ok(sqlx::query_as::<_, (i64, Option<i64>)>("SELECT k.keyslot_id, t.token_id FROM credential_keyslots k LEFT JOIN credential_tokens t USING (keyslot_id) ORDER BY k.keyslot_id")
                .fetch_all(&open_database(&dir).await?).await?)
        }).unwrap()
        };
        let ids = slot_ids();
        update_user_names(&dir, &saved_meta, None, Some("New display")).unwrap();
        // A second command using the old authenticated metadata cannot overwrite the edit.
        assert!(update_user_names(&dir, &saved_meta, Some("stale"), None).is_err());
        let mut renamed = load_ctap2_credentials_from_dir(&dir).unwrap().remove(0);
        renamed.integrity_mac = None;
        saved_meta.user_name = None;
        saved_meta.user_display_name = Some("New display".into());
        assert_eq!(renamed, saved_meta);
        assert_eq!(slot_ids(), ids);
        delete_ctap2_credential_from_dir(&dir, &renamed).unwrap();
        block_on_store(async {
            let pool = open_existing_database(&dir).await?.unwrap();
            let remaining: i64 = sqlx::query_scalar(
                "SELECT (SELECT COUNT(*) FROM credential_metadata) + (SELECT COUNT(*) FROM credential_keyslots) + (SELECT COUNT(*) FROM credential_tokens) + (SELECT COUNT(*) FROM credential_hmac_secret)",
            ).fetch_one(&pool).await?;
            assert_eq!(remaining, 0);
            Ok(())
        }).unwrap();
        fs::remove_dir_all(&dir).expect("remove test store");
    }

    #[test]
    fn saving_replaces_removed_credentials() {
        let dir = test_store_dir("replace-removed");
        let first = StoredCtap2Credential {
            id: vec![1],
            rp_id: "first.example".to_owned(),
            discoverable: true,
            cred_protect: None,
            user_handle: vec![1],
            user_name: None,
            user_display_name: None,
            key: StoredTpmKey {
                private: vec![1],
                public: vec![2],
                public_key_x: point_3().0,
                public_key_y: point_3().1,
            },
            policy: None,
            sealed: None,
            migration_authority: None,
            sign_count: 1,
            integrity_mac: None,
        };
        let second = StoredCtap2Credential {
            id: vec![2],
            rp_id: "second.example".to_owned(),
            discoverable: true,
            cred_protect: None,
            user_handle: vec![2],
            user_name: None,
            user_display_name: None,
            key: StoredTpmKey {
                private: vec![5],
                public: vec![6],
                public_key_x: point_4().0,
                public_key_y: point_4().1,
            },
            policy: None,
            sealed: None,
            migration_authority: None,
            sign_count: 2,
            integrity_mac: None,
        };

        save_ctap2_credentials_to_dir(&dir, &[first, second.clone()])
            .expect("save both credentials");
        save_ctap2_credentials_to_dir(&dir, std::slice::from_ref(&second))
            .expect("save remaining credential");

        let loaded = load_ctap2_credentials_from_dir(&dir).expect("load credentials");

        assert_eq!(loaded.len(), 1);
        assert!(loaded[0].integrity_mac.is_some());
        assert_eq!(loaded[0].integrity_mac.as_ref().map(Vec::len), Some(32));
        // Compare metadata excluding integrity_mac
        let mut loaded_meta = loaded[0].clone();
        loaded_meta.integrity_mac = None;
        let mut expected = second;
        expected.integrity_mac = None;
        assert_eq!(loaded_meta, expected);
        fs::remove_dir_all(&dir).expect("remove test store");
    }

    #[test]
    fn sign_count_update_changes_one_credential() {
        let dir = test_store_dir("update-sign-count");
        let first = test_credential(vec![1], "first.example", 1);
        let second = test_credential(vec![2], "second.example", 2);
        save_ctap2_credentials_to_dir(&dir, &[first.clone(), second.clone()])
            .expect("save credentials");
        let initial_summaries =
            load_credential_summaries_from_dir(&dir).expect("load initial summaries");
        let first_registered_at = initial_summaries
            .iter()
            .find(|summary| summary.id == first.id)
            .expect("first summary")
            .registered_at
            .clone();

        assert!(update_ctap2_sign_count_in_dir(&dir, &first.id, 42).is_err());
        update_ctap2_sign_count_in_dir(&dir, &first.id, 2).expect("update sign count");

        let loaded = load_ctap2_credentials_from_dir(&dir).expect("load credentials");
        let loaded_first = loaded
            .iter()
            .find(|credential| credential.id == first.id)
            .expect("first credential");
        let loaded_second = loaded
            .iter()
            .find(|credential| credential.id == second.id)
            .expect("second credential");

        assert_eq!(loaded_first.sign_count, 2);
        assert_eq!(loaded_second.sign_count, 2);

        let used_summaries = load_credential_summaries_from_dir(&dir).expect("load used summaries");
        let first_summary = used_summaries
            .iter()
            .find(|summary| summary.id == first.id)
            .expect("first summary");
        let second_summary = used_summaries
            .iter()
            .find(|summary| summary.id == second.id)
            .expect("second summary");
        assert_eq!(first_summary.registered_at, first_registered_at);
        assert!(first_summary.last_used_at.is_some());
        assert!(second_summary.last_used_at.is_none());

        save_ctap2_credentials_to_dir(&dir, &loaded).expect("resave credentials");
        let resaved_summaries =
            load_credential_summaries_from_dir(&dir).expect("load resaved summaries");
        let resaved_first = resaved_summaries
            .iter()
            .find(|summary| summary.id == first.id)
            .expect("resaved first summary");
        assert_eq!(resaved_first.registered_at, first_registered_at);
        assert_eq!(resaved_first.last_used_at, first_summary.last_used_at);
        fs::remove_dir_all(&dir).expect("remove test store");
    }

    #[test]
    fn sign_count_update_rejects_unknown_credential() {
        let dir = test_store_dir("update-missing-sign-count");
        save_ctap2_credentials_to_dir(&dir, &[test_credential(vec![1], "example.com", 1)])
            .expect("save credentials");

        let error =
            update_ctap2_sign_count_in_dir(&dir, &[9], 42).expect_err("reject missing credential");

        assert!(error.to_string().contains("updated 0 rows"));
        fs::remove_dir_all(&dir).expect("remove test store");
    }

    #[test]
    fn migration_config_authentication_and_envelope_storage_fail_closed() {
        let dir = test_store_dir("migration-config-auth");
        let config = migration_crypto::create_configuration("migration test phrase").unwrap();
        save_migration_config(&dir, &config).unwrap();
        assert_eq!(load_migration_config(&dir).unwrap(), Some(config.clone()));
        let credential = test_credential(vec![1, 2], "example.test", 0);
        let key = StoredTpmKey {
            private: vec![3],
            public: vec![4],
            public_key_x: point_5().0,
            public_key_y: point_5().1,
        };
        let context =
            migration_crypto::authorization_context(&credential.id, &key.public, b"ref").unwrap();
        let envelope =
            migration_crypto::encrypt(config.public_key(), &context, &[0xa5; 32]).unwrap();
        let mut stored = credential;
        stored.policy = Some(StoredPcrPolicy {
            selection: "none".into(),
            digest: vec![9; 32],
            policy_ref: Some(b"ref".to_vec()),
            authority_name: Some(vec![8]),
            authority_signature: Some(vec![7]),
            policy_version: 1,
        });
        stored.migration_authority = Some(StoredMigrationAuthority {
            label: None,
            key,
            encrypted_auth: envelope,
            last_used: None,
            used_count: 0,
        });
        save_ctap2_credentials_to_dir(&dir, &[stored]).unwrap();
        let loaded = load_ctap2_credentials_from_dir(&dir).unwrap();
        assert_eq!(
            loaded[0]
                .migration_authority
                .as_ref()
                .unwrap()
                .encrypted_auth
                .ciphertext
                .len(),
            48
        );

        block_on_store(async {
            let pool = open_database(&dir).await?;
            let row =
                sqlx::query("SELECT value FROM daemon_config WHERE key = 'migration_encryption'")
                    .fetch_one(&pool)
                    .await?;
            let bytes: Vec<u8> = row.try_get("value")?;
            let mut tampered: AuthenticatedMigrationConfig =
                ciborium::from_reader(bytes.as_slice())?;
            tampered.config.public_key =
                migration_crypto::create_configuration("other phrase")?.public_key;
            let mut bytes = Vec::new();
            ciborium::into_writer(&tampered, &mut bytes)?;
            sqlx::query("UPDATE daemon_config SET value = ?1 WHERE key = 'migration_encryption'")
                .bind(bytes)
                .execute(&pool)
                .await?;
            Ok(())
        })
        .unwrap();
        assert!(
            load_migration_config(&dir)
                .unwrap_err()
                .to_string()
                .contains("integrity validation")
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn migration_passphrase_rotation_preserves_public_key_and_authorization_envelopes() {
        let dir = test_store_dir("migration-passphrase-rotation");
        let old = migration_crypto::create_configuration("old migration phrase").unwrap();
        save_migration_config(&dir, &old).unwrap();
        let credential = test_credential(vec![1, 2], "example.test", 0);
        let context =
            migration_crypto::authorization_context(&credential.id, b"authority", b"ref").unwrap();
        let envelope = migration_crypto::encrypt(old.public_key(), &context, &[0xa5; 32]).unwrap();
        let rotated = migration_crypto::change_passphrase(
            &old,
            "old migration phrase",
            "new migration phrase",
        )
        .unwrap();
        assert_eq!(old.public_key, rotated.public_key);
        save_migration_config(&dir, &rotated).unwrap();
        let stored = load_migration_config(&dir).unwrap().unwrap();
        assert_eq!(stored.public_key, old.public_key);
        assert!(
            migration_crypto::decrypt(&stored, "old migration phrase", &envelope, &context)
                .is_err()
        );
        assert_eq!(
            migration_crypto::decrypt(&stored, "new migration phrase", &envelope, &context)
                .unwrap()
                .as_slice(),
            &[0xa5; 32]
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn destructive_migration_discards_credentials_and_preserves_client_pin() {
        let dir = test_store_dir("migration-redesign");
        fs::create_dir_all(&dir).unwrap();
        block_on_store(async {
            let options = SqliteConnectOptions::new()
                .filename(credentials_database_path_in_dir(&dir))
                .create_if_missing(true)
                .foreign_keys(true);
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(options)
                .await?;
            let migrations = sqlx::migrate!("./migrations");
            let old = sqlx::migrate::Migrator::with_migrations(
                migrations
                    .iter()
                    .filter(|migration| migration.version < 20261028060000)
                    .cloned()
                    .collect(),
            );
            old.run(&pool).await?;
            sqlx::raw_sql(
                "INSERT INTO credential_metadata (credential_id, rp_id, user_handle, sign_count) \
                 VALUES (X'01', 'legacy.example', X'02', 0); \
                 INSERT INTO credential_keyslots (credential_id, slot_kind, tpm_key, public_key) \
                 VALUES (X'01', 'recovery', X'03', 'legacy'); \
                 INSERT INTO credential_tokens (keyslot_id, token_type, kdf_params) \
                 VALUES (1, 'passphrase', 'plaintext-equivalent-secret'); \
                 INSERT INTO daemon_config (key, value) VALUES ('daemon_passphrase', X'04'); \
                 INSERT INTO daemon_config (key, value) VALUES ('default_pcr_policy', X'8107'); \
                 INSERT INTO client_pin_state (state_id, pin_salt, pin_verifier, retries) \
                 VALUES (1, zeroblob(32), zeroblob(32), 4);",
            )
            .execute(&pool)
            .await?;
            migrations.run(&pool).await?;
            for query in [
                "SELECT count(*) FROM credential_metadata",
                "SELECT count(*) FROM credential_keyslots",
                "SELECT count(*) FROM credential_tokens",
            ] {
                let count: i64 = sqlx::query_scalar(query).fetch_one(&pool).await?;
                assert_eq!(count, 0, "old secrets left: {query}");
            }
            let old_config: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM daemon_config WHERE key = 'daemon_passphrase'",
            )
            .fetch_one(&pool)
            .await?;
            assert_eq!(old_config, 0);
            let owner_columns: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pragma_table_info('credential_metadata') WHERE name = 'user_id'",
            ).fetch_one(&pool).await?;
            assert_eq!(owner_columns, 0);
            let owner_indexes: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM sqlite_schema WHERE name IN ('credential_metadata_user_id_idx', 'credential_metadata_owner_rp_discoverable_idx')",
            ).fetch_one(&pool).await?;
            assert_eq!(owner_indexes, 0);
            let default_policy: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM daemon_config WHERE key = 'default_pcr_policy'",
            )
            .fetch_one(&pool)
            .await?;
            assert_eq!(default_policy, 0);
            let pin_retries: i64 = sqlx::query_scalar(
                "SELECT retries FROM client_pin_state WHERE state_id = 1",
            )
            .fetch_one(&pool)
            .await?;
            assert_eq!(pin_retries, 4, "migration must preserve client PIN state");
            // Migrations are recorded and can be safely checked again.
            migrations.run(&pool).await?;
            pool.close().await;
            Ok(())
        })
        .unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn migration_slot_label_rename_preserves_existing_authority_and_token_state() {
        let dir = test_store_dir("migration-slot-label-rename");
        fs::create_dir_all(&dir).unwrap();
        block_on_store(async {
            let options = SqliteConnectOptions::new()
                .filename(credentials_database_path_in_dir(&dir))
                .create_if_missing(true)
                .foreign_keys(true);
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(options)
                .await?;
            let all = sqlx::migrate!("./migrations");
            let prior = sqlx::migrate::Migrator::with_migrations(
                all.iter()
                    .filter(|migration| migration.version < 20261029100000)
                    .cloned()
                    .collect(),
            );
            prior.run(&pool).await?;
            sqlx::raw_sql(
                "INSERT INTO credential_metadata (credential_id, rp_id, user_handle, sign_count) \
                 VALUES (X'01', 'migration.example', X'02', 0); \
                 INSERT INTO credential_keyslots (credential_id, slot_kind, tpm_key, public_key) \
                 VALUES (X'01', 'recovery', X'03', 'authority-public'); \
                 INSERT INTO credential_tokens (keyslot_id, token_type, encrypted_auth, used_count) \
                 VALUES (1, 'passphrase', X'0405', 3);",
            )
            .execute(&pool)
            .await?;
            all.run(&pool).await?;
            let slot = sqlx::query("SELECT slot_kind FROM credential_keyslots WHERE credential_id = X'01'")
                .fetch_one(&pool)
                .await?;
            let slot_kind: String = slot.try_get("slot_kind")?;
            assert_eq!(slot_kind, "migration");
            let token = sqlx::query("SELECT encrypted_auth, used_count FROM credential_tokens WHERE keyslot_id = 1")
                .fetch_one(&pool)
                .await?;
            let encrypted_auth: Vec<u8> = token.try_get("encrypted_auth")?;
            let used_count: i64 = token.try_get("used_count")?;
            assert_eq!(encrypted_auth, vec![4, 5]);
            assert_eq!(used_count, 3);
            pool.close().await;
            Ok(())
        })
        .unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pcr_policy_version_support() {
        assert!(StoredPcrPolicy::is_version_supported(
            StoredPcrPolicy::current_version()
        ));
        assert!(!StoredPcrPolicy::is_version_supported(0));
        assert!(!StoredPcrPolicy::is_version_supported(2));
        assert!(!StoredPcrPolicy::is_version_supported(99));
    }

    pub(super) fn test_credential(
        id: Vec<u8>,
        rp_id: &str,
        sign_count: u32,
    ) -> StoredCtap2Credential {
        StoredCtap2Credential {
            id,
            rp_id: rp_id.to_owned(),
            discoverable: true,
            cred_protect: None,
            user_handle: vec![1, 2, 3, 4],
            user_name: None,
            user_display_name: None,
            key: StoredTpmKey {
                private: vec![5],
                public: vec![6],
                public_key_x: point_4().0,
                public_key_y: point_4().1,
            },
            policy: None,
            sealed: None,
            migration_authority: None,
            sign_count,
            integrity_mac: None,
        }
    }

    fn test_store_dir(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time after Unix epoch")
            .as_nanos();
        env::temp_dir().join(format!(
            "tpm-passkey-store-test-{name}-{}-{nonce}",
            std::process::id()
        ))
    }
}
