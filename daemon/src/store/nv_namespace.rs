//! Fresh-only store primitive. Not selected by the daemon. The database is one
//! authenticated value: no legacy row, PIN state or adjacent host MAC key.
#[cfg(test)]
mod tests;
use super::*;
use crate::tpm::{
    Tpm,
    pin_nv::{Generation, PinStatus},
};
use color_eyre::eyre::ensure;
use sqlx::{Sqlite, Transaction};
use std::os::unix::fs::DirBuilderExt;

const MARKER: &str = ".pnv2-namespace";
const APP_ID: i64 = 0x504e5632;
const MAX_BYTES: usize = 16 * 1024 * 1024;
#[cfg(test)]
std::thread_local! {
    pub(crate) static WRITE_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_BYTES) };
}

const SCHEMA: &str = "CREATE TABLE pnv_namespace (slot INTEGER PRIMARY KEY CHECK(slot=1), generation BLOB NOT NULL, payload BLOB NOT NULL, mac BLOB NOT NULL) STRICT";

pub(super) fn reject_marked_directory(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir.join(MARKER)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => Err(eyre!("NV-only store cannot be used in legacy mode")),
    }
}
pub(super) async fn reject_nv_database(pool: &SqlitePool) -> Result<()> {
    let app: i64 = sqlx::query_scalar("PRAGMA application_id")
        .fetch_one(pool)
        .await?;
    let marked: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='pnv_namespace')")
            .fetch_one(pool)
            .await?;
    ensure!(
        app != APP_ID && !marked,
        "NV-only database cannot be used in legacy mode"
    );
    Ok(())
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Contents {
    /// Oldest first. All metadata, TPM blobs, counters and extensions are
    /// authenticated as exact CBOR bytes, not a subset of normalized columns.
    pub credentials: Vec<StoredCtap2Credential>,
    pub default_pcrs: Option<Vec<u32>>,
    pub migration: Option<MigrationConfig>,
    // Authenticated together with credentials. Never reset the high-water mark
    // on deletion, full CTAP save or authorized reset.
    pub(crate) last_local_id: i64,
    listing: std::collections::BTreeMap<Vec<u8>, Listing>,
}

#[derive(Serialize, Deserialize)]
struct Listing {
    local_id: i64,
    registered_at: String,
    last_used_at: Option<String>,
    sign_count: u32,
    #[serde(skip)]
    used: bool,
}

impl Contents {
    /// Commit a successful assertion using the pre-sign count as a precondition.
    pub fn record_assertion(&mut self, id: &[u8], expected: u32) -> Result<()> {
        let c = self
            .credentials
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or(ManagementError::NotFound)?;
        ensure!(c.sign_count == expected, "assertion counter changed");
        let next = expected
            .checked_add(1)
            .ok_or_else(|| eyre!("assertion counter exhausted"))?;
        self.listing
            .get_mut(id)
            .ok_or(ManagementError::Integrity)?
            .used = true;
        c.sign_count = next;
        Ok(())
    }

    /// For the authorized CTAP CM deletion path, inside NvNamespace::update.
    pub fn delete_credential(&mut self, id: &[u8]) -> Result<()> {
        let i = self
            .credentials
            .iter()
            .position(|c| c.id == id)
            .ok_or(ManagementError::NotFound)?;
        self.credentials.remove(i);
        Ok(())
    }

    fn sync_listing(&mut self, now: &str) -> Result<()> {
        let mut live = std::collections::HashSet::new();
        for c in &self.credentials {
            ensure!(live.insert(c.id.as_slice()), "duplicate credential ID");
            if let Some(m) = self.listing.get_mut(&c.id) {
                ensure!(c.sign_count >= m.sign_count, "credential counter decreased");
                if m.used || m.sign_count != c.sign_count {
                    m.used = false;
                    m.last_used_at = Some(now.to_owned());
                    m.sign_count = c.sign_count;
                }
            } else {
                self.last_local_id = self.last_local_id.checked_add(1).ok_or(StorageFull)?;
                self.listing.insert(
                    c.id.clone(),
                    Listing {
                        local_id: self.last_local_id,
                        registered_at: now.into(),
                        last_used_at: None,
                        sign_count: c.sign_count,
                        used: false,
                    },
                );
            }
        }
        self.listing.retain(|id, _| live.contains(id.as_slice()));
        Ok(())
    }

    pub(crate) fn summary(&self, c: &StoredCtap2Credential) -> Result<StoredCredentialSummary> {
        let m = self.listing.get(&c.id).ok_or(ManagementError::Integrity)?;
        Ok(StoredCredentialSummary {
            local_id: m.local_id,
            id: c.id.clone(),
            rp_id: c.rp_id.clone(),
            user_name: c.user_name.clone(),
            registered_at: m.registered_at.clone(),
            last_used_at: m.last_used_at.clone(),
            policy_selection: c.policy.as_ref().map(|p| p.selection.clone()),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Namespace {
    contents: Contents,
    identifier: [u8; 16],
}
impl Namespace {
    fn empty(key: &[u8; 32], g: &Generation) -> Result<Self> {
        // Pseudorandom and distinct per generation, even if a pre-reset DB is
        // restored while recovery is pending and cleanup must run again.
        let mut mac = HmacSha256::new_from_slice(key)?;
        mac.update(b"tpm-passkey PNV2 device identifier v1");
        mac.update(g);
        let identifier = mac.finalize().into_bytes()[..16].try_into()?;
        Ok(Self {
            contents: Contents::default(),
            identifier,
        })
    }
}

pub struct NvNamespace {
    dir: PathBuf,
    index: u32,
    instance: [u8; 32],
    _installation_lock: fs::File,
}
impl NvNamespace {
    /// `runtime_dir` must be the same private, service-owned directory for
    /// all instances (not under any store). Keep the file until process exit;
    /// never unlink a lock file while a holder might exist. Lock by index, not
    /// store path, installation ID or device alias. This may over-serialize
    /// different TPMs on one machine, but cannot split an installation's lock.
    pub fn acquire(
        dir: PathBuf,
        index: u32,
        instance: [u8; 32],
        runtime_dir: &Path,
    ) -> Result<Self> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let m = fs::symlink_metadata(runtime_dir)?;
        // SAFETY: geteuid takes no pointers and has no preconditions.
        ensure!(
            m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
            "untrusted NV lock directory"
        );
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(runtime_dir.join(format!("pnv2-{index:08x}.lock")))?;
        ensure!(lock.metadata()?.is_file(), "invalid NV installation lock");
        lock.try_lock()
            .map_err(|_| eyre!("cannot acquire exclusive NV installation lock"))?;
        Ok(Self {
            dir,
            index,
            instance,
            _installation_lock: lock,
        })
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn selector(&self) -> (u32, [u8; 32]) {
        (self.index, self.instance)
    }

    /// Explicit fresh-store AND fresh-index operation, never a startup path.
    /// The acquired handle holds the installation-wide lock. Reserve the new path
    /// first; if DefineSpace refuses an occupied index, no old data changes.
    /// A failure leaves marked/incomplete resources for operator inspection.
    pub fn provision_fresh(&self, tpm: &mut Tpm) -> Result<()> {
        fs::DirBuilder::new().mode(0o700).create(&self.dir)?;
        fs::File::create_new(self.dir.join(MARKER))?.sync_all()?;
        fs::File::open(&self.dir)?.sync_all()?;
        tpm.provision_pin_nv(self.index, &self.instance)?;
        fs::File::create_new(credentials_database_path_in_dir(&self.dir))?;
        tpm.with_stable_namespace(self.index, &self.instance, |g, k| {
            block_on_store(async {
                let pool = self.connect().await?;
                let mut tx = pool.begin().await?;
                sqlx::query("PRAGMA application_id = 0x504e5632")
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(SCHEMA).execute(&mut *tx).await?;
                put(&mut tx, k, &g, &Namespace::empty(k, &g)?, true).await?;
                tx.commit().await?;
                Ok(())
            })
        })
    }

    async fn connect(&self) -> Result<SqlitePool> {
        ensure!(
            fs::symlink_metadata(self.dir.join(MARKER))?.is_file(),
            "missing NV namespace marker"
        );
        let opts = SqliteConnectOptions::new()
            .filename(credentials_database_path_in_dir(&self.dir))
            .create_if_missing(false)
            .pragma("trusted_schema", "OFF")
            .synchronous(sqlx::sqlite::SqliteSynchronous::Full);
        Ok(SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?)
    }
    /// Inspect verified state only. Never return credential references borrowed
    /// from the transaction. The caller must not cache credentials across work.
    pub fn read<T>(&self, tpm: &mut Tpm, f: impl FnOnce(&Contents) -> Result<T>) -> Result<T> {
        self.inspect(tpm, |_, n| f(&n.contents))
    }

    pub(crate) fn read_with_pin_status<T>(
        &self,
        tpm: &mut Tpm,
        f: impl FnOnce(PinStatus, &Contents) -> Result<T>,
    ) -> Result<T> {
        self.inspect(tpm, |status, n| f(status, &n.contents))
    }

    pub fn identifier(&self, tpm: &mut Tpm) -> Result<[u8; 16]> {
        self.inspect(tpm, |_, n| Ok(n.identifier))
    }

    fn inspect<T>(
        &self,
        tpm: &mut Tpm,
        f: impl FnOnce(PinStatus, &Namespace) -> Result<T>,
    ) -> Result<T> {
        tpm.with_stable_pin_status(self.index, &self.instance, |status, k| {
            block_on_store(async {
                let pool = self.connect().await?;
                let mut tx = pool.begin().await?;
                let (saved, n) = get(&mut tx, k).await?;
                ensure!(saved == status.generation, "stale namespace");
                let result = f(status, &n)?;
                tx.commit().await?;
                Ok(result)
            })
        })
    }
    /// Verify before applying a mutation, and authenticate the entire result
    /// in the same SQLite transaction. Never take a caller's stale snapshot
    /// as a replacement for the current database.
    pub fn update<T>(
        &self,
        tpm: &mut Tpm,
        f: impl FnOnce(&mut Contents) -> Result<T>,
    ) -> Result<T> {
        self.transaction(tpm, true, None, None, |s, _, _| f(s))
    }

    /// Worker-only: maintain exclusive ownership of both the installation and
    /// the TPM throughout. Finish the NV auth session before other TPM work.
    /// Callback errors discard all SQL changes; read-only calls never rewrite.
    pub(crate) fn transaction<T>(
        &self,
        tpm: &mut Tpm,
        write: bool,
        deadline: Option<std::time::Instant>,
        expected_status: Option<PinStatus>,
        f: impl FnOnce(&mut Contents, &mut Tpm, &str) -> Result<T>,
    ) -> Result<T> {
        let (g, k) = tpm.with_stable_pin_status(self.index, &self.instance, |s, k| {
            ensure!(
                expected_status.is_none_or(|expected| expected == s),
                "PIN state changed during command"
            );
            Ok((s.generation, zeroize::Zeroizing::new(*k)))
        })?;
        block_on_store(async {
            let pool = self.connect().await?;
            let mut tx = pool.begin().await?;
            let (saved, mut n) = get(&mut tx, &k).await?;
            ensure!(saved == g, "stale namespace");
            let now: String = sqlx::query_scalar("SELECT CURRENT_TIMESTAMP")
                .fetch_one(&mut *tx)
                .await?;
            let result = f(&mut n.contents, tpm, &now)?;
            if write {
                n.contents.sync_listing(&now)?;
                if let Err(error) = put(&mut tx, &k, &g, &n, false).await {
                    return Err(classify_write_error(tx, error).await);
                }
            }
            // A deadline that passed during encoding or SQLite lock contention
            // must not authorize a late commit. Once commit starts the response
            // may still be lost or exceed the caller's budget.
            if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                return Err(ManagementError::Timeout.into());
            }
            tx.commit().await?;
            Ok(result)
        })
    }
    /// A failed/lost SQL reply must leave NV pending. Keep SQL cleanup
    /// separate for crash-injection tests; never expose this outside the crate.
    pub(crate) fn commit_reset(&self, g: Generation, k: &[u8; 32]) -> Result<()> {
        block_on_store(async {
            let pool = self.connect().await?;
            let mut tx = pool.begin().await?;
            let (_, mut n) = get(&mut tx, k).await?;
            n.contents.credentials.clear();
            n.contents.listing.clear();
            n.identifier = Namespace::empty(k, &g)?.identifier;
            put(&mut tx, k, &g, &n, false).await?;
            tx.commit().await?;
            Ok(())
        })
    }

    /// Invoked by a trusted coordinator only, after begin has verified window
    /// and UP. Never starts a reset. SQL commits before clearing the NV marker.
    pub fn finish_pending_reset(&self, tpm: &mut Tpm, pending: Generation) -> Result<()> {
        tpm.finish_pin_nv_reset_with_namespace(self.index, &self.instance, pending, |g, k| {
            self.commit_reset(g, k)
        })
    }
}
fn mac(key: &[u8; 32], g: &Generation, payload: &[u8]) -> Result<HmacSha256> {
    let mut mac = HmacSha256::new_from_slice(key)?;
    mac.update(b"tpm-passkey PNV2 namespace CBOR v2\0");
    mac.update(g);
    mac.update(payload);
    Ok(mac)
}
async fn get(tx: &mut Transaction<'_, Sqlite>, key: &[u8; 32]) -> Result<(Generation, Namespace)> {
    let app: i64 = sqlx::query_scalar("PRAGMA application_id")
        .fetch_one(&mut **tx)
        .await?;
    ensure!(app == APP_ID, "not an NV database");
    // Reject additional schema, including client_pin_state, triggers and views.
    let schema: Vec<String> = sqlx::query_scalar("SELECT sql FROM sqlite_schema LIMIT 2")
        .fetch_all(&mut **tx)
        .await?;
    ensure!(schema == [SCHEMA], "unexpected NV schema");
    let row=sqlx::query("SELECT generation,payload,mac FROM pnv_namespace WHERE slot=1 AND length(generation)=32 AND length(mac)=32 AND length(payload)<=?").bind(MAX_BYTES as i64).fetch_one(&mut **tx).await?;
    let g: Generation = row.try_get::<Vec<u8>, _>(0)?.as_slice().try_into()?;
    let bytes: Vec<u8> = row.try_get(1)?;
    mac(key, &g, &bytes)?
        .verify_slice(&row.try_get::<Vec<u8>, _>(2)?)
        .map_err(|_| ManagementError::Integrity)?;
    Ok((g, ciborium::from_reader(bytes.as_slice())?))
}
async fn put(
    tx: &mut Transaction<'_, Sqlite>,
    key: &[u8; 32],
    g: &Generation,
    n: &Namespace,
    fresh: bool,
) -> Result<()> {
    let mut bytes = Vec::new();
    ciborium::into_writer(n, &mut bytes)?;
    let limit = MAX_BYTES;
    #[cfg(test)]
    let limit = limit.min(WRITE_BYTES.get());
    if bytes.len() > limit {
        return Err(StorageFull.into());
    }
    let tag = mac(key, g, &bytes)?.finalize().into_bytes();
    let sql = if fresh {
        "INSERT INTO pnv_namespace (generation,payload,mac,slot) VALUES (?,?,?,1)"
    } else {
        "UPDATE pnv_namespace SET generation=?,payload=?,mac=? WHERE slot=1"
    };
    ensure!(
        sqlx::query(sql)
            .bind(g.as_slice())
            .bind(bytes)
            .bind(tag.as_slice())
            .execute(&mut **tx)
            .await?
            .rows_affected()
            == 1,
        "namespace write failed"
    );
    Ok(())
}
