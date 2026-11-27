//! Administrator-selected deployment, never discovered from store contents.
use clap::Args;
use color_eyre::{
    Result,
    eyre::{ensure, eyre},
};
use std::{fs, os::unix::fs::MetadataExt, path::Path};
use tpm_passkey::{store::nv_namespace::NvNamespace, tpm::Tpm};

const LOCK_DIR: &str = "/run/tpm-passkey-nv-locks";
const STATE_PARENT: &str = "/var/lib/tpm-passkey-nv";

#[derive(Debug, Args)]
pub(super) struct NvOptions {
    /// Require an NV namespace, with no fallback to the SQLite PIN backend.
    #[arg(long, requires_all = ["nv_index", "nv_installation_id"], conflicts_with = "store_dir")]
    nv: bool,
    /// Explicit reserved NV handle, e.g. 0x01xxxxxx (no default).
    #[arg(long, requires = "nv", value_parser = parse_index)]
    nv_index: Option<u32>,
    /// Public, stable installation identifier (32 random bytes as 64 hex digits).
    #[arg(long, requires = "nv", value_parser = parse_id)]
    nv_installation_id: Option<[u8; 32]>,
    /// Create a fresh namespace and index once, without serving HID or D-Bus.
    #[arg(long, requires = "nv", conflicts_with = "dry_run")]
    pub(super) provision_nv: bool,
}

fn parse_index(value: &str) -> Result<u32, String> {
    let hex = value
        .strip_prefix("0x01")
        .filter(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("expected 0x01 followed by six hex digits")?;
    Ok(0x01000000 | u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?)
}
fn parse_id(value: &str) -> Result<[u8; 32], String> {
    let mut id = [0; 32];
    hex::decode_to_slice(value, &mut id).map_err(|e| e.to_string())?;
    if id == [0; 32] {
        return Err("installation id must not be zero".into());
    }
    Ok(id)
}

pub(super) struct Selector {
    index: u32,
    id: [u8; 32],
}
impl NvOptions {
    pub(super) fn selector(&self) -> Result<Option<Selector>> {
        match (self.nv, self.nv_index, self.nv_installation_id) {
            (true, Some(index), Some(id)) => Ok(Some(Selector { index, id })),
            (false, None, None) if !self.provision_nv => Ok(None),
            _ => Err(eyre!("incomplete NV installation selector")),
        }
    }
}
impl Selector {
    /// Shared with the serving worker startup path. The acquired handle owns
    /// the exclusive lock and must live until the worker exits.
    pub(super) fn acquire(&self) -> Result<NvNamespace> {
        ensure!(
            unsafe { libc::geteuid() } == 0,
            "NV installation requires root"
        );
        let parent = Path::new(STATE_PARENT);
        let m = fs::symlink_metadata(parent)?;
        ensure!(
            m.is_dir() && m.uid() == 0 && m.mode() & 0o077 == 0,
            "untrusted NV state parent"
        );
        NvNamespace::acquire(
            parent.join("namespace"),
            self.index,
            self.id,
            Path::new(LOCK_DIR),
        )
    }
    pub(super) fn provision(&self, tpm_path: &Path) -> Result<()> {
        let ns = self.acquire()?;
        // This one-shot process has one synchronous owner; no worker, bus,
        // endpoint, or other TPM context is ever created.
        ns.provision_fresh(&mut Tpm::open(tpm_path, None)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cli;
    use clap::Parser;
    #[test]
    fn selector_requires_explicit_mode_and_both_values() {
        let id = "ab".repeat(32);
        let args = [
            "daemon",
            "--nv",
            "--nv-index",
            "0x01500001",
            "--nv-installation-id",
            &id,
        ];
        assert!(
            Cli::try_parse_from(args)
                .unwrap()
                .nv
                .selector()
                .unwrap()
                .is_some()
        );
        for i in [1, 2, 4] {
            let mut missing = args.to_vec();
            missing.drain(i..if i == 1 { i + 1 } else { i + 2 });
            assert!(Cli::try_parse_from(missing).is_err());
        }
        assert!(Cli::try_parse_from(["daemon", "--provision-nv"]).is_err());
        assert!(Cli::try_parse_from(args.into_iter().chain(["--store-dir", "/legacy"])).is_err());
        assert!(parse_id(&"0".repeat(64)).is_err());
        assert!(parse_id("ff").is_err());
        assert!(parse_index("0x81000000").is_err());
    }
}
