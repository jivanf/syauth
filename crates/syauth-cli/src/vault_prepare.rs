//! Explicit privileged enrollment preparation, separate from confirmation and activation.
use anyhow::{Result, bail};
use clap::Args;
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::PathBuf, time::Duration};
use syauth_presenced::vault_pending::{HostRequest, PendingEnrollment, load_confirmed_bond};

const BLUEZ_TIMEOUT: Duration = Duration::from_secs(10);

/// Only public identifiers and display labels are accepted, never vault/private keys.
#[derive(Debug, Args)]
pub struct PrepareOpts {
    /// New root-only pending directory beneath trusted root-owned ancestors.
    #[arg(long)]
    pub pending: PathBuf,
    /// Existing active metadata path; any existing object prevents preparation.
    #[arg(long)]
    pub active_enrollment: PathBuf,
    /// Protected root-owned bond store.
    #[arg(long, default_value = "/var/lib/syauth/bonds.toml")]
    pub bonds_file: PathBuf,
    /// Existing syauth signing-identity peer ID.
    #[arg(long)]
    pub peer: String,
    /// Selected already-paired phone Bluetooth address.
    #[arg(long)]
    pub phone_address: bluer::Address,
    /// BlueZ desktop adapter name.
    #[arg(long, default_value = "hci0")]
    pub adapter: String,
    /// Local vault user UID, not the root preparing process.
    #[arg(long)]
    pub uid: u32,
    /// SHA-256 of the exact account identifier, as 64 hex characters; never a password.
    #[arg(long, value_parser = parse_digest)]
    pub account_digest: [u8; 32],
    /// Public host display label.
    #[arg(long)]
    pub host_name: String,
    /// Public account display label, not the account identity.
    #[arg(long)]
    pub account_name: String,
}

fn parse_digest(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("expected a 64-character account SHA-256 digest".into());
    }
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| "invalid digest")?;
    }
    if digest == [0; 32] {
        return Err("account digest must not be zero".into());
    }
    Ok(digest)
}

/// Validate local selection and prepare inactive state. No pairing or service mutation.
pub async fn run(opts: &PrepareOpts) -> Result<()> {
    if !nix::unistd::geteuid().is_root() {
        bail!("enrollment preparation requires root");
    }
    match std::fs::symlink_metadata(&opts.active_enrollment) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => bail!("active enrollment exists or cannot be checked; no changes made"),
    }
    let bond = load_confirmed_bond(&opts.bonds_file, &opts.peer)?;
    let desktop = tokio::time::timeout(BLUEZ_TIMEOUT, async {
        let session = bluer::Session::new().await?;
        let adapter = session.adapter(&opts.adapter)?;
        if !adapter.is_powered().await? || !adapter.device(opts.phone_address)?.is_paired().await? {
            bail!("adapter must be powered and selected phone must already be paired");
        }
        Ok::<_, anyhow::Error>(adapter.address().await?)
    })
    .await
    .map_err(|_| anyhow::anyhow!("Bluetooth selection check timed out"))?
    .map_err(|_| anyhow::anyhow!("Bluetooth selection unavailable or not paired"))?;
    // SPEC-DEVIATION: §3.2 D6 — DEV-006 approved encrypted pending host identity — see docs/known-gaps.md
    let offer = PendingEnrollment::create(
        &opts.pending,
        HostRequest {
            uid: opts.uid,
            account: opts.account_digest,
            bond: &bond,
            phone_address: opts.phone_address.0,
            desktop_address: &desktop.to_string(),
            host_name: &opts.host_name,
            account_name: &opts.account_name,
        },
    )?;
    // Pending storage has just established root-owned non-writable ancestors.
    let export = opts.pending.join("offer.bin");
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&export)?;
    file.write_all(&offer)?;
    file.sync_all()?;
    std::fs::File::open(&opts.pending)?.sync_all()?;
    println!("Pending enrollment prepared, not activated. Public offer: {}", export.display());
    Ok(())
}
