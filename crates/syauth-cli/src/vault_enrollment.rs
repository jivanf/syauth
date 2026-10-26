//! Read-only inspection of public phone enrollment records; never grants consent.
use anyhow::{Result, anyhow};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use syauth_core::vault_enrollment::{MAX_RECORD_BYTES, PublicEnrollment};

/// Print bounded public labels and the full confirmation digest, without installing.
pub fn inspect(path: &Path, original_offer: Option<&Path>, output: &mut dyn Write) -> Result<()> {
    let bytes = read_record(path).map_err(|_| anyhow!("invalid or inaccessible public enrollment"))?;
    let record = PublicEnrollment::decode(&bytes).map_err(|_| anyhow!("invalid or inaccessible public enrollment"))?;
    if let Some(path) = original_offer {
        let offer = read_record(path).map_err(|_| anyhow!("invalid or inaccessible public offer"))?;
        if !record.matches_host_offer(&offer) {
            return Err(anyhow!("public enrollment does not match original host offer"));
        }
    }
    display(&record, output)
}

/// Review against root-protected pending state and current bond before displaying anything.
pub fn review_pending(path: &Path, pending: &Path, bonds_file: &Path, peer: &str, output: &mut dyn Write) -> Result<()> {
    let pending = syauth_presenced::vault_pending::PendingEnrollment::load(pending)?;
    let bond = syauth_presenced::vault_pending::load_confirmed_bond(bonds_file, peer)?;
    let bytes = read_record(path).map_err(|_| anyhow!("invalid or inaccessible public enrollment"))?;
    let record = pending.review_response(&bytes, &bond)?;
    display(&record, output)
}

pub(crate) fn display(record: &PublicEnrollment<'_>, output: &mut dyn Write) -> Result<()> {
    writeln!(
        output,
        "Inspection only: no enrollment changes made. Compare the complete fingerprint on the phone."
    )?;
    writeln!(
        output,
        "Host: {}\nAccount: {}\nDesktop Bluetooth: {}",
        record.host_name, record.account_name, record.peer_id
    )?;
    write!(output, "SHA-256: ")?;
    for byte in record.confirmation_fingerprint() {
        write!(output, "{byte:02x}")?;
    }
    writeln!(output)?;
    Ok(())
}

pub(crate) fn read_record(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES as u64 {
        return Err(std::io::Error::other("invalid public record"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}
