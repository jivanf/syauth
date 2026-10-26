//! Explicit desktop confirmation; no service changes or implicit acceptance.
use anyhow::{Result, anyhow};
use std::{
    io::{BufRead, IsTerminal, Read, Write},
    path::PathBuf,
};
use syauth_presenced::vault_pending::{PendingEnrollment, load_confirmed_bond};

/// Paths and existing peer selected by the administrator.
#[derive(Debug, clap::Args)]
pub struct ConfirmOpts {
    /// Public phone response to compare.
    pub path: PathBuf,
    /// Protected original pending directory.
    #[arg(long)]
    pub pending: PathBuf,
    /// Existing protected signing bond store.
    #[arg(long, default_value = "/var/lib/syauth/bonds.toml")]
    pub bonds_file: PathBuf,
    /// Existing confirmed peer identifier.
    #[arg(long)]
    pub peer: String,
    /// New root-only confirmed directory; must not exist.
    #[arg(long)]
    pub destination: PathBuf,
}

/// Interactive entry point; piped acceptance and noninteractive invocation are rejected.
pub fn run(opts: &ConfirmOpts) -> Result<()> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(anyhow!("enrollment confirmation requires an interactive terminal"));
    }
    confirm(opts, &mut std::io::stdin().lock(), &mut std::io::stdout().lock())
}

/// Compare and explicitly confirm through caller-owned human input/output.
/// Callers must not synthesize acceptance without the user's comparison decision.
// SPEC-DEVIATION: §3.2 D6 — DEV-006 confirmed encrypted identity publication — see docs/known-gaps.md
pub fn confirm(opts: &ConfirmOpts, input: &mut dyn BufRead, output: &mut dyn Write) -> Result<()> {
    match std::fs::symlink_metadata(&opts.destination) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(anyhow!("confirmed destination already exists or is inaccessible")),
    }
    let bytes = crate::vault_enrollment::read_record(&opts.path).map_err(|_| anyhow!("invalid public enrollment"))?;
    let pending = PendingEnrollment::load(&opts.pending)?;
    let bond = load_confirmed_bond(&opts.bonds_file, &opts.peer)?;
    pending.validate_response_identity(&bytes, &bond)?;
    let record = pending.review_response(&bytes, &bond)?;
    let fingerprint = record.confirmation_fingerprint();
    crate::vault_enrollment::display(&record, output)?;
    let digest: String = fingerprint.iter().map(|byte| format!("{byte:02x}")).collect();
    let expected = format!("CONFIRM {digest}\n");
    writeln!(
        output,
        "Only after comparing both full fingerprints and confirming on the phone, type: {}",
        expected.trim_end()
    )?;
    output.flush()?;
    let mut answer = Vec::new();
    input.take(128).read_until(b'\n', &mut answer)?;
    if answer != expected.as_bytes() {
        return Err(anyhow!("enrollment not confirmed; no changes made"));
    }
    // Re-read protected state after the human wait; revocation or replacement must fail closed.
    PendingEnrollment::load(&opts.pending)?.publish_confirmed(
        &bytes,
        &load_confirmed_bond(&opts.bonds_file, &opts.peer)?,
        &opts.destination,
        &fingerprint,
    )?;
    writeln!(
        output,
        "Confirmed desktop enrollment saved. Service activation and vault unlock are not yet performed."
    )?;
    Ok(())
}
