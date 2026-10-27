# Secret Service dependency migration assessment

## Verified current state

`cargo tree -i zvariant` identifies this path in the locked workspace:
`syauth-core -> secret-service 5.2.0 -> zbus 5.15.0 -> zvariant 5.11.0`.
The same family brings `zbus_names` and `zvariant_derive`. These cause the three
existing cargo-deny failures RUSTSEC-2026-0370, RUSTSEC-2026-0371 and
RUSTSEC-2026-0372. Clippy and formatting are separate passing checks; the overall
lint gate is not passing.

The [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0370.html)
classifies zvariant as unmaintained because it was merged into zbus 6; it does
not list a patched standalone version. The
[upstream migration guide](https://z-galaxy.github.io/zbus/upgrading-to-6.html)
also documents removal of the blocking API. This repository uses
`secret_service::blocking`, not a direct zbus client, so changing a transitive
version alone is not an API-compatible migration.

On October 23, `cargo search secret-service` reports 5.2.0 as the published
release. The upstream master Cargo.toml, read through the GitHub API, still
requires `zbus = "5"` with `blocking-api`. No dependency source or lockfile was
changed during this assessment.

## Rejected alternative

Inspected published `dbus-secret-service` 4.1.0, the synchronous API alternative.
Its `src/session.rs`, `crypto::Keypair::generate`, creates a `fastrand::Rng` and
fills the Diffie–Hellman private-key bytes with it. Its IV generation also uses
that generator. Fastrand's own crate documentation explicitly states that it is
not cryptographically secure. The candidate's RustCrypto decrypt path also
converts peer-provided IV bytes through `GenericArray::from_slice` without a
preceding length check in that function.

This is source-review evidence, not an exploit demonstration or a newly assigned
advisory. Nevertheless it is sufficient to reject an unmodified switch for this
authentication project. Removing maintenance warnings does not justify replacing
the existing OS-random session key generation with this candidate. No candidate
code was installed into the project's dependency graph or exercised against the
user's credential store.

## Required closure

### Deployed host artifacts — October 27, 11:37 Pacific

Release verifier and CLI rebuilt from `474a0ce` and installed root-owned 0755.
Installed files match the build hashes:

- verifier: `cc5b12721abbd28d14c224856891897d902e85f1f770e0611020088ad297a18e`
- CLI: `99fa92c7d017bbcdfd56d8a23b14713554ea23734e050c17e2b6328f2eb5a25e`

Previous binaries are retained in
`/usr/local/libexec/syauth-zbus6-rollback.LJRZyH/`. No authentication connection
was pending before replacement. The restarted service accepted GATT registration
and started the vault listener; PAM directory/socket remained root 0700/0600,
and vault directory/socket remained root 0755/user 0600. No enrollment, credential
or PAM configuration was changed. This verifies deployment and startup, not a
fresh biometric unlock or reboot acceptance. Android and the private Bitwarden
native dependency graphs are separate artifacts and are not upgraded by this
host dependency migration.

The phone automatically reconnected after deployment. BlueZ acquired fresh PAM
(`char0`) and vault (`char2`) notification channels at 11:37:24 Pacific, with
MTU 517, without manual pairing or an authentication request.

### Workspace migration under verification

The exact source revision is now vendored under `vendor/secret-service-6.0.0`
with upstream licenses and workspace rustfmt formatting only. Cargo excludes it from
workspace membership so upstream service-dependent unit tests cannot accidentally
target a desktop bus. No Git-source exception or advisory ignore is used.
`scripts/test-secret-service-isolated.sh` ran the repository's actual
`encrypted_session_roundtrip_replace_remove` integration test successfully on a
new private bus and memory-only collection. The script removes inherited keyring
control variables, requires a different bus address, bounds execution and reaps
its private daemon. It retains only empty temporary directory scaffolding; no
real credentials are read or written. Run it from the repository root with the
same Cargo profile settings as the build. Shellcheck passes.

Workspace verification passed 597 tests with 19 gated skips. `make lint` now
passes Clippy, formatting, cargo-audit and cargo-deny (advisories, bans, licenses,
sources). Existing duplicate-version warnings for serde_spanned, syn and toml
remain; no new ignore was added. Four obsolete duplicate skips were removed.
The exact local dependency version is pinned to 6.0.0. The isolated integration
test is rerun after mechanical formatting. This closes the three source-level
maintenance advisory failures, not deployed binary verification. Installed
artifacts still need rebuilding and acceptance checks. Historical statements
below describe earlier checks, not the currently selected source dependency.

### October 27 upstream recheck

`cargo search secret-service --limit 3` still reports released version 5.2.0.
Upstream [PR 122](https://github.com/hwchen/secret-service-rs/pull/122) remains
open at exact head `7a91b597904c1847f18a06b72a19ee8153e0a578`. Its current
`src/blocking/mod.rs` retains `blocking::SecretService`, wrapping the async
implementation with `zruntime::block_on`. Thus the PR description saying the
blocking API is removed is not an accurate description of that head. The
existing assessment's API concern must be checked against this source rather
than treated as a permanent migration blocker.

The candidate manifest uses zbus 6 with `default-rt` and `proxy`, plus zruntime
0.2 with `helper`; its blocking `connect_with_existing` accepts an async
`zbus::Connection`. Before adoption, review the complete pinned changes, runtime
feature interaction and encrypted-session implementation, then compile and run
isolated disposable put/get/remove tests. The GitHub checks query returned no
check runs for that SHA; it supplies no passing CI evidence. No dependency or
installed binary was changed by this recheck, and the lint gate remains open.

### Isolated candidate probe — October 27

Checked out the exact candidate SHA above in a separate temporary repository.
`cargo test --features rt-tokio-crypto-rust --no-run` compiled its tests.
A dedicated example using `blocking::SecretService::connect(EncryptionType::Dh)`
passed create/read/update/delete against GNOME Keyring's memory-only `session`
collection. The daemon ran on a new `dbus-run-session` bus with separate private
XDG data/config/runtime directories; inherited keyring control and graphical
display variables were removed. The process had a 30-second outer timeout and
the daemon was terminated/reaped on exit. Only fixed synthetic values were used;
the real desktop service and Bitwarden were not accessed.

The reviewed session and formatting code retains `getrandom::fill` for DH
private bytes and CBC IVs. The blocking wrappers delegate to the async API and
propagate errors. These observations do not constitute a full cryptographic
audit or prove syauth integration. The repository still pins 5.2.0 and denies
unknown Git dependency sources. Adoption needs a reviewed reproducible source
strategy, the actual syauth fallback tests against the isolated service, full
workspace gates, and rebuilt deployment. No ignore or source-policy exception
was added by the probe.

Retain the current dependency gate without new ignore rules. A migration must
use a maintained, reviewed implementation, preserve encrypted Secret Service
sessions and the kernel-keyring-first fallback contract, and verify put/get/remove
against an isolated disposable service. Compatibility compilation alone is not
proof of storage behavior. The dependency gate remains open; this assessment
does not authorize disabling the fallback or accepting a new security exception.
