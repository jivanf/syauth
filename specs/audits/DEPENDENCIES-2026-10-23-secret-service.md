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

Retain the current dependency gate without new ignore rules. A migration must
use a maintained, reviewed implementation, preserve encrypted Secret Service
sessions and the kernel-keyring-first fallback contract, and verify put/get/remove
against an isolated disposable service. Compatibility compilation alone is not
proof of storage behavior. The dependency gate remains open; this assessment
does not authorize disabling the fallback or accepting a new security exception.
