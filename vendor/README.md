# Reviewed build-time dependency patch (DEV-005)

`askama_derive-0.16.1` is the crates.io package archive, SHA-256
`071ee5ebf2138e3ad180e0aacf6940c2cab5e6d8333741d9925c7bee2b153f39`.
Upstream licenses and source are retained. `Cargo.toml.orig` remains the original
published manifest for comparison.

Only the normalized `Cargo.toml` and `src/config.rs` are patched, applying
upstream commit [`3863808cf594054f7644979ed92caaafc878f378`](https://github.com/askama-rs/askama/commit/3863808cf594054f7644979ed92caaafc878f378):
replace archived `basic-toml` with `toml` >=1.0.7, using only `parse` and `serde`
features, and change the parser call accordingly. This code generates Android
bindings at build time; it is not the vault transport parser.

The published archive is vendored instead of a Git dependency because Cargo
fetches Askama's unrelated, large fuzzing-corpus submodule when using Git.
Do not make additional local changes without reviewing and recording them here.
Remove this patch when a published Askama release includes the upstream fix,
then rebuild all native libraries and generated bindings and rerun device tests.
No advisory suppression or Git-source allowlist relaxation is used.

## Secret Service zbus 6 migration

`secret-service-6.0.0` contains source and licenses from
`hwchen/secret-service-rs` commit `7a91b597904c1847f18a06b72a19ee8153e0a578`
(upstream PR 122, unreleased). The retained files are `Cargo.toml`, `src/`,
both licenses, README and changelog; CI files are not needed to build the crate.
Rust source is mechanically formatted with this workspace's rustfmt settings;
no behavioral patch is applied.
This removes the unmaintained zbus 5 component chain without disabling the
encrypted Secret Service fallback or allowing unpinned Git dependencies.

The candidate and the actual syauth storage adapter passed encrypted synthetic
roundtrip, replacement and removal against an isolated memory-only keyring.
Full workspace and deployment verification are separate requirements. See
`specs/audits/DEPENDENCIES-2026-10-23-secret-service.md` for review evidence.
Do not silently track the PR branch. Replace this vendored source with a reviewed
published release when available and rerun the isolated storage and workspace gates.
