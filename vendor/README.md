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
