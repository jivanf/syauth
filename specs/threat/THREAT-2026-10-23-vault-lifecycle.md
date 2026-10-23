# S-022 vault listener and revocation review

## Scope and assets

This extends [the channel threat model](THREAT-2026-10-22-vault.md), retaining
its actors, STRIDE findings and residual risks. In scope: the new Unix listener,
its filesystem registration, bounded request workers and enrollment-instance
revocation. Assets: transient vault keys, the authenticated response destination,
root-selected enrollment metadata and availability of password recovery.

Local users can connect only when socket permissions allow it; the configured
UID must still match kernel peer credentials before any request is read.
Same-UID malware can request authorization or deny service, but cannot replace
the listener pathname beneath a root-owned, non-writable directory. Root/kernel
and authorized-endpoint compromise remain outside the protection boundary.

## STRIDE and abuse paths

- Spoofing/tampering/elevation (V4): root-only bind checks reuse the enrollment
  ancestor validator. Socket mode is 0600, assigned to the enrollment UID.
  The native client must additionally check the connected server's kernel UID
  is root before transmitting any key; that client integration remains open.
- Information disclosure (V4): revocation is monotonic for a service instance,
  cancels request reads and transport reservation/exchange, and is checked before
  response writes. Already-delivered plaintext cannot be recalled. Socket
  responses and transient keys retain their wiping owners and non-Debug types.
- Denial of service (V5): at most eight connection handlers per listener; excess
  accepted sockets close immediately. Idle requests retain the three-second
  read bound. Radio exchanges retain their fixed deadline and exclusive lease.
- Repudiation (V5): secret-free runtime event wiring is still an open deployment
  requirement; these tests do not establish an audit trail for live operations.

Canonical abuse-path review: relay (not distance-bounded; biometric gesture still
required); replay (fresh authenticated sessions unchanged); pairing MitM and
rogue bonding (enrollment confirmation still required, not supplied by a socket);
PAM misconfiguration (PAM socket/config unchanged); phone theft (hardware gate
unchanged); root extraction (outside protection boundary); denial-of-unlock
(bounded resources, password recovery retained); tracking (advertisement unchanged);
side channels (no new cryptographic primitive or secret comparisons).

## Evidence and open findings

`tests/vault_service.rs` exercises real Unix sockets with actual hybrid TLS and
simulated radio: idle callers do not block another request; excess connections
close; revocation cancels incomplete reads and pending exchanges; revocation wins
over a queued authenticated response; aborting the listener revokes its instance.
`vault_socket.rs` tests private permissions, connectability, ancestor rejection,
existing-file preservation, sentinel UID rejection and inode-bound cleanup.
Positive filesystem tests use a private temporary directory through the private
binding helper; they do not prove deployed root ownership or cross-UID access.

V4/V5 remain open for runtime acceptance. Root boot-storage approval, persistent
revocation/provisioning, daemon registration, phone coordinator, client root-UID
verification and live restart/recovery tests are required. In-memory `revoke()`
does not remove enrollment metadata: the owner must persist revocation before
constructing another instance. No finding is closed by this checkpoint.

## Residual risks

Normal revocation waits for bounded transport cleanup. Abrupt task/process
termination may prevent the best-effort CANCEL reaching the phone; its own
deadline must dismiss stale authorization. Root-controlled pathname replacement
is outside the threat boundary; cleanup checks socket type, device and inode so
it does not remove an observed replacement. No automatic stale-socket deletion
or weaker storage/authentication fallback was introduced.
