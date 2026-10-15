# JOURNEY-DEV-005: Root-owned system verifier

## Roadmap Link
- Source roadmap: `specs/unlock-proximity/ROADMAP.md`
- Feature: Harden Bitwarden biometric unlock against same-user daemon impersonation

## 1. Journey

When **a desktop user unlocks Bitwarden through polkit** I want to **approve the request with a strong biometric on my bonded phone** so I can **avoid routine master-password entry without trusting a replaceable user-session process**.

## 2. CJM

The phone is the user-presence authenticator, while a root-owned desktop verifier validates the BLE response. Installation and pairing are administrative actions; routine authentication requires only the phone biometric. Password authentication remains available if the phone path is unavailable.

### Phase 1: Install

**User Intent:** Establish a protected verifier.

**Actions:** Install the daemon, system unit, PAM module, and Bitwarden desktop integration.

**Pain / Risk:** A user-owned daemon can be replaced; a malformed PAM edit can lock out authentication; an unavailable Bluetooth adapter can prevent phone authentication.

**Success Signal:** The root-owned service is active, `/run/syauth` is root-only, and PAM fallback is verified before live use.

### Phase 2: Pair

**User Intent:** Bind the intended phone to the desktop.

**Actions:** Start explicit pairing, compare the displayed code, and authenticate on the phone.

**Pain / Risk:** Rogue pairing, legacy Bluetooth downgrade, or key material written with permissive ownership.

**Success Signal:** Both devices show the same peer identity and root-owned bond state is mode 0700/0600.

### Phase 3: Unlock

**User Intent:** Unlock Bitwarden without typing the master password.

**Actions:** Trigger desktop system authentication and approve the phone biometric prompt.

**Pain / Risk:** A forged local daemon response, BLE timeout, or an ambiguous phone prompt.

**Success Signal:** A consistent signed response grants authentication; denial, malformed responses, and unavailable transport never grant it.

### Friction and Opportunity

| Friction | Phase | Opportunity |
|---|---|---|
| One-time administrative setup | Install | Automated installer with rollback |
| Explicit phone confirmation | Pair | Clear numeric comparison |
| Phone unavailable | Unlock | Preserve password fallback |

### North Star Summary

After one-time pairing, routine Bitwarden unlock requires one strong-biometric gesture on the phone, works over the persistent BLE relationship without manual reconnection, and cannot be forged by software confined to the desktop user account.

## 3. UX Implementation and Assessment

- [x] Production default is the root-owned system socket.
- [x] Malformed local responses fail closed.
- [x] Password fallback remains part of deployment acceptance.
- [ ] Real-phone pairing and biometric unlock are verified on the target devices.
- [ ] User-facing phone prompt identifies a Linux system-authentication request.

## 4. Tests

### TC-01: Root system socket default
**Given** no PAM socket override. **When** configuration is resolved. **Then** it uses `/run/syauth/auth.sock`.

### TC-02: Peer credential rejection
**Given** a connection from a non-root UID. **When** it reaches the verifier. **Then** it is closed before request dispatch.

### TC-03: Consistent success proof
**Given** a challenge response. **When** any of `ok`, `reason`, or signature length contradicts success. **Then** PAM returns an authentication error.

### TC-04: System unit contract
**Given** the bundled service. **When** it is installed. **Then** systemd creates root-only runtime and state directories and starts it at `multi-user.target`.

### TC-05: Fallback safety
**Given** the phone or daemon is unavailable. **When** system authentication runs. **Then** the password path remains usable.

## Traceability
- Roadmap item: DEV-005 (operator-approved SPEC deviation, 2026-10-15)
- Implementation files: `crates/syauth-presenced/src/main.rs`, `crates/syauth-presenced/dist/syauth-presenced.service`, `crates/syauth-pam/src/config.rs`, `crates/syauth-cli/src/install_presenced.rs`
- Test files: `crates/syauth-presenced/tests/socket_smoke.rs`, inline configuration and installer tests
