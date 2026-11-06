# BUG-20261106: PAM authorization stalls without retry status

## Evidence

On 2026-11-06 at 10:27:04 PST, polkit opened an authorization request while
the phone channel was not ready. The verifier emitted exactly one challenge
and did not receive a response. At 10:28:04 it reported
`outcome=response-timeout`; only then did `pam_unix(polkit-1:session)` open the
root session. The installed PAM line supplies `timeout=60000`, but
`Config::from_pam_argv` ignores that documented argument. The PAM module also
never uses the PAM conversation, so hyprpolkitagent receives no waiting or
retry status even though it supports `PAM_TEXT_INFO`.

## Required behavior

- Honor the documented `timeout=<milliseconds>` PAM argument.
- Retry the same authenticated challenge every five seconds. Reuse the nonce;
  retries must not create independent authorization transactions.
- Show a one-second countdown through `PAM_TEXT_INFO`, including
  `Retrying in 5...`, while the request remains pending.
- End the syauth attempt at its configured deadline with
  `PAM_AUTHINFO_UNAVAIL`, allowing the existing `pam_unix.so try_first_pass`
  password fallback to run.
- Never place a password, challenge, signature, or key in status text or logs.

## Acceptance

- Rust tests prove timeout parsing, same-frame retries, retry-after-late-response,
  countdown formatting, and password-fallback return semantics.
- The real polkit dialog displays live status and a controlled failed phone
  attempt falls through to a valid password.
- A live transient-disconnect request produces a later phone prompt and succeeds
  without a second polkit action.

## Verification

Verified on 2026-11-06 with the installed polkit stack configured as
`pam_syauth.so timeout=15000`:

- `make test` passed the full workspace suite, including the same-frame
  late-response retry and PAM countdown tests.
- A real `pkexec /usr/bin/true` request emitted its first challenge at
  10:45:41, retransmitted at 10:45:46, and accepted the phone response at
  10:45:47. The original polkit request completed successfully.
- With the verifier deliberately stopped, the PAM module returned
  `transport-error`, polkit continued to `pam_unix`, and a valid system
  password opened the root session at 10:46:12.
- The verifier was restarted and the phone automatically restored its GATT
  subscription at 10:46:27.
