# Security audit fixes (2027-01-01)

Local hardening of `TongHuaQWQ/MinimalAppleACM` @ `4869843e`
(BSD-2-Clause-Patent; original copyright/license retained in `LICENSE`
and file headers). Version property bumped to `0.9.2-hardened`.
Not yet hardware-verified — see the validation checklist at the end.

## Audit blockers and fixes

### 1. Predictable handles + no caller authorization + handle leak in audit

- **Handles** are now 128-bit CSPRNG values
  (`minimal_acm_context_create_bytes`). The old fixed magic
  (`UKEACM\0\0`) + incrementing sequence encoding is gone; the internal
  monotonic `handleId` is never encoded into handle bytes. Collision
  with a live handle retries (8 attempts), then fails.
- **CSPRNG is injected** (`minimal_acm_registry_set_rng`): kernel layer
  registers XNU `read_random()`; host tests register `getentropy()`.
  No RNG registered / RNG failure / all-zero output ⇒ creation and seed
  generation **fail closed**. There is no weak fallback.
- **Caller identity** is captured in
  `AppleCredentialManagerUserClient::initWithTask` from the owning task
  (`get_bsdtask_info` + `proc_pid`, cross-checked against
  `proc_selfpid()`; `kauth_getuid()` for UID; privileged = euid 0).
  Identity mismatch ⇒ invalid caller ⇒ all mode≥3 commands denied.
  Identity is never taken from command bytes.
- **Authorization** (`acm_caller_authorized`, enforced in
  `minimal_acm_registry_perform_command_caller` for every
  handle-bearing command — delete/activate/verify/contains/remove/
  set-data/get-data/external-form):
  - privileged daemon (uid 0: coreauthd/authd/securityd) — any context
    (this is the normal app→coreauthd cross-process path);
  - caller UID on the context ACL — creator UID plus enrolled UIDs;
  - any other ordinary UID — `kMinimalACMStatusAccessDenied`
    (`kIOReturnNotPermitted`), even with a valid handle.
- **Cross-process external form** (`0x25`/`0x12`): authorized callers
  always succeed. A context *created by a privileged daemon* may also
  be enrolled by the user-session process it was handed to (presenting
  the 128-bit handle is the bearer proof; caller UID joins the ACL,
  max 4 UIDs). The reverse — another ordinary UID importing a
  user-owned context — is denied.
  - *Tradeoff:* whoever obtains a daemon-created handle can enroll.
    Handle secrecy is load-bearing, hence CSPRNG handles, redacted
    audit/logs, and dt=1/dt=7 staying privileged-only after enrollment.
    This mirrors real ACM bearer externalized contexts; same-UID
    processes were already able to use a handle they possess.
- **Audit redaction:** audit records keep only the 8-byte command
  header (`MINIMAL_ACM_AUDIT_HEX_BYTES` 24→8). Previously bytes 8..23 —
  the full handle — were stored and published in the `MinimalACMAudit`
  IORegistry property. Kernel audit logs likewise print header only
  (plus pid/uid, and the non-secret policy name for `0x03`).
- **DoS bound:** non-privileged creators capped at 64 contexts per UID
  (table holds 256), so one UID cannot exhaust the pool for coreauthd.
- Handle lookup is full-table constant-time compare.
- `SetEnvVar` (global ACM state) is privileged-only; `GetEnvVar`
  (incl. pool info) remains available to any valid caller.

### 2. Predictable transport seed

dt=13/14 `credentialEncodingSeed` generation no longer uses xorshift
derived from the handle sequence number; it is 32 fresh CSPRNG bytes,
cached per context (repeat reads return the same seed, as the protocol
requires). Clients may no longer `SetData` dt=13/14 (privileged only) —
a client-chosen seed would defeat transport encryption.

### 3. Verified plaintext retention, TTL gaps, buffer zeroing

- `attach_verified_passphrase_ex` **does not store the plaintext**:
  it sets mask + timestamp and wipes any dt=1 slot. Only the dt=7
  ciphertext (if present) is kept for privileged re-verification
  within TTL. Attach without a timestamp (legacy entry) fails closed.
- **GetData dt=1 (plaintext) and dt=7 (transport blob) are
  privileged-only**, including `getSizeOnly` (length leak). Rationale:
  dt=7 + dt=13 seed (clients legitimately read the seed to encrypt) is
  plaintext-equivalent, so both halves must not be obtainable by
  non-privileged callers. The normal GUI verify flow does not need
  readback: SEP reads via the in-kernel bridge and `VerifyPolicy`
  returns `satisfied`. Privileged readback is retained because
  extractable-credential flows (coreauthd) may legitimately need it —
  if hardware capture shows coreauthd never reads dt=1/dt=7, tighten
  to deny-all.
- **TTL (300 s) now runs on every credential path**: VerifyPolicy,
  ContainsCredType, GetData, SetData, RemoveCredByType, Activate,
  CreateWithExternalForm, and the SEP `copy_passphrase_ex` bridge.
  Expiry clears verified bits and wipes dt=1 **and** dt=7. Unknown
  time (`nowSec==0`), missing timestamp, or clock regression fail
  closed. An unverified dt=1 plaintext candidate older than TTL is
  also wiped (dt=7 ciphertext candidate is kept for pending verify).
- **Secure zeroing** (`acm_secure_zero`, volatile-store
  explicit_bzero-equivalent): context delete, data-slot wipe/overwrite,
  env overwrite, seed/handle temporaries, create-response buffers,
  HMAC/SHA/AES-GCM intermediates, partial plaintext on decrypt
  failure, registry init, and IOKit `tmpIn`/`tmpOut` command buffers
  before `IOFree` (all exit paths).

### 4. Policy blacklist → fail-closed allowlist

`acm_policy_allows_passcode_reuse` previously returned *allow* for
empty/missing/unknown policies. Now only exact whole-token matches of
known passcode-capable policies allow reuse:
`DeviceOwnerAuthentication`,
`DeviceOwnerAuthenticationWithBiometricsOrPasscode`.
Empty, binary, unknown, biometrics-only, Watch, Companion, and
substring tricks (`XDeviceOwnerAuthentication`,
`DeviceOwnerAuthenticationEvil`, …) are denied. If coreauthd on the
target sends a different spelling, reuse stays unsatisfied (fresh
password entry — fail-closed degradation, not an auth bypass); the
audit log now prints the policy name so the exact spelling can be
captured and added to the allowlist.

## API changes (vendoring notes)

- New: `minimal_acm_registry_set_rng`,
  `minimal_acm_registry_perform_command_caller`,
  `minimal_acm_context_copy_passphrase_ex`.
- Changed signatures: `minimal_acm_context_create{,_bytes}` gain
  `ownerUid` (and `ownerPrivileged` for `_bytes`).
- Legacy `perform_command{,_ex}` and
  `attach_verified_passphrase` (no timestamp) fail closed in mode≥3;
  the IOKit layer uses the caller/time-aware forms. MinimalAppleSEP
  should call `minimal_acm_copy_passphrase_kernel` /
  `minimal_acm_attach_verified_passphrase_kernel` as before — both now
  pass monotonic uptime internally.
- Behaviour changes that could affect companion flows:
  - after verification, dt=1 is gone: a second verification of a
    dt=1-only credential, or extractable-password readback after
    verify, will fail until the client re-sets the credential
    (password re-entry). Within TTL, `VerifyPolicy` reuse covers the
    normal repeated-authorization flow.
  - non-privileged `SetData` dt=13/14 and `SetEnvVar` are denied; if a
    non-root daemon legitimately does either, it will now get
    `kIOReturnNotPermitted` (visible in audit log with pid/uid).

## Residual risks

- This is still a software ACM: no SEP, handles/seeds/credentials live
  in kernel RAM; kernel compromise or a privileged-daemon compromise
  exposes everything. Same-UID malware that obtains a handle can use
  the context (but cannot read dt=1/dt=7 or enroll other UIDs).
- Bearer enrollment for daemon-created contexts (above).
- Caller identity is bound at `initWithTask`; a process that changes
  UID after opening the user client keeps its open-time identity
  (standard IOKit practice; daemons do not setuid after open).
- Lazy TTL: an expired credential is wiped on next access, not by a
  timer; dt=1 plaintext is already gone post-verify, so the residue
  is mask bits + dt=7 ciphertext until next touch.
- `read_random()` must be functional in the target fork (PRNG
  provider registered). If it is not, context creation fails closed —
  register the fork's CSPRNG in `acm_kernel_rng` instead.

## Hardware validation checklist (before relying on acm=3)

1. Build against the fork's XNU headers: confirm `<sys/proc.h>`,
   `<sys/kauth.h>`, `<sys/random.h>` declarations
   (`get_bsdtask_info`, `proc_pid`, `proc_selfpid`, `kauth_getuid`,
   `read_random`) and `kIOReturnNotPermitted`.
2. Boot `acm=3`: audit log `client open` lines show coreauthd/authd
   pid/uid/priv as expected (priv=1 for the daemons that must operate
   on user contexts; if a required daemon is non-root, extend the
   privileged definition deliberately — do not weaken to any-UID).
3. GUI authorization end-to-end (Gatekeeper/Passwords): correct
   password succeeds, wrong password rejected, reuse within 300 s,
   re-prompt after TTL.
4. Audit log `policy=[...]` spelling matches the allowlist; if not,
   add the exact observed name.
5. Cross-process external-form flow still works both directions
   (app→coreauthd, daemon-created→app).
6. From an ordinary shell process: guessing/enumerating handles fails;
   `MinimalACMAudit` contains no handle bytes; GetData dt=1/dt=7 and
   SetEnvVar return not-permitted.
