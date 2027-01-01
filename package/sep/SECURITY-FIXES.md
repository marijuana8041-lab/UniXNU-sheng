# MinimalAppleSEP security fixes (sheng vendoring, 2027-01-01)

Base: TongHuaQWQ/MinimalAppleSEP snapshot as vendored in UniXNU-uke.
Backend: platform-identity/software-ephemeral; uke SM7675 QTEE/RPMB bridge
(MinimalAppleSEP/uke/) is NOT vendored.

1. Mutators privileged-only: removed the per-UID AppVault non-privileged
   exemption in MinimalAppleSEP::handleMethod; seal/unseal with the
   AppVault handle now require the same privilege as every other mutator.
2. Removed the aksLockState==3 unconditional-success branch in
   minimal_sep_commit_aks_verify: an unconfigured keybag now fails closed
   for every lock state (previously any password succeeded when no
   verifier was enrolled and aks-sls=3).
3. minimal_sep_set_pbkdf2_verifier (and the snapshot verify path) now
   require hashLen == 64 and saltLen >= 16.
4. Sync daemon (tools/sep, renamed uke->sheng): 60s retry, console user
   only, argv plaintext-password commands removed, ShadowHash copies
   zeroized. See tools/sep/README.md.

Tests: tests/minimal_sep_host_test.c updated for (2) (unenrolled +
aksLockState=3 must not succeed); full host suite passes.
