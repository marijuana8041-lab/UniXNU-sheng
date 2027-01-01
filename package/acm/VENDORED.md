# Vendored MinimalAppleACM

Vendored from TongHuaQWQ/MinimalAppleACM at upstream commit `4869843e`,
with local security hardening (version 0.9.2-hardened; see SECURITY-FIXES.md
in this directory for the full list: CSPRNG 128-bit context handles,
pid/uid caller binding, CSPRNG transport seed, no plaintext readback,
TTL-bounded credential retention with zeroization, policy allowlist
fail-closed, audit redaction). This is NOT a clean upstream copy and NOT
the trimmed copy vendored in UniXNU-iceland.

Files: LICENSE, MinimalAppleACM.cpp/.h, MinimalAppleACMAbi.h,
MinimalAppleACMProbe.cpp, MinimalAppleACMRegistry.c/.h, README.md,
SECURITY-FIXES.md, tests/minimal_acm_host_test.c.

Local additions (not upstream): ShengAcmHooks.cpp, build_acm.py.
MinimalAppleACMProbe.cpp weak-imports uke_kext_class_begin/end, which
ShengAcmHooks.cpp defines strongly. Enabled by boot-arg acm=3; the stock
com.apple.driver.AppleCredentialManager root is excluded in the macOS
prelink override in board.toml. Vendored 2027-01-01.
