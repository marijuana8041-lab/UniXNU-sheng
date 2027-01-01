# Vendored MinimalAppleSEP

Vendored from TongHuaQWQ/MinimalAppleSEP (snapshot as in UniXNU-uke
package/minimal-applesep) with local security hardening; see
SECURITY-FIXES.md. Backend: platform-identity/software-ephemeral; the uke
SM7675 QTEE/RPMB bridge is NOT vendored. Enabled by boot-arg sep=3.
Sync daemon lives in tools/sep (renamed uke->sheng, not injected into the
boot image; manual install per tools/sep/README.md). Vendored 2027-01-01.
Local additions: build_sep.py, VENDORED.md.
