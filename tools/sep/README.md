# sheng SEP sync daemon (tools/sep)

Derived from UniXNU-uke `tools/sep/uke_sep_tool.c` + `com.uke.sep-sync.plist`,
renamed uke -> sheng and hardened 2027-01-01:
- sync-od retries for up to 60s (console user / SEP may not be ready at boot);
- syncs the console user only (no fallback scan of other local accounts);
- set-secret/verify argv plaintext-password commands removed;
- ShadowHash copies zeroized (raw plist buffer and verifier req);
- PBKDF2 salt >= 16 bytes and hash exactly 64 bytes enforced.

NOT injected into the boot image by this repo (core runtime support needed).
Manual install on the Pad (root):
  cc -O2 -I../../package/sep sheng_sep_tool.c -framework IOKit -framework CoreFoundation -o /usr/local/bin/sheng-sep-tool
  cp com.sheng.sep-sync.plist /Library/LaunchDaemons/
  launchctl bootstrap system /Library/LaunchDaemons/com.sheng.sep-sync.plist
Verify: sheng-sep-tool status  (keybag 3 configured=1), then test GUI auth.
