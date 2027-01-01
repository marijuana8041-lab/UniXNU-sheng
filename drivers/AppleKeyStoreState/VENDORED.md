# Vendored AppleKeyStoreState (AKS) + uke SEP glue

Purpose: sheng (Xiaomi Pad 6S Pro) UniXNU macOS GUI authorization via
MinimalAppleACM + MinimalAppleSEP. The sheng-pinned upstream AKS has no SEP
hooks; the uke board copy carries them as 3 hunks in one file. This directory
vendors the pinned upstream source and transplants only those 3 hunks.

## Upstream

- Repository: https://github.com/UniXNU/AppleKeyStoreState
- Commit: `25b0619fcd700be9e3d0289c7a6b7404a6f69df5` (short `25b0619f`),
  2026-12-28T10:58:07Z,
  "fix(link): provide weak default definitions for per-user/lastatus hooks
  for static kernel links"
- Fetched 2027-01-01 via the GitHub connector (`get_file_contents`,
  per file, at the full commit SHA; no clone/checkout). Every file was
  verified byte-exact against upstream: size and git blob SHA-1
  (`sha1("blob <len>\0" + content)`) both match the values GitHub reported
  for that commit. 11 of 12 files are still pristine; only
  `NativeKeyStoreEvents.cpp` carries the 3 transplanted hunks below
  (79,490 -> 80,240 bytes, 1,622 -> 1,638 lines).

| File | Bytes (upstream) | Git blob SHA |
| --- | ---: | --- |
| AGENTS.md | 2,156 | 9d76a2114ce7ede82029894f9795898db24433af |
| LICENSE | 2,687 | 799f4cfa69ddffb0cec7673c7dad7dd10b4b5d67 |
| NativeKeyStoreCrypto.h | 32,739 | 0ccb22cd92418522479c17bef5cf212494aaecb0 |
| NativeKeyStoreEvents.cpp | 79,490 | 79340fcab39638b1b35fee67665e494a3de8ef19 |
| NativeKeyStoreIdentityFile.h | 5,889 | 2160dfc705c58c435b419bef4d1a319f0ec128fb |
| NativeKeyStoreKeybag.h | 59,937 | 84b464a0f8477e5bedee0e51bcc4cf6f90b1bca6 |
| NativeKeyStoreKeybagFile.h | 6,681 | 025b9e2299635afeecc8c8cf140c829a53a2a21d |
| NativeKeyStorePasscodePolicy.h | 14,765 | e2507e803bb1a5cb119b2f2d013c801469de78db |
| NativeKeyStoreRefKey.h | 27,789 | 69e670077c05caded76611cce6af34db832fd900 |
| README.md | 9,406 | 4d0fdbe498a01d17ee4959353a64c511c8e817f3 |
| test_closed_boundary.py | 50,805 | 863b455d7987bd0bf5cdf81692324ee27d4410a9 |
| test_keybag_crypto.py | 97,758 | 77cd2545da9726bc09cc2a14cc8e3a70101fa11d |

Total upstream: 390,102 bytes, 12 files, all at repository root (no
subdirectories at this commit).

## License

BSD-2-Clause-Patent (`SPDX-License-Identifier: BSD-2-Clause-Patent`).
Copyright (c) 2026, NativeKeyStoreEvents contributors. Full text in
`AppleKeyStoreState/LICENSE`, vendored unmodified; redistribution must retain
the copyright notice, conditions, and disclaimer (source) / reproduce them
in documentation or other materials (binary). The transplanted hunks come
from the uke board copy of the same component
(`uke/drivers/AppleKeyStoreState/`, same LICENSE) and carry the same license.

## Transplanted hunks (uke -> vendored upstream)

Source: `uke/drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp`
(older base + SEP glue; 60,818 bytes / 1,301 lines). Only the SEP glue was
transplanted, verbatim; no other uke old-version differences were brought
over (upstream per-user keybag, BioUnlock, caller-uid/lastatus weak hooks,
packed-verify item-count format, etc. all stay upstream). All 3 hunks are in
`AppleKeyStoreState/NativeKeyStoreEvents.cpp`:

1. **Extern declarations** (uke lines 83-87 -> vendored lines 86-90).
   Inserted after `native_aks_device_id`, before upstream's
   `native_aks_caller_uid` weak default:
   ```cpp
   #ifndef NATIVE_AKS_HOST_TEST
   extern "C" int32_t native_aks_verify_password(const uint64_t *scalars, uint32_t scalarCount,
                                                 const void *structIn, size_t structInSize);
   extern "C" void native_aks_query_sep_state(int32_t handle, uint32_t *outFailedCount, uint32_t *outBackoffSec);
   #endif
   ```
   Note: these are strong externs, not weak/weak_import (uke verbatim).
   The board must define both symbols in every non-host link that includes
   this file, or the link fails with undefined symbols. Host tests
   (`NATIVE_AKS_HOST_TEST`) need neither. Sheng definitions:
   `KeyStoreProbe-sep-additions.cpp.txt` in this directory.

2. **Selector 142 else-branch** (uke lines 590-594, inside
   `native_aks_encode_internal_state` -> vendored lines 825-829, inside
   upstream's refactored `encodeInternalStateInternal`). Upstream had
   `if (keybagModeEnabled()) { ... sfa/sb from software keybag ... }` with
   `sfa = sb = 0` otherwise; the hunk adds the uke else-branch:
   ```cpp
   } else {
   #ifndef NATIVE_AKS_HOST_TEST
       native_aks_query_sep_state(0, &sfa, &sb);
   #endif
   }
   ```
   So `_aks_get_internal_state` (sel 142) reports live SEP failed-attempt
   count (`sfa`) and backoff seconds (`sb`) when the software keybag is off.
   Handle is hard-coded 0 exactly as uke (board side falls back 0 -> keybag 3).
   Upstream's following BioUnlock override of `sls`/flags is untouched, and
   the per-user (`userScoped`) variant shares this path, so a per-user
   sel 142 also reports the device SEP counters (uke had no per-user path;
   preserved as-is, see Risks).

3. **Selector 42 forward** (uke lines 879-886 -> vendored lines 1180-1188).
   Upstream `case kSelVerifyPassword:` began `if (!keybagModeEnabled()) break;`
   (rc stays `kAksUnsupported`). Replaced with the uke forward:
   ```cpp
   if (!keybagModeEnabled()) {
   #ifndef NATIVE_AKS_HOST_TEST
       args->scalarOutputCount = 0;
       rc = (IOReturn)native_aks_verify_password(args->scalarInput, args->scalarInputCount,
                                                 args->structureInput, args->structureInputSize);
   #endif
       break;
   }
   ```
   Raw scalars/structure are forwarded untouched; the board hook unpacks
   handle/packed-ptr/len/isAcm and hands the packed blob to MinimalAppleSEP.
   In host tests the branch still just breaks with `kAksUnsupported`.
   The upstream software-keybag verify path below it is untouched.

### Explicitly not transplanted

- **Selectors 17/35** (`aks_get_(extended_)device_state`): no SEP wiring,
  as in uke. In the vendored upstream `encodeStateInternal`, `sfa`/`sb`
  stay hard-coded 0 whenever the software keybag is off (the SEP case);
  they only become non-zero from the upstream software keybag itself when
  `aks-keybag=1`. (Uke's older `native_aks_encode_state` hard-coded 0 even
  with the keybag on; that old-version difference was not brought over.)
- Selector 85 (FV blob state) likewise has no SEP branch in uke and none
  was added; `sfa`/`sb` there remain keybag-only / 0.
- All other uke-vs-upstream differences (older keybag engine, no per-user
  entries, no BioUnlock, different README/tests, etc.) stay out.

## Board-side companion

`KeyStoreProbe-sep-additions.cpp.txt` (this directory): complete
`native_aks_query_sep_state` + `native_aks_verify_password` definitions and
the MinimalAppleSEP<->MinimalAppleACM bridge helpers for insertion into
`UniXNU-sheng/package/KeyStoreProbe.cpp`, adapted from
`uke/package/KeyStoreProbe.cpp` lines 86-232. Insertion point, the one-line
`#include <IOKit/IOLib.h>` prerequisite, boot-arg gates (`sep>=3`, `acm=3`,
`aks-keybag=0`), weak-imported SEP/ACM dependencies, deviations from uke,
and an optional SEP audit wiring are documented in that file's header.
Nothing in `UniXNU-sheng/` was modified by this vendoring step.

## Risks / open points for the integrator

- **Strong externs**: linking vendored `NativeKeyStoreEvents.cpp` without
  the KeyStoreProbe additions (non-host) fails the link. They must land
  together; there is no weak fallback inside AKS itself. (Runtime absence
  of SEP/ACM is still safe: the board hooks degrade to 0/0 and
  `kIOReturnUnsupported` via weak_import checks and the `sep>=3` gate.)
- **Keybag/SEP mutual exclusion**: both hooks are only reached when
  `aks-keybag=0`. If a boot config keeps `aks-keybag=1`, sel 42/142 are
  answered by the software keybag and SEP/ACM GUI auth silently never runs.
- **Per-user sel 142** reports device SEP `sfa`/`sb` (handle hard-coded 0,
  board falls back to keybag 3), not per-user counters. Matches uke;
  revisit only if per-user SEP keybags appear.
- **Sel 17/35 `sfa`/`sb` = 0 under SEP** (uke parity). If a consumer
  (e.g. LocalAuthentication) reads failed-count/backoff from device state
  rather than internal state, it will see 0; uke shipped this way, but it
  is the first place to look if lockout UI misbehaves.
- **Not compiled or host-tested here**: vendoring + transplant were done by
  text inspection only. Integrator should build the driver, run upstream
  host tests (`test_closed_boundary.py`, `test_keybag_crypto.py` -- note
  they are upstream's, and the SEP hunks are compiled out under
  `NATIVE_AKS_HOST_TEST`, so they do not cover the hunks), and verify the
  static link has no undefined `native_aks_verify_password` /
  `native_aks_query_sep_state` and no duplicate definitions if another
  board file already provides them.
- **Upstream drift**: re-vendoring a newer upstream commit requires
  re-applying the 3 hunks above; they are small and anchored on
  `native_aks_device_id`, `encodeInternalStateInternal`'s keybag block, and
  `case kSelVerifyPassword:`.
