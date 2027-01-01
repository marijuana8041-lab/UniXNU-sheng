// SPDX-License-Identifier: BSD-2-Clause-Patent
// Mutually exclusive offline probes: unchanged target keystore loading, or
// ephemeral notification-only service. Neither supplies keys or unlock state.
#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>  // IOLog for SEP verify hook
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSKext.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSSymbol.h>
#include <pexpert/pexpert.h>
#include <mach/kmod.h>
#include "AksDiagExport.h"
#if defined(KERNEL) && !defined(NATIVE_AKS_HOST_TEST) && __has_include("NativeKeyStoreIdentityFile.h")
#include "NativeKeyStoreIdentityFile.h"
#define SHENG_HAVE_AKS_IDENTITY_FILE 1
#endif
#if defined(KERNEL) && !defined(NATIVE_AKS_HOST_TEST) && __has_include("NativeKeyStoreKeybagFile.h")
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <libkern/OSAtomic.h>
#include "NativeKeyStoreKeybagFile.h"
#define SHENG_HAVE_AKS_KEYBAG_FILE 1
#endif
extern kmod_info_t g_kernel_kmod_info;
extern "C" int proc_selfpid(void) __attribute__((weak_import));
extern "C" void proc_selfname(char *buf, int size);
extern "C" unsigned kauth_getuid(void);
#if defined(SHENG_HAVE_AKS_IDENTITY_FILE) || defined(SHENG_HAVE_AKS_KEYBAG_FILE)
extern "C" volatile dev_t native_owner_data_device __attribute__((weak_import));
extern "C" volatile int native_owner_data_stage __attribute__((weak_import));
extern "C" volatile int native_owner_data_status __attribute__((weak_import));
#endif
extern "C" int32_t native_aks_keybag_load_slots(const uint8_t *slot0, const uint8_t *slot1) __attribute__((weak_import));
extern "C" void native_keyevents_static_init(void) __asm__("__GLOBAL__sub_I_NativeKeyStoreEvents.cpp");
extern "C" IOService *native_keyevents_allocate(void);
extern "C" {
volatile uint32_t native_keyevents_stage, native_keyevents_refused_opens;
volatile int native_keyevents_status = -1;
volatile uint64_t native_keyevents_service;
void native_keyevents_open_refused(void) {
    __atomic_add_fetch(&native_keyevents_refused_opens, 1u, __ATOMIC_RELAXED);
}
// aks=1: the owned AppleKeyStore answers the state queries (no passcode, nothing locked); counters feed the diagnostic
// page's extension rows (slots 0-1) and kern.unixnu_aks_diag (AksDiagExport.h).
extern char boot_progress_ext[8][48];
volatile uint32_t native_aks_opens, native_aks_calls;
volatile uint32_t native_aks_user_calls, native_aks_overflow_calls, native_aks_last_overflow_sel;
volatile uint32_t native_aks_sel_count[SHENG_AKS_DIAG_SELECTORS];
volatile int32_t native_aks_sel_rc[SHENG_AKS_DIAG_SELECTORS];
volatile uint32_t native_aks_user_sel_count[SHENG_AKS_DIAG_SELECTORS];
volatile int32_t native_aks_user_sel_rc[SHENG_AKS_DIAG_SELECTORS];
volatile uint32_t native_aks_ring_seq;
struct sheng_aks_ring_entry native_aks_ring[SHENG_AKS_DIAG_RING];
bool native_aks_state_enabled(void) {
    static int cached = -1;
    if (cached < 0) {
        unsigned value = 0;
        cached = PE_parse_boot_argn("aks", &value, sizeof(value)) && value == 1;
    }
    return cached == 1;
}
// aks-sls=<n> overrides the reported lock state (default 0 = unlocked; 3 = MobileKeyBag's "no passcode").
uint32_t native_aks_lock_state(void) {
    static int cached = -1;
    if (cached < 0) {
        unsigned value = 0;
        if (!PE_parse_boot_argn("aks-sls", &value, sizeof(value)) || value > 7) value = 0;
        cached = (int)value;
    }
    return (uint32_t)cached;
}
// On macOS, per-user bag handles (< -3 except AKSHandle.systemKeychain = -6) report kIOReturnNotFound by default so
// LocalAuthentication verifies the login password via PAM/OpenDirectory; aks-user-notfound=0 disables this on macOS
// (and =1 enables it elsewhere).
int native_aks_per_user_not_found(void) {
    static int cached = -2;
    if (cached == -2) {
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        int mode = 1;
#else
        int mode = 0;
#endif
        unsigned value = 0;
        if (PE_parse_boot_argn("aks-user-notfound", &value, sizeof(value)))
            mode = (value != 0) ? 1 : 0;
        cached = mode;
    }
    return cached;
}
// Per-user keybag handles and entries: on by default on macOS, off on iPadOS/iOS (which has no users); independent of
// the aks-user-notfound state-query workaround. aks-per-user=0|1 overrides it on either platform.
int native_aks_per_user_enabled(void) {
    static int cached = -2;
    if (cached == -2) {
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        int mode = 1;
#else
        int mode = 0;
#endif
        unsigned value = 0;
        if (PE_parse_boot_argn("aks-per-user", &value, sizeof(value)))
            mode = (value != 0) ? 1 : 0;
        cached = mode;
    }
    return cached;
}
// On macOS, aks_lock_device (sel 8/32) latches a soft screen-lock flag so loginwindow's null-passcode check on wake
// presents the Lock Screen login UI instead of dropping straight to the desktop; aks-screen-lock=0 disables it.
int native_aks_soft_screen_lock(void) {
    static int cached = -2;
    if (cached == -2) {
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        int mode = 1;
#else
        int mode = 0;
#endif
        unsigned value = 0;
        if (PE_parse_boot_argn("aks-screen-lock", &value, sizeof(value)))
            mode = (value != 0) ? 1 : 0;
        cached = mode;
    }
    return cached;
}
// Selector 43 (aks_ref_key_*) support: enabled by default on iPadOS, opt-in on macOS via aks-refkey=1.
int native_aks_ref_key_enabled(void) {
    static int cached = -2;
    if (cached == -2) {
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        int mode = 0;
#else
        int mode = 1;
#endif
        unsigned value = 0;
        if (PE_parse_boot_argn("aks-refkey", &value, sizeof(value)))
            mode = (value != 0) ? 1 : 0;
        cached = mode;
    }
    return cached;
}
// Opt-in pure-integer software keybag mode (aks-keybag=1) and recovery wipe (passcode-reset=1).
int native_aks_keybag_enabled(void) {
    static int cached = -2;
    if (cached == -2) {
        int mode = 0;
        unsigned value = 0;
        if (PE_parse_boot_argn("aks-keybag", &value, sizeof(value)))
            mode = (value != 0) ? 1 : 0;
        cached = mode;
    }
    return cached;
}
int native_aks_passcode_reset(void) {
    static int cached = -2;
    if (cached == -2) {
        int mode = 0;
        unsigned value = 0;
        if (PE_parse_boot_argn("passcode-reset", &value, sizeof(value)))
            mode = (value != 0) ? 1 : 0;
        cached = mode;
    }
    return cached;
}
#ifdef SHENG_HAVE_AKS_KEYBAG_FILE
static IOLock *volatile gKeybagLock = nullptr;
static IOLock *keybag_lock_get(void) {
    IOLock *lk = __atomic_load_n(&gKeybagLock, __ATOMIC_ACQUIRE);
    if (!lk) {
        IOLock *created = IOLockAlloc();
        if (!created) return nullptr;
        IOLock *expected = nullptr;
        if (__atomic_compare_exchange_n(&gKeybagLock, &expected, created, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            lk = created;
        } else {
            IOLockFree(created);
            lk = expected;
        }
    }
    return lk;
}
static bool keybag_data_ready(void) {
    return &native_owner_data_device && &native_owner_data_stage && &native_owner_data_status &&
           native_owner_data_stage >= 4 && native_owner_data_status == 0 && native_owner_data_device != NODEV;
}
void native_aks_keybag_lock(void) {
    if (IOLock *lk = keybag_lock_get()) IOLockLock(lk);
}
void native_aks_keybag_unlock(void) {
    if (IOLock *lk = __atomic_load_n(&gKeybagLock, __ATOMIC_ACQUIRE)) IOLockUnlock(lk);
}
// Bind directly to XNU's _copyin symbol to avoid colliding with the copyin() fortify macro in libkern/copyio.h.
extern "C" int sheng_xnu_copyin(uint64_t uaddr, void *kaddr, size_t len) __asm__("_copyin") __attribute__((weak_import));
int native_aks_keybag_copyin(uint64_t uaddr, void *dst, size_t len) {
    if (!dst || len == 0) return 0;
    if (!&sheng_xnu_copyin) return 14;  // EFAULT
    return sheng_xnu_copyin(uaddr, dst, len);
}
uint64_t native_aks_keybag_now_seconds(void) {
    clock_sec_t sec = 0;
    clock_nsec_t nsec = 0;
    clock_get_system_nanotime(&sec, &nsec);
    return static_cast<uint64_t>(sec);
}
void *native_aks_keybag_alloc_scratch(size_t bytes) {
    if (!bytes || bytes > (32u * 1024u * 1024u)) return nullptr;
    return IOMallocData(bytes);
}
void native_aks_keybag_free_scratch(void *ptr, size_t bytes) {
    if (!ptr) return;
    if (bytes) {
        volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
        for (size_t i = 0; i < bytes; ++i) p[i] = 0;
    }
    IOFreeData(ptr, bytes);
}
bool native_aks_keybag_write_slot(uint32_t slotIndex, const uint8_t slotData[4096]) {
    if (!keybag_data_ready() || !slotData || slotIndex > 1u) return false;
    return unixnu::aks_keybag_file::writeSlot(native_owner_data_device, slotIndex, slotData) == 0;
}
static void native_aks_keybag_try_load(void) {
    static volatile uint32_t gKeybagLoaded = 0;
    if (__atomic_load_n(&gKeybagLoaded, __ATOMIC_ACQUIRE) != 0) return;
    if (native_aks_keybag_enabled() <= 0 || !&native_aks_keybag_load_slots || !keybag_data_ready()) return;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gKeybagLoaded, &expected, 1u, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
    // Allocate the 8 KiB dual-slot buffer off the kernel stack.
    constexpr size_t kDual = unixnu::aks_keybag::kDualSlotBytes;
    uint8_t *buf = static_cast<uint8_t *>(IOMallocData(kDual));
    if (!buf) {
        __atomic_store_n(&gKeybagLoaded, 0u, __ATOMIC_RELEASE);
        return;
    }
    memset(buf, 0, kDual);
    int err = unixnu::aks_keybag_file::loadDualSlots(native_owner_data_device, buf);
    if (err == 0 || err == ENOENT) {
        (void)native_aks_keybag_load_slots(buf, buf + unixnu::aks_keybag::kSlotSize);
    } else {
        // Any non-ENOENT error (e.g. bad permissions/device/read failure) leaves keybag uninitialized/closed.
        __atomic_store_n(&gKeybagLoaded, 2u, __ATOMIC_RELEASE);
    }
    native_aks_keybag_free_scratch(buf, kDual);
}
#endif
static void aks_publish(void) {
    // Slot 0: counters; slot 1: selector:count tokens ('e' = the last answer was an error). Slots 2-3 belong to the Data store.
    char row[48];
    unsigned used = 0;
    row[0] = 0;
    for (unsigned sel = 0; sel < SHENG_AKS_DIAG_SELECTORS; ++sel) {
        uint32_t count = __atomic_load_n(&native_aks_sel_count[sel], __ATOMIC_RELAXED);
        if (!count) continue;
        int32_t last_rc = __atomic_load_n(&native_aks_sel_rc[sel], __ATOMIC_RELAXED);
        char token[20];
        int n = snprintf(token, sizeof token, "%u:%u%s ", sel, count, last_rc ? "e" : "");
        if (n <= 0 || used + (unsigned)n > 46) break;
        memcpy(row + used, token, (size_t)n + 1);
        used += (unsigned)n;
    }
    char head[48];
    snprintf(head, sizeof head, "AKS opens=%u calls=%u",
             __atomic_load_n(&native_aks_opens, __ATOMIC_RELAXED),
             __atomic_load_n(&native_aks_calls, __ATOMIC_RELAXED));
    for (unsigned i = 0; i < 47; ++i) boot_progress_ext[0][i] = head[i] ? head[i] : ' ';
    boot_progress_ext[0][47] = 0;
    unsigned i = 0;
    for (; i < 47 && row[i]; ++i) boot_progress_ext[1][i] = row[i];
    for (; i < 47; ++i) boot_progress_ext[1][i] = ' ';
    boot_progress_ext[1][47] = 0;
}
// The identity that keys software wrapping. Optional persistent /private/var/.unixnu-aks-identity-v1 safeguard
// (aks-data-identity=1 load read-only, =2 load-or-create on the verified Data device); otherwise /chosen/unique-chip-id.
size_t native_aks_device_id(uint8_t *out, size_t capacity) {
#ifdef SHENG_HAVE_AKS_IDENTITY_FILE
    static uint8_t cachedFileId[unixnu::aks_identity::kIdentityBytes];
    static bool cachedFileValid = false;
    unsigned fileMode = 0;
    if (capacity >= unixnu::aks_identity::kIdentityBytes &&
        PE_parse_boot_argn("aks-data-identity", &fileMode, sizeof(fileMode)) && fileMode >= 1u) {
        if (!cachedFileValid && &native_owner_data_device && &native_owner_data_stage && &native_owner_data_status &&
            native_owner_data_stage >= 4 && native_owner_data_status == 0 && native_owner_data_device != NODEV) {
            uint8_t loaded[unixnu::aks_identity::kIdentityBytes] = {};
            if (unixnu::aks_identity::loadOrCreateDataIdentity(native_owner_data_device, loaded, fileMode >= 2u) == 0) {
                memcpy(cachedFileId, loaded, sizeof(cachedFileId));
                cachedFileValid = true;
            }
        }
        if (cachedFileValid) {
            memcpy(out, cachedFileId, sizeof(cachedFileId));
            return sizeof(cachedFileId);
        }
    }
#endif
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    OSData *id = chosen ? OSDynamicCast(OSData, chosen->getProperty("unique-chip-id")) : nullptr;
    size_t n = 0;
    if (id && id->getLength() >= 8 && id->getLength() <= capacity) {
        const uint8_t *bytes = static_cast<const uint8_t *>(id->getBytesNoCopy());
        bool nonzero = false;
        for (unsigned i = 0; i < id->getLength(); ++i) { out[i] = bytes[i]; nonzero |= bytes[i] != 0; }
        if (nonzero) n = id->getLength();
    }
    if (chosen) chosen->release();
    return n;
}
void native_aks_opened(void) {
    __atomic_add_fetch(&native_aks_opens, 1u, __ATOMIC_RELAXED);
#ifdef SHENG_HAVE_AKS_KEYBAG_FILE
    // Safe outside KeybagLockGuard: loads /private/var/.unixnu-aks-keybag-v1 once Data is mounted.
    native_aks_keybag_try_load();
#endif
    aks_publish();
}
extern "C" void minimal_sep_aks_audit_kernel(uint32_t aksSelector, int32_t aksRc) __attribute__((weak_import));
struct MinimalSepAcmBridgeOpsCompat {
    int32_t (*isReady)(void *ctx);
    int32_t (*copyPassphrase)(void *ctx, const uint8_t handle[16], uint8_t *outPass, size_t outCap, size_t *outLen);
    int32_t (*attachVerifiedPassphrase)(void *ctx, const uint8_t handle[16], const uint8_t *pass, size_t passLen);
};
extern "C" void minimal_sep_register_acm_bridge_kernel(const MinimalSepAcmBridgeOpsCompat *ops, void *ctx) __attribute__((weak_import));
struct MinimalSepKeybagStateCompat {
    int32_t  handle;
    uint32_t configured;
    uint32_t unlocked;
    uint32_t failedCount;
    uint32_t backoffSec;
};
extern "C" int32_t minimal_sep_query_keybag_state_kernel(int32_t handle,
                                                         MinimalSepKeybagStateCompat *outState) __attribute__((weak_import));
extern "C" int32_t minimal_sep_verify_aks_password_kernel(int32_t handle,
                                                          uint32_t aksLockState,
                                                          uint32_t isAcm,
                                                          const uint8_t *rawIn,
                                                          size_t rawLen) __attribute__((weak_import));
extern "C" int32_t minimal_acm_is_ready_kernel(void) __attribute__((weak_import));
extern "C" int32_t minimal_acm_copy_passphrase_kernel(const uint8_t handle[16], uint8_t *outPass, size_t outCap, size_t *outLen) __attribute__((weak_import));
extern "C" int32_t minimal_acm_attach_verified_passphrase_kernel(const uint8_t handle[16], const uint8_t *pass, size_t passLen) __attribute__((weak_import));
// Bind directly to XNU's _copyin symbol to avoid colliding with the copyin() fortify macro in libkern/copyio.h
// (same pattern as sheng_xnu_copyin above, but unconditional: SEP verify must work without the keybag file).
extern "C" int sheng_sep_copyin(uint64_t uaddr, void *kaddr, size_t len) __asm__("_copyin") __attribute__((weak_import));

static int32_t sheng_acm_bridge_is_ready(void *ctx) {
    (void)ctx;
    return (&minimal_acm_is_ready_kernel) ? minimal_acm_is_ready_kernel() : 0;
}
static int32_t sheng_acm_bridge_copy(void *ctx, const uint8_t handle[16], uint8_t *outPass, size_t outCap, size_t *outLen) {
    (void)ctx;
    return (&minimal_acm_copy_passphrase_kernel) ? minimal_acm_copy_passphrase_kernel(handle, outPass, outCap, outLen) : -5;
}
static int32_t sheng_acm_bridge_attach(void *ctx, const uint8_t handle[16], const uint8_t *pass, size_t passLen) {
    (void)ctx;
    return (&minimal_acm_attach_verified_passphrase_kernel) ? minimal_acm_attach_verified_passphrase_kernel(handle, pass, passLen) : -5;
}
static const MinimalSepAcmBridgeOpsCompat kShengAcmBridgeOps = {
    sheng_acm_bridge_is_ready,
    sheng_acm_bridge_copy,
    sheng_acm_bridge_attach
};

static void sheng_ensure_sep_acm_bridge(void) {
    static volatile uint32_t registered = 0;
    if (&minimal_sep_register_acm_bridge_kernel &&
        __atomic_exchange_n(&registered, 1u, __ATOMIC_ACQ_REL) == 0) {
        minimal_sep_register_acm_bridge_kernel(&kShengAcmBridgeOps, nullptr);
    }
}

void native_aks_query_sep_state(int32_t handle, uint32_t *outFailedCount, uint32_t *outBackoffSec) {
    if (outFailedCount) *outFailedCount = 0;
    if (outBackoffSec) *outBackoffSec = 0;
    unsigned sepMode = 0;
    if (!PE_parse_boot_argn("sep", &sepMode, sizeof(sepMode)) || sepMode < 3) return;
    if (!&minimal_sep_query_keybag_state_kernel) return;
    MinimalSepKeybagStateCompat st{};
    int32_t rc = minimal_sep_query_keybag_state_kernel(handle, &st);
    if (rc != 0 || (handle == 0 && st.configured == 0)) {
        /* macOS device-state queries pass system handle 0 while local user passcode lives in keybag 3. */
        MinimalSepKeybagStateCompat st3{};
        if (minimal_sep_query_keybag_state_kernel(3, &st3) == 0 && st3.configured != 0) {
            st = st3;
            rc = 0;
        }
    }
    if (rc == 0) {
        if (outFailedCount) *outFailedCount = st.failedCount;
        if (outBackoffSec) *outBackoffSec = st.backoffSec;
    }
}

int32_t native_aks_verify_password(const uint64_t *scalars, uint32_t scalarCount,
                                   const void *structIn, size_t structInSize) {
    unsigned sepMode = 0;
    PE_parse_boot_argn("sep", &sepMode, sizeof(sepMode));

    const uint64_t s0 = (scalars && scalarCount > 0) ? scalars[0] : 0;
    const uint64_t s1 = (scalars && scalarCount > 1) ? scalars[1] : 0;
    const uint64_t s2 = (scalars && scalarCount > 2) ? scalars[2] : 0;
    const uint64_t s3 = (scalars && scalarCount > 3) ? scalars[3] : 0;
    const uint64_t s4 = (scalars && scalarCount > 4) ? scalars[4] : 0;

    static volatile uint32_t verifyLogs = 0;
    const uint32_t logNo = __atomic_add_fetch(&verifyLogs, 1u, __ATOMIC_RELAXED);
    if (logNo <= 32) {
        IOLog("SHENG AKS: verify_password sep=%u scIn=%u h=%lld f=0x%llx ptr=0x%llx len=%llu acm=%llu stIn=%zu\n",
              sepMode, scalarCount, (long long)s0, (unsigned long long)s1,
              (unsigned long long)s2, (unsigned long long)s3, (unsigned long long)s4, structInSize);
    }

    if (sepMode < 3) {
        return (int32_t)kIOReturnUnsupported;
    }

    sheng_ensure_sep_acm_bridge();

    uint8_t buf[512];
    size_t len = 0;
    if (structIn && structInSize > 0) {
        if (structInSize > sizeof(buf)) return (int32_t)kIOReturnBadArgument;
        memcpy(buf, structIn, structInSize);
        len = structInSize;
    } else if (scalarCount >= 4 && s2 != 0 && s3 > 0) {
        if (s3 > sizeof(buf)) return (int32_t)kIOReturnBadArgument;
        if (!&sheng_sep_copyin || sheng_sep_copyin(s2, buf, (size_t)s3) != 0) {
            volatile uint8_t *vp = buf;
            for (size_t i = 0; i < sizeof(buf); ++i) vp[i] = 0;
            return (int32_t)kIOReturnBadArgument;
        }
        len = (size_t)s3;
    }

    int32_t vrc = (&minimal_sep_verify_aks_password_kernel)
                      ? minimal_sep_verify_aks_password_kernel((int32_t)s0, native_aks_lock_state(),
                                                               (uint32_t)(s4 != 0),
                                                               len > 0 ? buf : nullptr, len)
                      : (int32_t)kIOReturnUnsupported;

    if (logNo <= 32) {
        static const uint8_t kAcmMagic[8] = { 'U', 'K', 'E', 'A', 'C', 'M', 0x01u, 0x00u };
        uint32_t pCnt = 0, s0Len = 0, s1Len = 0;
        unsigned s0Acm = 0, s1Acm = 0, eq = 0;
        if (len >= 8) {
            memcpy(&pCnt, buf, 4);
            memcpy(&s0Len, buf + 4, 4);
            if (s0Len >= 16u && 8u + (size_t)s0Len <= len) {
                s0Acm = (memcmp(buf + 8u, kAcmMagic, sizeof(kAcmMagic)) == 0) ? 1u : 0u;
            }
            size_t s1Hdr = 8u + (((size_t)s0Len + 3u) & ~(size_t)3u);
            if (pCnt >= 2u && s0Len <= 256u && s1Hdr + 4u <= len) {
                memcpy(&s1Len, buf + s1Hdr, 4);
                if (s1Len >= 16u && s1Hdr + 4u + (size_t)s1Len <= len) {
                    s1Acm = (memcmp(buf + s1Hdr + 4u, kAcmMagic, sizeof(kAcmMagic)) == 0) ? 1u : 0u;
                    if (s0Len == s1Len && s0Len == 16u && 8u + 16u <= len) {
                        eq = (memcmp(buf + 8u, buf + s1Hdr + 4u, 16u) == 0) ? 1u : 0u;
                    }
                }
            }
        }
        IOLog("SHENG AKS: verify_password meta cnt=%u s0=%u(acm=%u) s1=%u(acm=%u) eq=%u rc=%d\n",
              pCnt, s0Len, s0Acm, s1Len, s1Acm, eq, vrc);
    }

    volatile uint8_t *vp = buf;
    for (size_t i = 0; i < sizeof(buf); ++i) vp[i] = 0;
    return vrc;
}

void native_aks_call(uint32_t selector, int32_t result) {
    __atomic_add_fetch(&native_aks_calls, 1u, __ATOMIC_RELAXED);
    uint32_t count = 0;
    if (selector < SHENG_AKS_DIAG_SELECTORS) {
        count = __atomic_add_fetch(&native_aks_sel_count[selector], 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&native_aks_sel_rc[selector], result, __ATOMIC_RELAXED);
    } else {
        __atomic_add_fetch(&native_aks_overflow_calls, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&native_aks_last_overflow_sel, selector, __ATOMIC_RELAXED);
    }
    if ((selector != 10u && selector != 11u) || count == 1u || result != 0)
        aks_publish();
}
void native_aks_call_detail(uint32_t selector, uint32_t scalar_in_count, uint64_t scalar_in0, int32_t result) {
    int32_t bag = 0;
    if (scalar_in_count >= 1) {
        uint32_t low = static_cast<uint32_t>(scalar_in0);
        memcpy(&bag, &low, sizeof bag);
        if (bag < -3 && bag != -6) {
            __atomic_add_fetch(&native_aks_user_calls, 1u, __ATOMIC_RELAXED);
            if (selector < SHENG_AKS_DIAG_SELECTORS) {
                __atomic_add_fetch(&native_aks_user_sel_count[selector], 1u, __ATOMIC_RELAXED);
                __atomic_store_n(&native_aks_user_sel_rc[selector], result, __ATOMIC_RELAXED);
            }
        }
    }
    // Keep high-frequency key wrap/unwrap traffic (10, 11) out of the 32-slot recent ring so state/auth calls stay visible.
    if (selector != 10u && selector != 11u) {
        const uint32_t seq = __atomic_add_fetch(&native_aks_ring_seq, 1u, __ATOMIC_RELAXED);
        struct sheng_aks_ring_entry *slot = &native_aks_ring[(seq - 1u) & (SHENG_AKS_DIAG_RING - 1u)];
        __atomic_store_n(&slot->seq, 0u, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQ_REL);
        const int32_t pid = &proc_selfpid ? proc_selfpid() : 0;
        __atomic_store_n(&slot->pid, pid, __ATOMIC_RELAXED);
        __atomic_store_n(&slot->selector, selector, __ATOMIC_RELAXED);
        __atomic_store_n(&slot->in_count, scalar_in_count, __ATOMIC_RELAXED);
        __atomic_store_n(&slot->in0_i32, scalar_in_count ? bag : 0, __ATOMIC_RELAXED);
        __atomic_store_n(&slot->rc, result, __ATOMIC_RELAXED);
        __atomic_store_n(&slot->seq, seq, __ATOMIC_RELEASE);
    }
}
uint32_t native_aks_caller_uid(void) { return kauth_getuid(); }
int native_aks_caller_is_lastatus(void) {
    char name[32] = {};
    proc_selfname(name, sizeof name);
    static const char wanted[] = "lastatus";
    for (size_t i = 0; i < sizeof wanted; ++i)
        if (name[i] != wanted[i]) return 0;
    return 1;
}
static void native_keyevents_probe(void) {
    unsigned enabled = 0, original = 0;
    if (!PE_parse_boot_argn("offline-key-events", &enabled, sizeof(enabled)) || enabled != 1 ||
        native_keyevents_stage) return;
    native_keyevents_stage = 1;
    PE_parse_boot_argn("offline-keystore", &original, sizeof(original));
    native_keyevents_status = kIOReturnNotPermitted;
    // An explicit plane requires a path without a second plane prefix.
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    if (!chosen) { native_keyevents_status = kIOReturnNoDevice; return; }
    OSData *data = chosen ? OSDynamicCast(OSData, chosen->getProperty("ephemeral-storage")) : nullptr;
    uint32_t ephemeral = 0;
    if (data && data->getLength() == sizeof(ephemeral))
        memcpy(&ephemeral, data->getBytesNoCopy(), sizeof(ephemeral));
    OSSafeReleaseNULL(chosen);
    // A persistent Data store (no ephemeral-storage) still has no SEP: aks keeps the owned service for it.
    if ((ephemeral != 1 && !native_aks_state_enabled()) || original) return;
    const OSSymbol *name = OSSymbol::withCString("AppleKeyStore");
    bool absent = name && !OSMetaClass::getMetaClassWithName(name);
    OSSafeReleaseNULL(name);
    if (!absent) return;
    IOService *provider = IOService::getResourceService();
    if (!provider) return;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return;
    native_keyevents_static_init();
    native_keyevents_status = OSMetaClass::postModLoad(handle);
    if (native_keyevents_status) return;
    native_keyevents_stage = 2;
    IOService *service = native_keyevents_allocate();
    bool initialized = service && service->init();
    bool attached = initialized && service->attach(provider);
    bool started = attached && service->start(provider);
    if (!started) {
        if (attached) service->detach(provider);
        OSSafeReleaseNULL(service);
        native_keyevents_status = kIOReturnError;
        return;
    }
    native_keyevents_service = (uintptr_t)service;
    native_keyevents_status = kIOReturnSuccess;
    native_keyevents_stage = 3;
}
volatile uint32_t native_keystore_stage;
volatile int native_keystore_load_status = -1;
volatile uint64_t native_keystore_service;
volatile uint32_t native_keystore_class_size;
__attribute__((noinline)) void native_keystore_checkpoint(void) {
    __asm__ volatile("" ::: "memory");
}
void native_keystore_probe(void) {
    native_keyevents_probe();
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("offline-keystore", &enabled, sizeof(enabled)) || enabled != 1 ||
        native_keystore_stage) return;
    native_keystore_stage = 1;
    native_keystore_load_status = OSKext::loadKextWithIdentifier(
        "com.apple.driver.AppleSEPKeyStore", true, false,
        kOSKextExcludeNone, kOSKextExcludeNone, nullptr);
    native_keystore_stage = 2;
    if (!native_keystore_load_status) {
        OSDictionary *matching = IOService::serviceMatching("AppleKeyStore");
        IOService *service = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
        native_keystore_service = (uintptr_t)service;
        if (service) native_keystore_class_size = service->getMetaClass()->getClassSize();
        OSSafeReleaseNULL(service);
        OSSafeReleaseNULL(matching);
    }
    native_keystore_stage = 3;
    native_keystore_checkpoint();
}
}
