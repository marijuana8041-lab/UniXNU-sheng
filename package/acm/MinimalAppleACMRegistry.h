/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * MinimalAppleACMRegistry.h — Pure C command auditor & context table skeleton
 * for MinimalAppleACM (zero XNU dependencies; unit-testable on Linux host).
 *
 * Modified 2027-01-01 (security audit fixes, see SECURITY-FIXES.md):
 * CSPRNG-injected random handles/seeds, per-caller UID authorization,
 * fail-closed policy allowlist, TTL on all credential read paths,
 * no plaintext retention after verification, redacted audit records.
 * Original copyright/license retained; see LICENSE.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "MinimalAppleACMAbi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MINIMAL_ACM_MAX_AUDIT_ENTRIES 64u
#define MINIMAL_ACM_MAX_CONTEXTS      256u
#define MINIMAL_ACM_MAX_CTX_DATA      8u
#define MINIMAL_ACM_MAX_CTX_DATA_LEN  256u
#define MINIMAL_ACM_MAX_ENV_VARS      16u
#define MINIMAL_ACM_MAX_ENV_LEN       128u
/* Audit records keep only the 8-byte command header. Bytes 8..23 of a
 * handle-bearing command are the full 16-byte context handle and must
 * never be stored or published (IORegistry / logs). */
#define MINIMAL_ACM_AUDIT_HEX_BYTES   8u
#define MINIMAL_ACM_CRED_TTL_SECONDS  300u /* 5-minute monotonic reuse TTL for verified passphrase */
/* Max UIDs authorized on one context (creator + enrolled via external form). */
#define MINIMAL_ACM_MAX_ACL_UIDS      4u
/* Per-UID cap for non-privileged creators (context-table DoS bound). */
#define MINIMAL_ACM_MAX_CONTEXTS_PER_UID 64u

/*
 * CSPRNG source injected by the platform layer (kernel: read_random();
 * host tests: getentropy()). Must fill `len` bytes with cryptographically
 * secure random data and return true, or return false on failure.
 * Handle/seed generation fails closed when no RNG is registered or the
 * RNG fails — there is deliberately no weak fallback.
 */
typedef bool (*MinimalACMRngFn)(void *ctx, uint8_t *out, size_t len);

/*
 * Identity of the user-client caller, captured by the IOKit layer from the
 * owning task (never from user-supplied command bytes).
 *   valid      — identity was successfully determined; invalid callers are
 *                denied all mode>=3 context/env-write commands.
 *   privileged — effective UID 0 (coreauthd/authd/securityd class daemons).
 */
typedef struct MinimalACMCaller {
    uint32_t pid;
    uint32_t uid;
    bool     privileged;
    bool     valid;
} MinimalACMCaller;

typedef struct MinimalACMAuditEntry {
    uint8_t  command;
    uint32_t version;
    uint32_t lastInSize;
    uint32_t lastOutSize;
    uint32_t lastFlags;
    uint32_t hitCount;
    uint8_t  firstHex[MINIMAL_ACM_AUDIT_HEX_BYTES]; /* header only, never handle/data */
    uint8_t  firstHexLen;
    bool     used;
} MinimalACMAuditEntry;

typedef struct MinimalACMContextDataSlot {
    uint32_t dataType;
    uint32_t len;
    uint8_t  bytes[MINIMAL_ACM_MAX_CTX_DATA_LEN];
    bool     inUse;
} MinimalACMContextDataSlot;

typedef struct MinimalACMContextSlot {
    uint64_t                  handleId; /* internal monotonic id, NOT encoded in handleBytes */
    uint8_t                   handleBytes[MINIMAL_ACM_HANDLE_SIZE]; /* 128-bit CSPRNG bearer handle */
    uint32_t                  ownerPid;
    uint32_t                  ownerUid;
    bool                      ownerPrivileged; /* created by a privileged (uid 0) daemon */
    uint32_t                  aclUids[MINIMAL_ACM_MAX_ACL_UIDS];
    uint8_t                   aclCount;
    uint32_t                  flags;
    uint32_t                  credTypesMask;
    uint64_t                  verifiedAtSec; /* monotonic uptime seconds when SEP attached verified cred; 0 = not verified */
    uint64_t                  credSetAtSec;  /* monotonic time dt=1/dt=7 candidate was set; 0 = unknown */
    bool                      inUse;
    MinimalACMContextDataSlot data[MINIMAL_ACM_MAX_CTX_DATA];
} MinimalACMContextSlot;

typedef struct MinimalACMEnvSlot {
    uint32_t varId;
    uint32_t len;
    uint8_t  bytes[MINIMAL_ACM_MAX_ENV_LEN];
    bool     inUse;
} MinimalACMEnvSlot;

typedef struct MinimalACMRegistry {
    uint32_t              totalPerformCommands;
    uint32_t              totalDoubleClicks;
    uint32_t              totalLogLevelQueries;
    uint32_t              auditUniqueCount;
    uint32_t              auditTotalCount;
    uint64_t              loggingLevel;
    uint64_t              doubleClickCount;
    uint64_t              nextHandleId;
    MinimalACMRngFn       rng;
    void                 *rngCtx;
    MinimalACMAuditEntry  audit[MINIMAL_ACM_MAX_AUDIT_ENTRIES];
    MinimalACMContextSlot contexts[MINIMAL_ACM_MAX_CONTEXTS];
    MinimalACMEnvSlot     envVars[MINIMAL_ACM_MAX_ENV_VARS];
} MinimalACMRegistry;

void minimal_acm_registry_init(MinimalACMRegistry *reg);

/* Register the platform CSPRNG. Required before any context creation. */
void minimal_acm_registry_set_rng(MinimalACMRegistry *reg,
                                  MinimalACMRngFn rng,
                                  void *rngCtx);

/*
 * Handle selector 0 (extPerformCommand) with caller identity.
 * `nowSec` is monotonic uptime seconds and must be non-zero in mode>=3
 * for credential TTL enforcement (0 = unknown time; verified reuse and
 * credential reads then fail closed).
 *
 * Authorization (mode>=3):
 *   - Context creation: any valid caller; context is bound to caller UID.
 *   - Handle-bearing commands: privileged caller, or caller UID on the
 *     context ACL (creator UID, plus UIDs enrolled via
 *     CreateWithExternalForm on a privileged-daemon-created context).
 *   - GetData dt=1 (plaintext passphrase) / dt=7 (encrypted transport
 *     blob): privileged callers only.
 *   - SetData dt=13/14 (transport seed): privileged callers only; seeds
 *     are CSPRNG-generated by the driver, never client-chosen.
 *   - SetEnvVar: privileged callers only.
 */
int32_t minimal_acm_registry_perform_command_caller(MinimalACMRegistry *reg,
                                                    uint32_t mode,
                                                    uint64_t nowSec,
                                                    MinimalACMCaller caller,
                                                    const void *inBuf,
                                                    size_t inSize,
                                                    void *outBuf,
                                                    size_t *inOutSize,
                                                    uint32_t ioFlags,
                                                    MinimalACMCommandHeader *outHdr,
                                                    bool *shouldLog,
                                                    uint32_t *hitCount,
                                                    bool *isNewEntry);

/*
 * Legacy entry points without caller identity. Kept for audit-only mode
 * and ABI compatibility; in mode>=3 they fail closed (invalid caller).
 * The IOKit layer must use minimal_acm_registry_perform_command_caller().
 */
int32_t minimal_acm_registry_perform_command_ex(MinimalACMRegistry *reg,
                                                uint32_t mode,
                                                uint64_t nowSec,
                                                const void *inBuf,
                                                size_t inSize,
                                                void *outBuf,
                                                size_t *inOutSize,
                                                uint32_t ioFlags,
                                                MinimalACMCommandHeader *outHdr,
                                                bool *shouldLog,
                                                uint32_t *hitCount,
                                                bool *isNewEntry);
int32_t minimal_acm_registry_perform_command(MinimalACMRegistry *reg,
                                             uint32_t mode,
                                             const void *inBuf,
                                             size_t inSize,
                                             void *outBuf,
                                             size_t *inOutSize,
                                             uint32_t ioFlags,
                                             MinimalACMCommandHeader *outHdr,
                                             bool *shouldLog,
                                             uint32_t *hitCount,
                                             bool *isNewEntry);

/*
 * Format the in-memory audit table into a compact human-readable string
 * suitable for publishing in IORegistry (`MinimalACMAudit`). Contains
 * only opcode/version/sizes/flags/hit counts and the 8-byte command
 * header — never context handles or credential data.
 * Returns number of bytes written (excluding NUL).
 */
size_t minimal_acm_registry_format_audit(const MinimalACMRegistry *reg,
                                         char *buf,
                                         size_t bufSize);

/* Selector 1 (extDoubleClick): returns current double-click state/counter. */
uint64_t minimal_acm_registry_query_double_click(MinimalACMRegistry *reg);

/* Selector 2 (extGetLoggingLevel): returns current ACM logging level. */
uint64_t minimal_acm_registry_get_logging_level(MinimalACMRegistry *reg);

/*
 * In-memory context handle helpers (in-kernel / test use).
 * Handles are 128-bit CSPRNG values; creation fails if no RNG is
 * registered. `ownerUid` binds the context ACL to the creating UID.
 */
uint64_t minimal_acm_context_create(MinimalACMRegistry *reg,
                                    uint32_t ownerPid,
                                    uint32_t ownerUid,
                                    uint32_t flags);
bool minimal_acm_context_create_bytes(MinimalACMRegistry *reg,
                                      uint32_t ownerPid,
                                      uint32_t ownerUid,
                                      bool ownerPrivileged,
                                      uint32_t flags,
                                      uint8_t outHandle[MINIMAL_ACM_HANDLE_SIZE]);
bool minimal_acm_context_exists(const MinimalACMRegistry *reg, uint64_t handleId);
bool minimal_acm_context_exists_bytes(const MinimalACMRegistry *reg,
                                      const uint8_t handle[MINIMAL_ACM_HANDLE_SIZE]);
bool minimal_acm_context_delete(MinimalACMRegistry *reg, uint64_t handleId);
bool minimal_acm_context_delete_bytes(MinimalACMRegistry *reg,
                                      const uint8_t handle[MINIMAL_ACM_HANDLE_SIZE]);
uint32_t minimal_acm_context_active_count(const MinimalACMRegistry *reg);

/*
 * In-kernel companion bridge helpers (e.g. for MinimalAppleSEP / AppleKeyStore).
 * These are trusted in-kernel interfaces, not reachable from user space;
 * the IOKit layer must not expose them to user clients.
 *   - copy_passphrase_ex: reads the candidate passphrase (dt=1 plaintext
 *     set by the client, or dt=7 transport blob decrypted with the dt=13
 *     seed) for verification. Enforces credential TTL at `nowSec`:
 *     expired verified/candidate credentials are wiped and denied.
 *   - attach_verified_passphrase_ex: marks the context verified
 *     (credTypesMask + verifiedAtSec) WITHOUT retaining the plaintext:
 *     any dt=1 slot is wiped; only the dt=7 ciphertext (if present) is
 *     kept so a privileged re-verification remains possible within TTL.
 *     `nowSec` must be non-zero.
 */
int32_t minimal_acm_context_copy_passphrase_ex(MinimalACMRegistry *reg,
                                               const uint8_t handle[MINIMAL_ACM_HANDLE_SIZE],
                                               uint64_t nowSec,
                                               uint8_t *outPass,
                                               size_t outCap,
                                               size_t *outLen);
int32_t minimal_acm_context_copy_passphrase(const MinimalACMRegistry *reg,
                                            const uint8_t handle[MINIMAL_ACM_HANDLE_SIZE],
                                            uint8_t *outPass,
                                            size_t outCap,
                                            size_t *outLen);
int32_t minimal_acm_context_attach_verified_passphrase_ex(MinimalACMRegistry *reg,
                                                          const uint8_t handle[MINIMAL_ACM_HANDLE_SIZE],
                                                          const uint8_t *pass,
                                                          size_t passLen,
                                                          uint64_t nowSec);
int32_t minimal_acm_context_attach_verified_passphrase(MinimalACMRegistry *reg,
                                                       const uint8_t handle[MINIMAL_ACM_HANDLE_SIZE],
                                                       const uint8_t *pass,
                                                       size_t passLen);

#ifdef __cplusplus
}
#endif
