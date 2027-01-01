/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * minimal_acm_host_test.c — Linux host unit tests for MinimalAppleACMAbi
 * and MinimalAppleACMRegistry.
 * Modified 2027-01-01: caller/RNG harness + security-fix regression tests.
 *
 * Build & run:
 *   cc -std=c11 -Wall -Wextra -Werror -I.. \
 *      minimal_acm_host_test.c ../MinimalAppleACMRegistry.c \
 *      -o /tmp/minimal_acm_host_test && /tmp/minimal_acm_host_test
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h> /* getentropy() host CSPRNG for tests */

#include "MinimalAppleACMAbi.h"
#include "MinimalAppleACMRegistry.h"

/* ---- Test harness: CSPRNG + caller identities (2027-01-01 fixes) ---- */
static bool test_rng(void *ctx, uint8_t *out, size_t len) {
    (void)ctx;
    return getentropy(out, len) == 0;
}

static void init_reg(MinimalACMRegistry *reg) {
    minimal_acm_registry_init(reg);
    minimal_acm_registry_set_rng(reg, test_rng, NULL);
}

static const MinimalACMCaller kUser  = { 1001u, 501u, false, true };
static const MinimalACMCaller kUser2 = { 1002u, 502u, false, true };
static const MinimalACMCaller kRoot  = { 200u, 0u, true, true };
#define TEST_NOW 1000u

/* Default perform: ordinary user uid=501 at t=1000, legacy arg shape. */
static int32_t perform_user(MinimalACMRegistry *reg, uint32_t mode,
                            const void *in, size_t inSize,
                            void *out, size_t *outSize, uint32_t flags,
                            MinimalACMCommandHeader *hdr, bool *log,
                            uint32_t *hits, bool *isNew) {
    return minimal_acm_registry_perform_command_caller(
        reg, mode, TEST_NOW, kUser, in, inSize, out, outSize, flags,
        hdr, log, hits, isNew);
}
static int32_t perform_root(MinimalACMRegistry *reg, uint32_t mode,
                            const void *in, size_t inSize,
                            void *out, size_t *outSize, uint32_t flags,
                            MinimalACMCommandHeader *hdr, bool *log,
                            uint32_t *hits, bool *isNew) {
    return minimal_acm_registry_perform_command_caller(
        reg, mode, TEST_NOW, kRoot, in, inSize, out, outSize, flags,
        hdr, log, hits, isNew);
}

static void test_abi_layout(void) {
    assert(sizeof(MinimalACMCommandHeader) == MINIMAL_ACM_MIN_COMMAND_SIZE);
    assert(sizeof(MinimalACMCommandHeader) == 8);
    assert(offsetof(MinimalACMCommandHeader, version) == 0);
    assert(offsetof(MinimalACMCommandHeader, command) == 4);
    assert(sizeof(MinimalACMResponseHeader) == 8);
    assert(offsetof(MinimalACMResponseHeader, status) == 0);
    assert(offsetof(MinimalACMResponseHeader, payloadLen) == 4);
    assert(kMinimalACMSelectorCount == 3);
}

static void test_perform_command_audit_and_bounds(void) {
    MinimalACMRegistry reg;
    init_reg(&reg);

    uint8_t tiny[4] = {1, 2, 3, 4};
    uint8_t outBuf[32];
    size_t outSize = sizeof(outBuf);
    MinimalACMCommandHeader hdr;
    bool shouldLog = false;
    bool isNewEntry = false;
    uint32_t hits = 0;

    /* Reject < 8 byte input matching _validateCommand */
    int32_t rc = perform_user(
        &reg, 2u, tiny, sizeof(tiny), outBuf, &outSize, 0u,
        &hdr, &shouldLog, &hits, &isNewEntry);
    assert(rc == kMinimalACMStatusInvalidParam);
    assert(reg.totalPerformCommands == 0);
    assert(!shouldLog && !isNewEntry);

    /* Mode 2 (pure audit): valid 16-byte command stays fail-closed with -5 and outSize=0 */
    uint8_t req[16];
    memset(req, 0, sizeof(req));
    MinimalACMCommandHeader inHdr = { .version = 0x53435244u, .command = 0x11u, .reserved = {0, 0, 2} };
    memcpy(req, &inHdr, sizeof(inHdr));

    outSize = sizeof(outBuf);
    rc = perform_user(
        &reg, 2u, req, sizeof(req), outBuf, &outSize, kMinimalACMFlagOutDescriptor,
        &hdr, &shouldLog, &hits, &isNewEntry);
    assert(rc == kMinimalACMStatusNotSupported);
    assert(hdr.version == 0x53435244u && hdr.command == 0x11u);
    assert(shouldLog && isNewEntry);
    assert(hits == 1u);
    assert(reg.totalPerformCommands == 1u);
    assert(reg.auditUniqueCount == 1u);
    assert(outSize == 0u);

    /* Rate-limit check: hits 2..8 log, hit 9 suppressed, hit 64 logs */
    for (uint32_t i = 2; i <= 64; ++i) {
        outSize = sizeof(outBuf);
        rc = perform_user(
            &reg, 2u, req, sizeof(req), outBuf, &outSize, kMinimalACMFlagOutDescriptor,
            &hdr, &shouldLog, &hits, &isNewEntry);
        assert(rc == kMinimalACMStatusNotSupported);
        assert(!isNewEntry);
        assert(hits == i);
        if (i <= 8 || i == 64) {
            assert(shouldLog);
        } else {
            assert(!shouldLog);
        }
    }
    assert(reg.auditUniqueCount == 1u);
    assert(reg.auditTotalCount == 64u);

    /* Format audit table for IORegistry persistence */
    char formatted[512];
    size_t flen = minimal_acm_registry_format_audit(&reg, formatted, sizeof(formatted));
    assert(flen > 0);
    assert(strstr(formatted, "cmd=0x11") != NULL);
    assert(strstr(formatted, "flg=2") != NULL);
    assert(strstr(formatted, "hits=64") != NULL);
}

static void test_mode3_context_lifecycle(void) {
    MinimalACMRegistry reg;
    init_reg(&reg);

    MinimalACMCommandHeader hdr;
    bool shouldLog = false, isNew = false;
    uint32_t hits = 0;

    /* 1) cmd=0x16 feature probe: in=9, out=1 -> ok */
    uint8_t probeReq[9] = { 0x44, 0x52, 0x43, 0x53, 0x16, 0x00, 0x00, 0x02, 0x02 };
    uint8_t probeOut[1] = { 0xff };
    size_t probeOutSz = sizeof(probeOut);
    int32_t rc = perform_user(
        &reg, 3u, probeReq, sizeof(probeReq), probeOut, &probeOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess);
    assert(probeOutSz == 1u && probeOut[0] == 0u);

    /* 2) cmd=0x24 ACMContextCreate: in=8, out=21 -> 16B handle + 1B flag + 4B info */
    uint8_t createReq[8] = { 0x44, 0x52, 0x43, 0x53, 0x24, 0x00, 0x00, 0x02 };
    uint8_t createOut[21];
    memset(createOut, 0, sizeof(createOut));
    size_t createOutSz = sizeof(createOut);
    rc = perform_user(
        &reg, 3u, createReq, sizeof(createReq), createOut, &createOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess);
    assert(createOutSz == 21u);
    /* Handle is 128-bit CSPRNG: no fixed magic prefix. */
    assert(memcmp(createOut, "UKEACM", 6) != 0);
    assert(createOut[16] == 0u && createOut[17] == 1u);
    assert(minimal_acm_context_active_count(&reg) == 1u);
    assert(minimal_acm_context_exists_bytes(&reg, createOut));

    /* 2b) cmd=0x13 context activate/check: in=24, out=0 -> ok */
    uint8_t actReq[24];
    uint8_t actHdr[8] = { 0x44, 0x52, 0x43, 0x53, 0x13, 0x00, 0x00, 0x02 };
    memcpy(actReq, actHdr, 8);
    memcpy(actReq + 8, createOut, 16);
    size_t actOutSz = 0;
    rc = perform_user(
        &reg, 3u, actReq, sizeof(actReq), NULL, &actOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess);

    /* 2c) cmd=0x03 VerifyPolicy: in=66, out=4096 -> 20B (satisfied=0 + 16B leaf req) */
    uint8_t polReq[66];
    memset(polReq, 0, sizeof(polReq));
    uint8_t polHdr[8] = { 0x44, 0x52, 0x43, 0x53, 0x03, 0x00, 0x00, 0x02 };
    memcpy(polReq, polHdr, 8);
    memcpy(polReq + 8, createOut, 16);
    uint8_t polOut[64];
    memset(polOut, 0xff, sizeof(polOut));
    size_t polOutSz = sizeof(polOut);
    rc = perform_user(
        &reg, 3u, polReq, sizeof(polReq), polOut, &polOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess);
    assert(polOutSz == MINIMAL_ACM_VERIFY_POLICY_OUTSIZE);
    assert(polOut[0] == 0u && polOut[1] == 0u && polOut[2] == 0u && polOut[3] == 0u);
    assert(polOut[4] == 1u);

    /* 2d) cmd=0x29 GetData (credentialEncodingSeed, dynamic type=13):
     *   Call 1: p[28]=1 (getSizeOnly), out=4 -> 4-byte LE length (32)
     *   Call 2: p[28]=0, out=16384 (outDesc) -> 32-byte deterministic seed
     *   Property query (propertyId != 0) or unset non-dynamic type -> NotFound
     */
    uint8_t getReq[33];
    memset(getReq, 0, sizeof(getReq));
    uint8_t getHdr[8] = { 0x44, 0x52, 0x43, 0x53, 0x29, 0x00, 0x00, 0x02 };
    memcpy(getReq, getHdr, 8);
    memcpy(getReq + 8, createOut, 16);
    getReq[24] = 13u; /* dataType = 13 (dynamic seed generator) */
    getReq[28] = 1u;  /* getSizeOnly = 1 */
    uint8_t lenBuf[4] = {0};
    size_t getOutSz = sizeof(lenBuf);
    rc = perform_user(
        &reg, 3u, getReq, sizeof(getReq), lenBuf, &getOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess && getOutSz == 4u);
    uint32_t reportedLen = (uint32_t)lenBuf[0] | ((uint32_t)lenBuf[1] << 8) |
                           ((uint32_t)lenBuf[2] << 16) | ((uint32_t)lenBuf[3] << 24);
    assert(reportedLen == 32u);

    /* Large descriptor buffer (16384 B) with getSizeOnly=0 must return 32B seed */
    getReq[28] = 0u;
    static uint8_t bigOut[16384];
    size_t bigOutSz = sizeof(bigOut);
    rc = perform_user(
        &reg, 3u, getReq, sizeof(getReq), bigOut, &bigOutSz, kMinimalACMFlagOutDescriptor,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess && bigOutSz == 32u);

    /* Repeat read returns identical cached seed */
    uint8_t seed2[32] = {0};
    getOutSz = sizeof(seed2);
    rc = perform_user(
        &reg, 3u, getReq, sizeof(getReq), seed2, &getOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess && getOutSz == 32u && memcmp(bigOut, seed2, 32) == 0);

    /* Property query (propertyId = 1 in upper 16 bits) must return NotFound */
    getReq[24] = 7u;
    getReq[26] = 1u; /* propertyId = 1 */
    getOutSz = sizeof(seed2);
    rc = perform_root(
        &reg, 3u, getReq, sizeof(getReq), seed2, &getOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusNotFound && getOutSz == 0u);
    getReq[26] = 0u;

    /* Unset non-dynamic type=7 must return NotFound before SetData */
    getOutSz = sizeof(seed2);
    rc = perform_root(
        &reg, 3u, getReq, sizeof(getReq), seed2, &getOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusNotFound && getOutSz == 0u);

    /* 2d-ext) cmd=0x25 CreateWithExternalForm: in=24, out=9 -> valid=1, flag=0, info=1 */
    uint8_t extReq[24];
    uint8_t extHdr[8] = { 0x44, 0x52, 0x43, 0x53, 0x25, 0x00, 0x00, 0x02 };
    memcpy(extReq, extHdr, 8);
    memcpy(extReq + 8, createOut, 16);
    uint8_t extOut[9] = {0};
    size_t extOutSz = sizeof(extOut);
    rc = perform_user(
        &reg, 3u, extReq, sizeof(extReq), extOut, &extOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess && extOutSz == 9u);
    assert(extOut[0] == 1u && extOut[4] == 0u && extOut[5] == 1u);

    /* 2d-cred) cmd=0x04 ContainsCredentialTypeEx: in=32, out=4 -> present=0 (fail-closed) */
    uint8_t credQReq[32];
    memset(credQReq, 0, sizeof(credQReq));
    uint8_t credQHdr[8] = { 0x44, 0x52, 0x43, 0x53, 0x04, 0x00, 0x00, 0x02 };
    memcpy(credQReq, credQHdr, 8);
    memcpy(credQReq + 8, createOut, 16);
    credQReq[24] = 2u; /* credType = 2 (password) */
    uint8_t credQOut[4] = { 0xff, 0xff, 0xff, 0xff };
    size_t credQOutSz = sizeof(credQOut);
    rc = perform_user(
        &reg, 3u, credQReq, sizeof(credQReq), credQOut, &credQOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess && credQOutSz == 4u);
    assert(credQOut[0] == 0u && credQOut[1] == 0u && credQOut[2] == 0u && credQOut[3] == 0u);

    /* 2e) cmd=0x28 SetData + GetData round-trip: type=7, len=13 (in=45, out=0) */
    uint8_t setReq[45];
    memset(setReq, 0, sizeof(setReq));
    uint8_t setHdr[8] = { 0x44, 0x52, 0x43, 0x53, 0x28, 0x00, 0x00, 0x02 };
    memcpy(setReq, setHdr, 8);
    memcpy(setReq + 8, createOut, 16);
    setReq[24] = 7u;  /* dataType = 7 */
    setReq[28] = 13u; /* dataLen = 13 */
    for (uint8_t i = 0; i < 13u; ++i) setReq[32 + i] = (uint8_t)(0xa0u + i);
    size_t setOutSz = 0;
    rc = perform_user(
        &reg, 3u, setReq, sizeof(setReq), NULL, &setOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess);

    getReq[24] = 7u;
    uint8_t readBack[13] = {0};
    /* dt=7 readback is privileged-only now. */
    getOutSz = sizeof(readBack);
    rc = perform_user(
        &reg, 3u, getReq, sizeof(getReq), readBack, &getOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusAccessDenied && getOutSz == 0u);
    getOutSz = sizeof(readBack);
    rc = perform_root(
        &reg, 3u, getReq, sizeof(getReq), readBack, &getOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess && getOutSz == 13u);
    assert(memcmp(readBack, setReq + 32, 13) == 0);

    /* 2e-clear) cmd=0x28 SetData(len=0) clears & wipes slot -> GetData returns NotFound */
    uint8_t clearReq[32];
    memset(clearReq, 0, sizeof(clearReq));
    memcpy(clearReq, setHdr, 8);
    memcpy(clearReq + 8, createOut, 16);
    clearReq[24] = 7u; /* dataType = 7 */
    clearReq[28] = 0u; /* dataLen = 0 (clear) */
    setOutSz = 0;
    rc = perform_user(
        &reg, 3u, clearReq, sizeof(clearReq), NULL, &setOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess);

    getOutSz = sizeof(readBack);
    rc = perform_root(
        &reg, 3u, getReq, sizeof(getReq), readBack, &getOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusNotFound && getOutSz == 0u);

    /* 2e-long) cmd=0x28 + 0x29 round-trip with 200B payload (>128B, <=256B) */
    uint8_t longSetReq[32 + 200];
    memset(longSetReq, 0, sizeof(longSetReq));
    memcpy(longSetReq, setHdr, 8);
    memcpy(longSetReq + 8, createOut, 16);
    longSetReq[24] = 7u;
    longSetReq[28] = 200u;
    for (uint32_t i = 0; i < 200u; ++i) longSetReq[32 + i] = (uint8_t)(i ^ 0x5au);
    setOutSz = 0;
    rc = perform_user(
        &reg, 3u, longSetReq, sizeof(longSetReq), NULL, &setOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess);

    uint8_t longRead[200] = {0};
    getOutSz = sizeof(longRead);
    rc = perform_root(
        &reg, 3u, getReq, sizeof(getReq), longRead, &getOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess && getOutSz == 200u);
    assert(memcmp(longRead, longSetReq + 32, 200) == 0);

    /* 2e-cred) cmd=0x04 ContainsCredType + cmd=0x09 RemoveCredByType */
    uint8_t credReq[32];
    memset(credReq, 0, sizeof(credReq));
    uint8_t credHdr[8] = { 0x44, 0x52, 0x43, 0x53, 0x04, 0x00, 0x00, 0x02 };
    memcpy(credReq, credHdr, 8);
    memcpy(credReq + 8, createOut, 16);
    credReq[24] = 16u; /* credType = 16 */
    uint8_t credOut[4] = {0xff, 0xff, 0xff, 0xff};
    size_t credOutSz = sizeof(credOut);
    rc = perform_user(
        &reg, 3u, credReq, sizeof(credReq), credOut, &credOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess && credOutSz == 4u);
    assert(credOut[0] == 0u && credOut[1] == 0u && credOut[2] == 0u && credOut[3] == 0u);

    credReq[4] = 0x09u; /* kMinimalACMCmdRemoveCredByType */
    size_t remOutSz = 0;
    rc = perform_user(
        &reg, 3u, credReq, sizeof(credReq), NULL, &remOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess);

    /* 2f) cmd=0x19 GetEnvVar(69 = pool info): in=12, out=128 -> 26B */
    uint8_t envGetReq[12] = { 0x44, 0x52, 0x43, 0x53, 0x19, 0x00, 0x00, 0x02,
                              69u, 0x00, 0x00, 0x00 };
    uint8_t poolOut[128];
    memset(poolOut, 0, sizeof(poolOut));
    size_t poolOutSz = sizeof(poolOut);
    rc = perform_user(
        &reg, 3u, envGetReq, sizeof(envGetReq), poolOut, &poolOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess && poolOutSz == MINIMAL_ACM_POOL_INFO_OUTSIZE);
    assert(poolOut[0] == 0x00u && poolOut[1] == 0x01u); /* maxTotal = 256 */
    assert(poolOut[2] == 0xc0u && poolOut[3] == 0x00u); /* maxDisposable = 192 */
    assert(poolOut[4] == 1u && poolOut[5] == 0u);       /* activeTotal = 1 */
    assert(poolOut[6] == 1u && poolOut[7] == 0u);       /* activeDisposable = 1 */

    /* 2g) cmd=0x2c SetEnvVar(0x11) + cmd=0x19 GetEnvVar(0x11) round-trip */
    uint8_t envSetReq[20] = { 0x44, 0x52, 0x43, 0x53, 0x2c, 0x00, 0x00, 0x02,
                              0x11u, 0x00, 0x00, 0x00,
                              0x02u, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd };
    size_t envSetOutSz = 0;
    /* SetEnvVar is privileged-only: ordinary user is denied. */
    rc = perform_user(
        &reg, 3u, envSetReq, sizeof(envSetReq), NULL, &envSetOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusAccessDenied);
    rc = perform_root(
        &reg, 3u, envSetReq, sizeof(envSetReq), NULL, &envSetOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess);

    envGetReq[8] = 0x11u;
    uint8_t envReadOut[32] = {0};
    size_t envReadOutSz = sizeof(envReadOut);
    rc = perform_user(
        &reg, 3u, envGetReq, sizeof(envGetReq), envReadOut, &envReadOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess && envReadOutSz == 8u);
    assert(memcmp(envReadOut, envSetReq + 12, 8) == 0);

    /* 3) cmd=0x02 ACMContextDelete: in=24 (8B hdr + 16B handle), out=0 -> ok */
    uint8_t delReq[24];
    uint8_t delHdr[8] = { 0x44, 0x52, 0x43, 0x53, 0x02, 0x00, 0x00, 0x02 };
    memcpy(delReq, delHdr, 8);
    memcpy(delReq + 8, createOut, 16);
    size_t delOutSz = 0;
    rc = perform_user(
        &reg, 3u, delReq, sizeof(delReq), NULL, &delOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew);
    assert(rc == kMinimalACMStatusSuccess);
    assert(minimal_acm_context_active_count(&reg) == 0u);
}

static void test_scalar_selectors_and_contexts(void) {
    MinimalACMRegistry reg;
    init_reg(&reg);

    assert(minimal_acm_registry_query_double_click(&reg) == 0u);
    assert(minimal_acm_registry_get_logging_level(&reg) == 0u);
    assert(reg.totalDoubleClicks == 1u);
    assert(reg.totalLogLevelQueries == 1u);

    /* Context handle table lifecycle */
    uint64_t h1 = minimal_acm_context_create(&reg, 495u, 501u, 0x1u);
    uint64_t h2 = minimal_acm_context_create(&reg, 495u, 501u, 0x2u);
    assert(h1 != 0 && h2 != 0 && h1 != h2);
    assert(minimal_acm_context_exists(&reg, h1));
    assert(minimal_acm_context_exists(&reg, h2));
    assert(minimal_acm_context_active_count(&reg) == 2u);

    assert(minimal_acm_context_delete(&reg, h1));
    assert(!minimal_acm_context_exists(&reg, h1));
    assert(!minimal_acm_context_delete(&reg, h1));
    assert(minimal_acm_context_active_count(&reg) == 1u);

    assert(minimal_acm_context_delete(&reg, h2));
    assert(minimal_acm_context_active_count(&reg) == 0u);
}

static bool scripted_rng(void *ctx, uint8_t *out, size_t len) {
    const uint8_t *src = (const uint8_t *)(uintptr_t)ctx;
    if (len > 16u) return false;
    memcpy(out, src, len);
    return true;
}

static void test_dt7_transport_v2_decrypt(void) {
    MinimalACMRegistry reg;
    init_reg(&reg);

    /* Real macOS 27.3 LAContext setCredential(-5, "ABCDEF") vector.
     * The blob's HKDF salt is the legacy handle bytes, so script the RNG
     * to return exactly those bytes for this one creation. */
    static const uint8_t kLegacyHandle[16] = {
        'U','K','E','A','C','M',0x01,0x00, 20,0,0,0,0,0,0,0
    };
    minimal_acm_registry_set_rng(&reg, scripted_rng,
                                 (void *)(uintptr_t)kLegacyHandle);
    uint8_t handle[16];
    assert(minimal_acm_context_create_bytes(&reg, 501u, 501u, false, 0u, handle));
    assert(memcmp(handle, kLegacyHandle, 16) == 0);
    minimal_acm_registry_set_rng(&reg, test_rng, NULL);

    static const uint8_t kSeed13[32] = {
        0x8f,0x4e,0x2c,0x13,0x6f,0xda,0x80,0xa1,0x12,0xcd,0x73,0xab,0x49,0x8e,0x42,0x99,
        0x9f,0x39,0x8b,0x7c,0x06,0x79,0x1f,0x9d,0xc7,0xa7,0x31,0x43,0x28,0xb3,0xe0,0xe8
    };
    static const uint8_t kBlob7[39] = {
        0x02,
        0xa8,0x2a,0xd7,0xf4,0x03,0xff,0xb0,0x13,0xe5,0x93,0x5d,0xa9,0x3e,0xfd,0xbc,0x9e,
        0x9b,0xad,0xf5,0x0d,0x7c,0x5a,
        0x5a,0x85,0xbd,0x63,0xaf,0xc5,0xe4,0x10,0x9f,0xa8,0xf0,0x4f,0x40,0x7c,0x4e,0x8a
    };

    /* Populate dt=13 and dt=7 via cmd=0x28 (SetData). */
    MinimalACMCommandHeader hdr;
    bool shouldLog = false, isNew = false;
    uint32_t hits = 0;
    size_t outSz = 0;

    uint8_t set13[32 + 32];
    memset(set13, 0, sizeof(set13));
    memcpy(set13, "DRCS", 4);
    set13[4] = kMinimalACMCmdContextSetData;
    memcpy(set13 + 8, handle, 16);
    set13[24] = 13u; set13[28] = 32u;
    memcpy(set13 + 32, kSeed13, 32);
    /* Seed injection is privileged-only (driver normally generates it). */
    assert(perform_user(
        &reg, 3u, set13, sizeof(set13), NULL, &outSz, 0u,
        &hdr, &shouldLog, &hits, &isNew) == kMinimalACMStatusAccessDenied);
    assert(perform_root(
        &reg, 3u, set13, sizeof(set13), NULL, &outSz, 0u,
        &hdr, &shouldLog, &hits, &isNew) == kMinimalACMStatusSuccess);

    uint8_t set7[32 + 39];
    memset(set7, 0, sizeof(set7));
    memcpy(set7, "DRCS", 4);
    set7[4] = kMinimalACMCmdContextSetData;
    memcpy(set7 + 8, handle, 16);
    set7[24] = 7u; set7[28] = 39u;
    memcpy(set7 + 32, kBlob7, 39);
    assert(perform_user(
        &reg, 3u, set7, sizeof(set7), NULL, &outSz, 0u,
        &hdr, &shouldLog, &hits, &isNew) == kMinimalACMStatusSuccess);

    uint8_t plain[64];
    size_t plainLen = 0;
    assert(minimal_acm_context_copy_passphrase(&reg, handle, plain, sizeof(plain), &plainLen) == kMinimalACMStatusSuccess);
    assert(plainLen == 6u && memcmp(plain, "ABCDEF", 6u) == 0);

    /* Tamper 1 bit of GCM tag -> MUST fail closed (NotFound). */
    set7[32 + 38] ^= 0x01u;
    assert(perform_user(
        &reg, 3u, set7, sizeof(set7), NULL, &outSz, 0u,
        &hdr, &shouldLog, &hits, &isNew) == kMinimalACMStatusSuccess);
    plainLen = 0;
    assert(minimal_acm_context_copy_passphrase(&reg, handle, plain, sizeof(plain), &plainLen) == kMinimalACMStatusNotFound);
    assert(plainLen == 0u);
}

static void run_verify_policy(MinimalACMRegistry *reg,
                              const uint8_t handle[16],
                              const char *policyName,
                              uint32_t *outSatisfied,
                              uint32_t *outState) {
    uint8_t req[24 + 128];
    memset(req, 0, sizeof(req));
    memcpy(req, "DRCS", 4);
    req[4] = kMinimalACMCmdVerifyPolicy;
    memcpy(req + 8, handle, 16);
    size_t plen = strlen(policyName);
    memcpy(req + 24, policyName, plen + 1u);

    uint8_t out[MINIMAL_ACM_VERIFY_POLICY_OUTSIZE];
    memset(out, 0xff, sizeof(out));
    size_t outSz = sizeof(out);
    MinimalACMCommandHeader hdr;
    bool shouldLog = false, isNew = false;
    uint32_t hits = 0;
    assert(perform_user(
        reg, 3u, req, 24u + plen + 1u, out, &outSz, 0u,
        &hdr, &shouldLog, &hits, &isNew) == kMinimalACMStatusSuccess);
    assert(outSz == MINIMAL_ACM_VERIFY_POLICY_OUTSIZE);
    *outSatisfied = (uint32_t)out[0] | ((uint32_t)out[1] << 8) |
                    ((uint32_t)out[2] << 16) | ((uint32_t)out[3] << 24);
    *outState = (uint32_t)out[8] | ((uint32_t)out[9] << 8) |
                ((uint32_t)out[10] << 16) | ((uint32_t)out[11] << 24);
}

static void test_verified_policy_reuse_and_invalidation(void) {
    MinimalACMRegistry reg;
    init_reg(&reg);

    uint8_t handle[16];
    assert(minimal_acm_context_create_bytes(&reg, 501u, 501u, false, 0u, handle));

    /* 1. Unverified context MUST stay Fail-Closed (satisfied=0). */
    uint32_t sat = 99u, st = 99u;
    run_verify_policy(&reg, handle, "DeviceOwnerAuthentication", &sat, &st);
    assert(sat == 0u && st == 0u);

    /* 2. Unverified cmd=0x28 SetData(dt=1) MUST NOT satisfy VerifyPolicy. */
    uint8_t set1[32 + 6];
    memset(set1, 0, sizeof(set1));
    memcpy(set1, "DRCS", 4);
    set1[4] = kMinimalACMCmdContextSetData;
    memcpy(set1 + 8, handle, 16);
    set1[24] = 1u; set1[28] = 6u;
    memcpy(set1 + 32, "secret", 6);
    MinimalACMCommandHeader hdr;
    bool shouldLog = false, isNew = false;
    uint32_t hits = 0;
    size_t outSz = 0;
    assert(perform_user(
        &reg, 3u, set1, sizeof(set1), NULL, &outSz, 0u,
        &hdr, &shouldLog, &hits, &isNew) == kMinimalACMStatusSuccess);
    run_verify_policy(&reg, handle, "DeviceOwnerAuthentication", &sat, &st);
    assert(sat == 0u && st == 0u);

    /* 3. Kernel SEP verified attach enables reuse for passcode-capable policies ONLY. */
    assert(minimal_acm_context_attach_verified_passphrase_ex(
        &reg, handle, (const uint8_t *)"secret", 6u, TEST_NOW) == kMinimalACMStatusSuccess);
    run_verify_policy(&reg, handle, "DeviceOwnerAuthentication", &sat, &st);
    assert(sat == 1u && st == 2u);
    run_verify_policy(&reg, handle, "DeviceOwnerAuthenticationWithBiometricsOrPasscode", &sat, &st);
    assert(sat == 1u && st == 2u);

    /* Biometrics-only and Watch policies MUST remain Fail-Closed! */
    run_verify_policy(&reg, handle, "DeviceOwnerAuthenticationWithBiometrics", &sat, &st);
    assert(sat == 0u && st == 0u);
    run_verify_policy(&reg, handle, "DeviceOwnerAuthenticationWithWatch", &sat, &st);
    assert(sat == 0u && st == 0u);

    /* 4. Overwriting dt=7 via cmd=0x28 MUST immediately invalidate verified reuse. */
    uint8_t set7[32 + 4];
    memset(set7, 0, sizeof(set7));
    memcpy(set7, "DRCS", 4);
    set7[4] = kMinimalACMCmdContextSetData;
    memcpy(set7 + 8, handle, 16);
    set7[24] = 7u; set7[28] = 4u;
    assert(perform_user(
        &reg, 3u, set7, sizeof(set7), NULL, &outSz, 0u,
        &hdr, &shouldLog, &hits, &isNew) == kMinimalACMStatusSuccess);
    run_verify_policy(&reg, handle, "DeviceOwnerAuthentication", &sat, &st);
    assert(sat == 0u && st == 0u);

    /* 5. Re-attach verified passphrase, then RemoveCredByType(credType=2) MUST clear it. */
    assert(minimal_acm_context_attach_verified_passphrase_ex(
        &reg, handle, (const uint8_t *)"secret", 6u, TEST_NOW) == kMinimalACMStatusSuccess);
    run_verify_policy(&reg, handle, "DeviceOwnerAuthentication", &sat, &st);
    assert(sat == 1u && st == 2u);

    uint8_t remReq[32];
    memset(remReq, 0, sizeof(remReq));
    memcpy(remReq, "DRCS", 4);
    remReq[4] = kMinimalACMCmdRemoveCredByType;
    memcpy(remReq + 8, handle, 16);
    remReq[24] = 2u;
    assert(perform_user(
        &reg, 3u, remReq, sizeof(remReq), NULL, &outSz, 0u,
        &hdr, &shouldLog, &hits, &isNew) == kMinimalACMStatusSuccess);
    run_verify_policy(&reg, handle, "DeviceOwnerAuthentication", &sat, &st);
    assert(sat == 0u && st == 0u);

    /* 6. Monotonic TTL expiration (MINIMAL_ACM_CRED_TTL_SECONDS = 300s). */
    assert(minimal_acm_context_attach_verified_passphrase_ex(
        &reg, handle, (const uint8_t *)"secret", 6u, 1000u) == kMinimalACMStatusSuccess);

    uint8_t polReq[24 + 32];
    memset(polReq, 0, sizeof(polReq));
    memcpy(polReq, "DRCS", 4);
    polReq[4] = kMinimalACMCmdVerifyPolicy;
    memcpy(polReq + 8, handle, 16);
    memcpy(polReq + 24, "DeviceOwnerAuthentication", 26);

    uint8_t polOut[MINIMAL_ACM_VERIFY_POLICY_OUTSIZE];
    size_t polOutSz = sizeof(polOut);
    /* t = 1299 (299s elapsed <= 300s): still satisfied */
    assert(minimal_acm_registry_perform_command_caller(
        &reg, 3u, 1299u, kUser, polReq, 24u + 26u, polOut, &polOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew) == kMinimalACMStatusSuccess);
    assert(polOut[0] == 1u && polOut[8] == 2u);

    /* t = 1301 (301s elapsed > 300s): automatically expired & wiped */
    polOutSz = sizeof(polOut);
    assert(minimal_acm_registry_perform_command_caller(
        &reg, 3u, 1301u, kUser, polReq, 24u + 26u, polOut, &polOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew) == kMinimalACMStatusSuccess);
    assert(polOut[0] == 0u && polOut[8] == 0u);

    uint8_t credQ[32];
    memset(credQ, 0, sizeof(credQ));
    memcpy(credQ, "DRCS", 4);
    credQ[4] = kMinimalACMCmdContainsCredType;
    memcpy(credQ + 8, handle, 16);
    credQ[24] = 1u;
    uint8_t credOut[4] = { 0xff, 0xff, 0xff, 0xff };
    size_t credOutSz = sizeof(credOut);
    assert(minimal_acm_registry_perform_command_caller(
        &reg, 3u, 1301u, kUser, credQ, sizeof(credQ), credOut, &credOutSz, 0u,
        &hdr, &shouldLog, &hits, &isNew) == kMinimalACMStatusSuccess);
    assert(credOut[0] == 0u);
}


/* ---- 2027-01-01 security-fix regression tests ---- */

static int32_t perform_as(MinimalACMRegistry *reg, MinimalACMCaller caller,
                          uint64_t now, const uint8_t *req, size_t reqSize,
                          uint8_t *out, size_t *outSize) {
    MinimalACMCommandHeader hdr;
    bool log = false, isNew = false;
    uint32_t hits = 0;
    return minimal_acm_registry_perform_command_caller(
        reg, 3u, now, caller, req, reqSize, out, outSize, 0u,
        &hdr, &log, &hits, &isNew);
}

static void build_req(uint8_t *req, size_t reqSize, uint8_t cmd,
                      const uint8_t handle[16]) {
    memset(req, 0, reqSize);
    memcpy(req, "DRCS", 4);
    req[4] = cmd;
    if (handle && reqSize >= 24u) memcpy(req + 8, handle, 16);
}

static void test_random_handles_and_no_rng_fail_closed(void) {
    MinimalACMRegistry reg;
    minimal_acm_registry_init(&reg); /* deliberately no RNG */
    uint8_t handle[16];
    assert(!minimal_acm_context_create_bytes(&reg, 1u, 501u, false, 0u, handle));

    init_reg(&reg);
    uint8_t h1[16], h2[16];
    assert(minimal_acm_context_create_bytes(&reg, 1u, 501u, false, 0u, h1));
    assert(minimal_acm_context_create_bytes(&reg, 1u, 501u, false, 0u, h2));
    assert(memcmp(h1, h2, 16) != 0);
    assert(memcmp(h1, "UKEACM", 6) != 0);
    /* Not sequential: h2 is not h1 with last bytes incremented. */
    int samePrefix = memcmp(h1, h2, 8) == 0;
    assert(!samePrefix);

    /* Seeds: distinct per context, stable within a context. */
    uint8_t req[33], seed1[32], seed1b[32], seed2[32];
    size_t outSz;
    build_req(req, sizeof(req), kMinimalACMCmdContextGetData, h1);
    req[24] = 13u;
    outSz = sizeof(seed1);
    assert(perform_as(&reg, kUser, TEST_NOW, req, sizeof(req), seed1, &outSz)
           == kMinimalACMStatusSuccess && outSz == 32u);
    outSz = sizeof(seed1b);
    assert(perform_as(&reg, kUser, TEST_NOW, req, sizeof(req), seed1b, &outSz)
           == kMinimalACMStatusSuccess && memcmp(seed1, seed1b, 32) == 0);
    build_req(req, sizeof(req), kMinimalACMCmdContextGetData, h2);
    req[24] = 13u;
    outSz = sizeof(seed2);
    assert(perform_as(&reg, kUser, TEST_NOW, req, sizeof(req), seed2, &outSz)
           == kMinimalACMStatusSuccess && memcmp(seed1, seed2, 32) != 0);

    /* No RNG -> seed generation fails closed on a fresh context. */
    MinimalACMRegistry reg2;
    init_reg(&reg2);
    uint8_t h3[16];
    assert(minimal_acm_context_create_bytes(&reg2, 1u, 501u, false, 0u, h3));
    minimal_acm_registry_set_rng(&reg2, NULL, NULL);
    build_req(req, sizeof(req), kMinimalACMCmdContextGetData, h3);
    req[24] = 13u;
    outSz = sizeof(seed1);
    assert(perform_as(&reg2, kUser, TEST_NOW, req, sizeof(req), seed1, &outSz)
           == kMinimalACMStatusNotSupported && outSz == 0u);
}

static void test_caller_authorization(void) {
    MinimalACMRegistry reg;
    init_reg(&reg);
    uint8_t handle[16];
    assert(minimal_acm_context_create_bytes(&reg, 1001u, 501u, false, 0u, handle));

    uint8_t req[64], out[64];
    size_t outSz;

    /* Other ordinary UID: every handle command denied, incl. ext-form. */
    const uint8_t cmds[] = { kMinimalACMCmdContextActivate,
                             kMinimalACMCmdContextCreateExtForm,
                             kMinimalACMCmdContextDelete };
    for (size_t i = 0; i < sizeof(cmds); ++i) {
        build_req(req, 24, cmds[i], handle);
        outSz = sizeof(out);
        assert(perform_as(&reg, kUser2, TEST_NOW, req, 24, out, &outSz)
               == kMinimalACMStatusAccessDenied);
    }
    assert(minimal_acm_context_exists_bytes(&reg, handle)); /* not deleted */

    /* Same UID, different pid: allowed. Privileged daemon: allowed. */
    MinimalACMCaller sameUid = { 9999u, 501u, false, true };
    build_req(req, 24, kMinimalACMCmdContextActivate, handle);
    outSz = 0;
    assert(perform_as(&reg, sameUid, TEST_NOW, req, 24, NULL, &outSz)
           == kMinimalACMStatusSuccess);
    outSz = 0;
    assert(perform_as(&reg, kRoot, TEST_NOW, req, 24, NULL, &outSz)
           == kMinimalACMStatusSuccess);

    /* Invalid caller identity: denied even for create/probe. */
    MinimalACMCaller invalid = { 0u, 0u, false, false };
    build_req(req, 8, kMinimalACMCmdContextCreate, NULL);
    outSz = sizeof(out);
    assert(perform_as(&reg, invalid, TEST_NOW, req, 8, out, &outSz)
           == kMinimalACMStatusAccessDenied);
    /* Legacy no-caller entry point fails closed in mode 3. */
    MinimalACMCommandHeader hdr; bool log = false, isNew = false; uint32_t hits = 0;
    outSz = sizeof(out);
    assert(minimal_acm_registry_perform_command(
               &reg, 3u, req, 8, out, &outSz, 0u, &hdr, &log, &hits, &isNew)
           == kMinimalACMStatusAccessDenied);

    /* Daemon-created context: user enrolls via external form, then works;
     * enrollment does not grant dt=1 readback. */
    uint8_t daemonHandle[16];
    assert(minimal_acm_context_create_bytes(&reg, 200u, 0u, true, 0u, daemonHandle));
    build_req(req, 24, kMinimalACMCmdContextActivate, daemonHandle);
    outSz = 0;
    assert(perform_as(&reg, kUser, TEST_NOW, req, 24, NULL, &outSz)
           == kMinimalACMStatusAccessDenied); /* not yet enrolled */
    build_req(req, 24, kMinimalACMCmdContextCreateExtForm, daemonHandle);
    outSz = sizeof(out);
    assert(perform_as(&reg, kUser, TEST_NOW, req, 24, out, &outSz)
           == kMinimalACMStatusSuccess && outSz == 9u);
    build_req(req, 24, kMinimalACMCmdContextActivate, daemonHandle);
    outSz = 0;
    assert(perform_as(&reg, kUser, TEST_NOW, req, 24, NULL, &outSz)
           == kMinimalACMStatusSuccess);
}

static void test_no_plaintext_readback_or_retention(void) {
    MinimalACMRegistry reg;
    init_reg(&reg);
    uint8_t handle[16];
    assert(minimal_acm_context_create_bytes(&reg, 1001u, 501u, false, 0u, handle));

    uint8_t req[64], out[64];
    size_t outSz;
    /* Client sets dt=1 plaintext candidate. */
    build_req(req, 32 + 6, kMinimalACMCmdContextSetData, handle);
    req[24] = 1u; req[28] = 6u;
    memcpy(req + 32, "secret", 6);
    outSz = 0;
    assert(perform_as(&reg, kUser, TEST_NOW, req, 38, NULL, &outSz)
           == kMinimalACMStatusSuccess);

    /* Owning UID cannot read dt=1 back (data or size); root can. */
    build_req(req, 33, kMinimalACMCmdContextGetData, handle);
    req[24] = 1u; req[28] = 0u;
    outSz = sizeof(out);
    assert(perform_as(&reg, kUser, TEST_NOW, req, 33, out, &outSz)
           == kMinimalACMStatusAccessDenied && outSz == 0u);
    req[28] = 1u; /* getSizeOnly */
    outSz = sizeof(out);
    assert(perform_as(&reg, kUser, TEST_NOW, req, 33, out, &outSz)
           == kMinimalACMStatusAccessDenied);
    req[28] = 0u;
    outSz = sizeof(out);
    assert(perform_as(&reg, kRoot, TEST_NOW, req, 33, out, &outSz)
           == kMinimalACMStatusSuccess && outSz == 6u &&
           memcmp(out, "secret", 6) == 0);

    /* dt=7 blob likewise privileged-only on read. */
    build_req(req, 32 + 4, kMinimalACMCmdContextSetData, handle);
    req[24] = 7u; req[28] = 4u;
    memcpy(req + 32, "blob", 4);
    outSz = 0;
    assert(perform_as(&reg, kUser, TEST_NOW, req, 36, NULL, &outSz)
           == kMinimalACMStatusSuccess);
    build_req(req, 33, kMinimalACMCmdContextGetData, handle);
    req[24] = 7u;
    outSz = sizeof(out);
    assert(perform_as(&reg, kUser, TEST_NOW, req, 33, out, &outSz)
           == kMinimalACMStatusAccessDenied);

    /* After verification attach, plaintext is wiped even for root. */
    assert(minimal_acm_context_attach_verified_passphrase_ex(
               &reg, handle, (const uint8_t *)"secret", 6u, TEST_NOW)
           == kMinimalACMStatusSuccess);
    build_req(req, 33, kMinimalACMCmdContextGetData, handle);
    req[24] = 1u;
    outSz = sizeof(out);
    assert(perform_as(&reg, kRoot, TEST_NOW, req, 33, out, &outSz)
           == kMinimalACMStatusNotFound);
    /* Legacy attach without timestamp fails closed. */
    assert(minimal_acm_context_attach_verified_passphrase(
               &reg, handle, (const uint8_t *)"secret", 6u)
           == kMinimalACMStatusInvalidParam);
}

static void test_policy_allowlist_fail_closed(void) {
    MinimalACMRegistry reg;
    init_reg(&reg);
    uint8_t handle[16];
    assert(minimal_acm_context_create_bytes(&reg, 1001u, 501u, false, 0u, handle));
    assert(minimal_acm_context_attach_verified_passphrase_ex(
               &reg, handle, (const uint8_t *)"secret", 6u, TEST_NOW)
           == kMinimalACMStatusSuccess);

    uint32_t sat = 99u, st = 99u;
    run_verify_policy(&reg, handle, "DeviceOwnerAuthentication", &sat, &st);
    assert(sat == 1u && st == 2u);
    run_verify_policy(&reg, handle,
                      "DeviceOwnerAuthenticationWithBiometricsOrPasscode", &sat, &st);
    assert(sat == 1u);

    const char *denied[] = {
        "", "UnknownPolicy", "1", "Passcode",
        "DeviceOwnerAuthenticationWithBiometrics",
        "DeviceOwnerAuthenticationWithWatch",
        "DeviceOwnerAuthenticationWithCompanion",
        "TouchID", "FaceID",
        "XDeviceOwnerAuthentication",
        "DeviceOwnerAuthenticationEvil",
        "DeviceOwnerAuthenticationWithBiometricsOrPasscodeEvil",
    };
    for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); ++i) {
        run_verify_policy(&reg, handle, denied[i], &sat, &st);
        assert(sat == 0u && st == 0u);
    }

    /* Missing policy payload entirely (inSize == 24): denied. */
    uint8_t req[24], out[MINIMAL_ACM_VERIFY_POLICY_OUTSIZE];
    build_req(req, sizeof(req), kMinimalACMCmdVerifyPolicy, handle);
    size_t outSz = sizeof(out);
    assert(perform_as(&reg, kUser, TEST_NOW, req, sizeof(req), out, &outSz)
           == kMinimalACMStatusSuccess && out[0] == 0u);
}

static void test_ttl_covers_read_paths(void) {
    MinimalACMRegistry reg;
    init_reg(&reg);
    uint8_t handle[16];
    assert(minimal_acm_context_create_bytes(&reg, 1001u, 501u, false, 0u, handle));

    uint8_t req[64], out[64];
    size_t outSz;
    /* dt=7 candidate + verified at t=1000. */
    build_req(req, 32 + 4, kMinimalACMCmdContextSetData, handle);
    req[24] = 7u; req[28] = 4u;
    memcpy(req + 32, "blob", 4);
    outSz = 0;
    assert(perform_as(&reg, kUser, TEST_NOW, req, 36, NULL, &outSz)
           == kMinimalACMStatusSuccess);
    assert(minimal_acm_context_attach_verified_passphrase_ex(
               &reg, handle, (const uint8_t *)"secret", 6u, TEST_NOW)
           == kMinimalACMStatusSuccess);

    /* Within TTL root can still read dt=7; after TTL it is wiped. */
    build_req(req, 33, kMinimalACMCmdContextGetData, handle);
    req[24] = 7u;
    outSz = sizeof(out);
    assert(perform_as(&reg, kRoot, TEST_NOW + 299u, req, 33, out, &outSz)
           == kMinimalACMStatusSuccess && outSz == 4u);
    outSz = sizeof(out);
    assert(perform_as(&reg, kRoot, TEST_NOW + 301u, req, 33, out, &outSz)
           == kMinimalACMStatusNotFound && outSz == 0u);

    /* SEP copy bridge after expiry: denied. Unknown time: denied. */
    uint8_t pass[64];
    size_t passLen = 0;
    assert(minimal_acm_context_copy_passphrase_ex(
               &reg, handle, TEST_NOW + 301u, pass, sizeof(pass), &passLen)
           == kMinimalACMStatusNotFound && passLen == 0u);

    /* Unverified dt=1 candidate expires after TTL as well. */
    uint8_t h2[16];
    assert(minimal_acm_context_create_bytes(&reg, 1001u, 501u, false, 0u, h2));
    build_req(req, 32 + 6, kMinimalACMCmdContextSetData, h2);
    req[24] = 1u; req[28] = 6u;
    memcpy(req + 32, "secret", 6);
    outSz = 0;
    assert(perform_as(&reg, kUser, TEST_NOW, req, 38, NULL, &outSz)
           == kMinimalACMStatusSuccess);
    assert(minimal_acm_context_copy_passphrase_ex(
               &reg, h2, TEST_NOW + 10u, pass, sizeof(pass), &passLen)
           == kMinimalACMStatusSuccess && passLen == 6u);
    assert(minimal_acm_context_copy_passphrase_ex(
               &reg, h2, TEST_NOW + 301u, pass, sizeof(pass), &passLen)
           == kMinimalACMStatusNotFound);
}

static void test_audit_redaction(void) {
    MinimalACMRegistry reg;
    init_reg(&reg);
    uint8_t handle[16];
    assert(minimal_acm_context_create_bytes(&reg, 1001u, 501u, false, 0u, handle));
    uint8_t req[24];
    build_req(req, sizeof(req), kMinimalACMCmdContextActivate, handle);
    size_t outSz = 0;
    assert(perform_as(&reg, kUser, TEST_NOW, req, sizeof(req), NULL, &outSz)
           == kMinimalACMStatusSuccess);
    char formatted[2048];
    size_t flen = minimal_acm_registry_format_audit(&reg, formatted, sizeof(formatted));
    assert(flen > 0);
    /* No 4-byte chunk of the handle may appear as hex in the audit. */
    static const char kHex[] = "0123456789abcdef";
    for (size_t off = 0; off + 4 <= 16; off += 4) {
        char needle[16];
        for (size_t i = 0; i < 4; ++i) {
            needle[i * 3 + 0] = kHex[handle[off + i] >> 4];
            needle[i * 3 + 1] = kHex[handle[off + i] & 0xf];
            needle[i * 3 + 2] = (i + 1 < 4) ? ' ' : '\0';
        }
        assert(strstr(formatted, needle) == NULL);
    }
}

static void test_per_uid_context_cap(void) {
    MinimalACMRegistry reg;
    init_reg(&reg);
    uint8_t handle[16];
    for (uint32_t i = 0; i < MINIMAL_ACM_MAX_CONTEXTS_PER_UID; ++i) {
        assert(minimal_acm_context_create_bytes(&reg, 1001u, 501u, false, 0u, handle));
    }
    assert(!minimal_acm_context_create_bytes(&reg, 1001u, 501u, false, 0u, handle));
    /* Another UID and privileged daemons are unaffected. */
    assert(minimal_acm_context_create_bytes(&reg, 1002u, 502u, false, 0u, handle));
    assert(minimal_acm_context_create_bytes(&reg, 200u, 0u, true, 0u, handle));
}

int main(void) {
    test_abi_layout();
    test_perform_command_audit_and_bounds();
    test_mode3_context_lifecycle();
    test_scalar_selectors_and_contexts();
    test_dt7_transport_v2_decrypt();
    test_verified_policy_reuse_and_invalidation();
    test_random_handles_and_no_rng_fail_closed();
    test_caller_authorization();
    test_no_plaintext_readback_or_retention();
    test_policy_allowlist_fail_closed();
    test_ttl_covers_read_paths();
    test_audit_redaction();
    test_per_uid_context_cap();
    printf("minimal_acm_host_test: ALL PASSED (sizeof(MinimalACMCommandHeader)=%zu)\n",
           sizeof(MinimalACMCommandHeader));
    return 0;
}
