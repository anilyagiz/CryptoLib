/*
 * PoC unit test for an interprocedural double-free in TC decrypt error handling.
 *
 * This is intentionally written as a proof-of-concept (PoC) rather than a
 * "passing" regression test: when built/run under ASan (or hardened allocators),
 * it is expected to abort with a double-free report.
 *
 * Root cause (source-level):
 * - Callee: `Crypto_TC_Do_Decrypt(...)` frees `aad` on key-length validation failure.
 * - Caller: `Crypto_TC_ProcessSecurity(...)` also frees `aad` on non-success.
 *
 * References:
 * - `src/core/crypto_tc.c:1508` (callee free on ECS keylen check failure)
 * - `src/core/crypto_tc.c:2129` (caller free on error)
 */

#include "crypto.h"
#include "crypto_error.h"
#include "sa_interface.h"
#include "shared_util.h"
#include "utest.h"

UTEST(TC_DOUBLE_FREE_POC, KEYLEN_MISMATCH_TRIGGERS_DOUBLE_FREE)
{
    remove("sa_save_file.bin");

    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_TRUE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t mp = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(mp);

    int32_t status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // Configure SA and key as in existing tests, then force a key_len mismatch.
    SaInterface sa_if = get_sa_interface_inmemory();
    SecurityAssociation_t *sa = NULL;
    sa_if->sa_get_from_spi(9, &sa);
    sa->sa_state  = SA_OPERATIONAL;
    sa->est       = 1;
    sa->ast       = 0;
    sa->ekid      = 136;
    sa->shivf_len = 12;
    sa->iv_len    = 12;
    sa->ecs_len   = 1;
    sa->shplf_len = 1;
    sa->arsnw_len = 1;
    sa->arsnw     = 5;
    sa->arsn_len  = 0;
    sa->shsnf_len = 0;
    sa->abm_len   = ABM_SIZE;
    memset(sa->abm, 0xFF, sizeof(sa->abm)); // Ensure AAD prep does not fail due to NULL/invalid ABM.
    sa->ecs       = CRYPTO_CIPHER_AES256_GCM;

    // Set a valid key value, but force an invalid key length to trigger the error branch that frees AAD.
    char   *key_h   = "ef9f9284cf599eac3b119905a7d18851e7e374cf63aea04358586b0f757670f8";
    uint8_t *key_b  = NULL;
    int      key_len = 0;
    hex_conversion(key_h, (char **)&key_b, &key_len);
    crypto_key_t *ekp = key_if->get_key(sa->ekid);
    memcpy(ekp->value, key_b, key_len);
    ekp->key_state = KEY_ACTIVE;
    ekp->key_len   = 1; // Deliberate mismatch vs expected AES-256 key length.

    // Minimal, deterministic trigger:
    // - `Crypto_TC_Do_Decrypt` frees `aad` on ECS key length mismatch.
    // - Freeing `aad` again reproduces a double-free under ASan/hardened allocators.
    uint8_t *aad = (uint8_t *)malloc(32);
    ASSERT_TRUE(aad != NULL);
    memset(aad, 0x41, 32);

    status = Crypto_TC_Do_Decrypt(SA_ENCRYPTION, CRYPTO_TRUE, ekp, sa, aad,
                                 NULL, NULL, 0, 32, NULL, NULL, 0);
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_LENGTH_ERROR, status);

    // PoC: second free of the same pointer. This should trigger an ASan "double-free" report.
    Crypto_TC_Safe_Free_Ptr(aad);

    // Cleanup (typically not reached if allocator aborts).
    free(aad);
    free(key_b);
    Crypto_Shutdown();
}

UTEST_MAIN();
