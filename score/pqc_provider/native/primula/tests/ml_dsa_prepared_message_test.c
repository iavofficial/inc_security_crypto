/********************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Apache License Version 2.0 which is available at
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 ********************************************************************************/

#include "Platform_Types.h"
#include "primula_message_stream.h"
#include "primula_signature.h"
#include "FsmSw_CommonLib.h"
#include "ML_DSA_44_api.h"
#include "ML_DSA_65_api.h"
#include "ML_DSA_87_api.h"
#include "ML_DSA_params.h"
#include "FsmSw_Fips202.h"
#include "iav_primula_rng_internal.h"
#include "score/pqc_provider/native/primula/include/iav_primula_ffi.h"

#include <stdio.h>
#include <string.h>

#define REQUIRE(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #condition); \
        return 1; \
    } \
} while (0)

typedef struct
{
    const char* name;
    uint32 algorithm;
    uint32 public_key_bytes;
    uint32 secret_key_bytes;
    uint32 signature_bytes;
    void (*keypair)(uint8*, uint8*);
    uint8 (*sign_ctx)(uint8*, uint32*, const uint8*, uint32, const uint8*, uint32, const uint8*);
    uint8 (*sign_mu)(uint8*, uint32*, const uint8*, const uint8*);
    uint8 (*verify_ctx)(const uint8*, uint32, const uint8*, uint32, const uint8*, uint32, const uint8*);
    uint8 (*verify_mu)(const uint8*, uint32, const uint8*, const uint8*);
} Variant;

static const Variant variants[] = {
    {"ML-DSA-44", IavAlgorithmMlDsa44, FSMSW_ML_DSA_44_CRYPTO_PUBLICKEYBYTES,
     FSMSW_ML_DSA_44_CRYPTO_SECRETKEYBYTES, FSMSW_ML_DSA_44_CRYPTO_BYTES,
     ML_DSA_44_Crypto_Sign_KeyPair, ML_DSA_44_Crypto_Sign_Signature_Ctx,
     ML_DSA_44_Crypto_Sign_Signature_FromMu, ML_DSA_44_Crypto_Sign_Verify_Ctx,
     ML_DSA_44_Crypto_Sign_Verify_FromMu},
    {"ML-DSA-65", IavAlgorithmMlDsa65, FSMSW_ML_DSA_65_CRYPTO_PUBLICKEYBYTES,
     FSMSW_ML_DSA_65_CRYPTO_SECRETKEYBYTES, FSMSW_ML_DSA_65_CRYPTO_BYTES,
     ML_DSA_65_Crypto_Sign_KeyPair, ML_DSA_65_Crypto_Sign_Signature_Ctx,
     ML_DSA_65_Crypto_Sign_Signature_FromMu, ML_DSA_65_Crypto_Sign_Verify_Ctx,
     ML_DSA_65_Crypto_Sign_Verify_FromMu},
    {"ML-DSA-87", IavAlgorithmMlDsa87, FSMSW_ML_DSA_87_CRYPTO_PUBLICKEYBYTES,
     FSMSW_ML_DSA_87_CRYPTO_SECRETKEYBYTES, FSMSW_ML_DSA_87_CRYPTO_BYTES,
     ML_DSA_87_Crypto_Sign_KeyPair, ML_DSA_87_Crypto_Sign_Signature_Ctx,
     ML_DSA_87_Crypto_Sign_Signature_FromMu, ML_DSA_87_Crypto_Sign_Verify_Ctx,
     ML_DSA_87_Crypto_Sign_Verify_FromMu},
};

/* Reproducible key-generation fixture for this test executable only. */
static int fail_random = 0;
static int fixture_random_bytes(uint8_t* output, size_t length, void* user_data)
{
    (void)user_data;
    if (fail_random)
    {
        return 1;
    }
    memset(output, 0, length);
    return 0;
}

static void prepare_mu(const Variant* variant, uint8* mu, const uint8* pk, const uint8* message, uint32 length,
                       const uint8* context, uint32 context_length, uint32 split)
{
    uint8 tr[TRBYTES_ML_DSA];
    const uint8 prefix[2] = {0, (uint8)context_length};
    shake256incctx state;
    FsmSw_Fips202_Shake256(tr, TRBYTES_ML_DSA, pk, variant->public_key_bytes);
    FsmSw_Fips202_Shake256_IncInit(&state);
    FsmSw_Fips202_Shake256_IncAbsorb(&state, tr, TRBYTES_ML_DSA);
    FsmSw_Fips202_Shake256_IncAbsorb(&state, prefix, 2);
    if (context_length != 0)
    {
        FsmSw_Fips202_Shake256_IncAbsorb(&state, context, context_length);
    }
    if (split != 0)
    {
        FsmSw_Fips202_Shake256_IncAbsorb(&state, message, split);
    }
    if (length != split)
    {
        FsmSw_Fips202_Shake256_IncAbsorb(&state, message + split, length - split);
    }
    FsmSw_Fips202_Shake256_IncFinalize(&state);
    FsmSw_Fips202_Shake256_IncSqueeze(mu, CRHBYTES_ML_DSA, &state);
}

static int check_case(const Variant* variant, const uint8* pk, const uint8* sk, const uint8* message, uint32 length,
                      const uint8* context, uint32 context_length, uint32 split)
{
    uint8 mu[CRHBYTES_ML_DSA];
    uint8 changed_mu[CRHBYTES_ML_DSA];
    uint8 original[FSMSW_ML_DSA_87_CRYPTO_BYTES];
    uint8 prepared[FSMSW_ML_DSA_87_CRYPTO_BYTES];
    uint32 original_length = 0;
    uint32 prepared_length = 0;
    uint8 reference_mu[CRHBYTES_ML_DSA];
    uint8 guarded_mu[CRHBYTES_ML_DSA + 1U];
    primula_message_stream* stream = NULL;
    const uint8 invalid_context[1U] = {0U};
    prepare_mu(variant, reference_mu, pk, message, length, context, context_length, split);
    REQUIRE(primula_message_stream_init(NULL, variant->public_key_bytes, NULL, 0, &stream) ==
            IavStatusInvalidArgument);
    REQUIRE(primula_message_stream_init(pk, 1, NULL, 0, &stream) == IavStatusInvalidArgument);
    REQUIRE(primula_message_stream_init(pk, variant->public_key_bytes, NULL, 1, &stream) ==
            IavStatusInvalidArgument);
    REQUIRE(primula_message_stream_init(pk, variant->public_key_bytes, invalid_context, 256, &stream) ==
            IavStatusInvalidArgument);
    REQUIRE(stream == NULL);
    REQUIRE(primula_message_stream_init(pk, variant->public_key_bytes, context, context_length, NULL) ==
            IavStatusInvalidArgument);
    REQUIRE(primula_message_stream_update(NULL, NULL, 0) == IavStatusInvalidArgument);
    REQUIRE(primula_message_stream_snapshot_mu(NULL, mu, sizeof(mu)) == IavStatusInvalidArgument);
    primula_message_stream_destroy(NULL);

    REQUIRE(primula_message_stream_init(pk, variant->public_key_bytes, context, context_length, &stream) ==
            IavStatusOk);
    primula_message_stream* original_stream = stream;
    REQUIRE(primula_message_stream_init(pk, variant->public_key_bytes, context, context_length, &stream) ==
            IavStatusInvalidArgument);
    REQUIRE(stream == original_stream);
    REQUIRE(primula_message_stream_update(stream, NULL, 0) == IavStatusOk);
    if (split != 0)
    {
        REQUIRE(primula_message_stream_update(stream, message, split) == IavStatusOk);
    }
    if (length != split)
    {
        REQUIRE(primula_message_stream_update(stream, message + split, length - split) == IavStatusOk);
    }
    REQUIRE(primula_message_stream_update(stream, NULL, 1) == IavStatusInvalidArgument);
    REQUIRE(primula_message_stream_snapshot_mu(stream, NULL, sizeof(mu)) == IavStatusInvalidArgument);
    memset(guarded_mu, 0xA5, sizeof(guarded_mu));
    REQUIRE(primula_message_stream_snapshot_mu(stream, guarded_mu, sizeof(mu) - 1) == IavStatusBufferTooSmall);
    for (size_t i = 0; i < sizeof(guarded_mu); ++i)
    {
        REQUIRE(guarded_mu[i] == 0xA5);
    }
    REQUIRE(primula_message_stream_snapshot_mu(stream, mu, sizeof(mu)) == IavStatusOk);
    REQUIRE(memcmp(mu, reference_mu, sizeof(mu)) == 0);
    REQUIRE(primula_message_stream_snapshot_mu(stream, guarded_mu, sizeof(guarded_mu)) == IavStatusOk);
    REQUIRE(memcmp(mu, guarded_mu, sizeof(mu)) == 0);
    REQUIRE(guarded_mu[CRHBYTES_ML_DSA] == 0xA5);
    const uint8 tail = 0xAA;
    REQUIRE(primula_message_stream_update(stream, &tail, 1) == IavStatusOk);
    REQUIRE(primula_message_stream_snapshot_mu(stream, changed_mu, sizeof(changed_mu)) == IavStatusOk);
    REQUIRE(memcmp(mu, changed_mu, sizeof(mu)) != 0);
    primula_message_stream_destroy(stream);
    REQUIRE(variant->sign_ctx(
        original, &original_length, message, length, context, context_length, sk) == ERR_OK);
    REQUIRE(variant->sign_mu(
        prepared, &prepared_length, mu, sk) == ERR_OK);
    REQUIRE(original_length == variant->signature_bytes);
    REQUIRE(prepared_length == original_length);
    REQUIRE(memcmp(original, prepared, original_length) == 0);
    REQUIRE(variant->verify_ctx(
        prepared, prepared_length, message, length, context, context_length, pk) == ERR_OK);
    REQUIRE(variant->verify_mu(original, original_length, mu, pk) == ERR_OK);
    uint8 wrapped[FSMSW_ML_DSA_87_CRYPTO_BYTES];
    memset(wrapped, 0xA5, sizeof(wrapped));
    size_t wrapped_length = variant->signature_bytes - 1U;
    REQUIRE(primula_signature_sign_mu(variant->algorithm, sk, variant->secret_key_bytes,
                                     mu, sizeof(mu), wrapped, &wrapped_length) == IavStatusBufferTooSmall);
    REQUIRE(wrapped_length == variant->signature_bytes);
    REQUIRE(wrapped[0] == 0xA5);
    wrapped_length = sizeof(wrapped);
    REQUIRE(primula_signature_sign_mu(variant->algorithm, sk, variant->secret_key_bytes,
                                     mu, sizeof(mu), wrapped, &wrapped_length) == IavStatusOk);
    REQUIRE(wrapped_length == original_length);
    REQUIRE(memcmp(wrapped, original, original_length) == 0);
    REQUIRE(primula_signature_verify_mu(variant->algorithm, pk, variant->public_key_bytes,
                                       mu, sizeof(mu), wrapped, wrapped_length) == IavStatusOk);
    REQUIRE(primula_signature_verify_mu(variant->algorithm, pk, variant->public_key_bytes - 1U,
                                       mu, sizeof(mu), wrapped, wrapped_length) == IavStatusInvalidArgument);
    REQUIRE(primula_signature_verify_mu(variant->algorithm, pk, variant->public_key_bytes,
                                       mu, sizeof(mu), wrapped, wrapped_length - 1U) == IavStatusInvalidArgument);
    REQUIRE(primula_signature_verify_mu(variant->algorithm, pk, variant->public_key_bytes,
                                       mu, sizeof(mu) - 1U, wrapped, wrapped_length) == IavStatusInvalidArgument);
    wrapped[0] ^= 1U;
    REQUIRE(primula_signature_verify_mu(variant->algorithm, pk, variant->public_key_bytes,
                                       mu, sizeof(mu), wrapped, wrapped_length) == IavStatusVerificationFailed);


    memcpy(changed_mu, mu, sizeof(mu));
    changed_mu[0] ^= 1;
    REQUIRE(variant->verify_mu(original, original_length, changed_mu, pk) == ERR_NOT_OK);
    prepared[0] ^= 1;
    REQUIRE(variant->verify_mu(prepared, prepared_length, mu, pk) == ERR_NOT_OK);
    REQUIRE(variant->verify_mu(original, original_length - 1, mu, pk) == ERR_NOT_OK);
    REQUIRE(variant->sign_mu(prepared, &prepared_length, NULL_PTR, sk) == ERR_NOT_OK);
    REQUIRE(variant->verify_mu(original, original_length, NULL_PTR, pk) == ERR_NOT_OK);
    return 0;
}

int main(void)
{
    uint8 pk[FSMSW_ML_DSA_87_CRYPTO_PUBLICKEYBYTES];
    uint8 sk[FSMSW_ML_DSA_87_CRYPTO_SECRETKEYBYTES];
    const uint8 message[] = {0, 1, 2, 3, 4, 5};
    const uint8 context[] = {0x11, 0x22, 0x33};
    static uint8 large_message[65537U];
    uint8 maximum_context[255U];
    for (size_t i = 0; i < sizeof(large_message); ++i)
    {
        large_message[i] = (uint8)(17U * i + 3U);
    }
    memset(maximum_context, 0x55, sizeof(maximum_context));
    primula_signature_sizes unknown_sizes = {0U, 0U, 0U};
    REQUIRE(primula_signature_get_sizes(999U, &unknown_sizes) == IavStatusUnsupportedAlgorithm);
    REQUIRE(primula_signature_get_sizes(IavAlgorithmMlDsa44, NULL) == IavStatusInvalidArgument);
    memset(pk, 0xA5, sizeof(pk));
    memset(sk, 0xA5, sizeof(sk));
    REQUIRE(primula_signature_keypair(IavAlgorithmMlDsa44, pk, sizeof(pk), sk, sizeof(sk)) ==
            IavStatusCryptoFailure);
    for (size_t i = 0; i < FSMSW_ML_DSA_44_CRYPTO_PUBLICKEYBYTES; ++i) { REQUIRE(pk[i] == 0); }
    for (size_t i = 0; i < FSMSW_ML_DSA_44_CRYPTO_SECRETKEYBYTES; ++i) { REQUIRE(sk[i] == 0); }
    REQUIRE(iav_random_bytes_provider_register(fixture_random_bytes, NULL) == IavStatusOk);
    for (size_t i = 0; i < sizeof(variants) / sizeof(variants[0]); ++i)
    {
        const Variant* variant = &variants[i];
        primula_signature_sizes sizes;
        REQUIRE(primula_signature_get_sizes(variant->algorithm, &sizes) == IavStatusOk);
        REQUIRE(sizes.public_key_bytes == variant->public_key_bytes);
        REQUIRE(sizes.secret_key_bytes == variant->secret_key_bytes);
        REQUIRE(sizes.signature_bytes == variant->signature_bytes);
        memset(pk, 0xA5, sizeof(pk));
        REQUIRE(primula_signature_keypair(variant->algorithm, pk, sizes.public_key_bytes - 1U,
                                         sk, sizeof(sk)) == IavStatusBufferTooSmall);
        REQUIRE(pk[0] == 0xA5);
        REQUIRE(primula_signature_keypair(variant->algorithm, pk, sizeof(pk), sk, sizeof(sk)) == IavStatusOk);
        REQUIRE(check_case(variant, pk, sk, NULL, 0, NULL, 0, 0) == 0);
        REQUIRE(check_case(variant, pk, sk, message, sizeof(message), NULL, 0, 0) == 0);
        REQUIRE(check_case(variant, pk, sk, message, sizeof(message), NULL, 0, 2) == 0);
        REQUIRE(check_case(variant, pk, sk, message, sizeof(message), context, sizeof(context), 1) == 0);
        REQUIRE(check_case(variant, pk, sk, large_message, sizeof(large_message), NULL, 0, 0) == 0);
        REQUIRE(check_case(variant, pk, sk, large_message, sizeof(large_message), NULL, 0, 64) == 0);
        REQUIRE(check_case(variant, pk, sk, large_message, sizeof(large_message), NULL, 0, 65536) == 0);
        REQUIRE(check_case(variant, pk, sk, message, sizeof(message), maximum_context,
                           sizeof(maximum_context), 3) == 0);
        iav_primula_secure_clear(sk, sizeof(sk));
        printf("%s: eight differential cases passed, including altered-input rejection.\n", variant->name);
    }
    fail_random = 1;
    memset(pk, 0xA5, sizeof(pk));
    memset(sk, 0xA5, sizeof(sk));
    REQUIRE(primula_signature_keypair(IavAlgorithmMlDsa44, pk, sizeof(pk), sk, sizeof(sk)) ==
            IavStatusCryptoFailure);
    for (size_t i = 0; i < FSMSW_ML_DSA_44_CRYPTO_PUBLICKEYBYTES; ++i) { REQUIRE(pk[i] == 0); }
    for (size_t i = 0; i < FSMSW_ML_DSA_44_CRYPTO_SECRETKEYBYTES; ++i) { REQUIRE(sk[i] == 0); }
    fail_random = 0;
    REQUIRE(primula_signature_keypair(IavAlgorithmMlDsa44, pk, sizeof(pk), sk, sizeof(sk)) == IavStatusOk);
    iav_primula_secure_clear(sk, sizeof(sk));
    return 0;
}
