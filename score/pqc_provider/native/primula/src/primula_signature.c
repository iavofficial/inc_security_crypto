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

#include "primula_signature.h"
#include "primula_message_stream.h"
#include "FsmSw_CommonLib.h"
#include "ML_DSA_44_api.h"
#include "ML_DSA_65_api.h"
#include "ML_DSA_87_api.h"
#include "iav_primula_rng_internal.h"

typedef struct
{
    uint32_t algorithm;
    primula_signature_sizes sizes;
    void (*keypair)(uint8*, uint8*);
    uint8 (*sign_mu)(uint8*, uint32*, const uint8*, const uint8*);
    uint8 (*verify_mu)(const uint8*, uint32, const uint8*, const uint8*);
} signature_descriptor;

static const signature_descriptor signatures[] = {
    {IavAlgorithmMlDsa44,
     {FSMSW_ML_DSA_44_CRYPTO_PUBLICKEYBYTES, FSMSW_ML_DSA_44_CRYPTO_SECRETKEYBYTES,
      FSMSW_ML_DSA_44_CRYPTO_BYTES},
     ML_DSA_44_Crypto_Sign_KeyPair, ML_DSA_44_Crypto_Sign_Signature_FromMu,
     ML_DSA_44_Crypto_Sign_Verify_FromMu},
    {IavAlgorithmMlDsa65,
     {FSMSW_ML_DSA_65_CRYPTO_PUBLICKEYBYTES, FSMSW_ML_DSA_65_CRYPTO_SECRETKEYBYTES,
      FSMSW_ML_DSA_65_CRYPTO_BYTES},
     ML_DSA_65_Crypto_Sign_KeyPair, ML_DSA_65_Crypto_Sign_Signature_FromMu,
     ML_DSA_65_Crypto_Sign_Verify_FromMu},
    {IavAlgorithmMlDsa87,
     {FSMSW_ML_DSA_87_CRYPTO_PUBLICKEYBYTES, FSMSW_ML_DSA_87_CRYPTO_SECRETKEYBYTES,
      FSMSW_ML_DSA_87_CRYPTO_BYTES},
     ML_DSA_87_Crypto_Sign_KeyPair, ML_DSA_87_Crypto_Sign_Signature_FromMu,
     ML_DSA_87_Crypto_Sign_Verify_FromMu},
};

static const signature_descriptor* find_signature(uint32_t algorithm)
{
    for (size_t i = 0U; i < sizeof(signatures) / sizeof(signatures[0]); ++i)
    {
        if (signatures[i].algorithm == algorithm)
        {
            return &signatures[i];
        }
    }
    return NULL;
}

iav_status primula_signature_get_sizes(uint32_t algorithm, primula_signature_sizes* sizes)
{
    if (sizes == NULL)
    {
        return IavStatusInvalidArgument;
    }
    const signature_descriptor* descriptor = find_signature(algorithm);
    if (descriptor == NULL)
    {
        return IavStatusUnsupportedAlgorithm;
    }
    *sizes = descriptor->sizes;
    return IavStatusOk;
}

iav_status primula_signature_keypair(uint32_t algorithm,
                                     uint8_t* public_key, size_t public_capacity,
                                     uint8_t* secret_key, size_t secret_capacity)
{
    const signature_descriptor* descriptor = find_signature(algorithm);
    if (descriptor == NULL)
    {
        return IavStatusUnsupportedAlgorithm;
    }
    if (public_key == NULL || secret_key == NULL)
    {
        return IavStatusInvalidArgument;
    }
    if (public_capacity < descriptor->sizes.public_key_bytes ||
        secret_capacity < descriptor->sizes.secret_key_bytes)
    {
        return IavStatusBufferTooSmall;
    }
    if (!iav_primula_rng_operation_begin())
    {
        iav_primula_secure_clear(public_key, descriptor->sizes.public_key_bytes);
        iav_primula_secure_clear(secret_key, descriptor->sizes.secret_key_bytes);
        return IavStatusCryptoFailure;
    }
    descriptor->keypair(public_key, secret_key);
    if (!iav_primula_rng_operation_end())
    {
        iav_primula_secure_clear(public_key, descriptor->sizes.public_key_bytes);
        iav_primula_secure_clear(secret_key, descriptor->sizes.secret_key_bytes);
        return IavStatusCryptoFailure;
    }
    return IavStatusOk;
}

iav_status primula_signature_sign_mu(uint32_t algorithm,
                                     const uint8_t* secret_key, size_t secret_key_len,
                                     const uint8_t* mu, size_t mu_len,
                                     uint8_t* signature, size_t* signature_len)
{
    const signature_descriptor* descriptor = find_signature(algorithm);
    if (descriptor == NULL)
    {
        return IavStatusUnsupportedAlgorithm;
    }
    if (secret_key == NULL || secret_key_len != descriptor->sizes.secret_key_bytes ||
        mu == NULL || mu_len != PRIMULA_MESSAGE_REPRESENTATIVE_SIZE || signature_len == NULL)
    {
        return IavStatusInvalidArgument;
    }
    if (*signature_len < descriptor->sizes.signature_bytes)
    {
        *signature_len = descriptor->sizes.signature_bytes;
        return IavStatusBufferTooSmall;
    }
    if (signature == NULL)
    {
        return IavStatusInvalidArgument;
    }
    uint32 written = 0U;
    if (descriptor->sign_mu(signature, &written, mu, secret_key) != ERR_OK ||
        written != descriptor->sizes.signature_bytes)
    {
        iav_primula_secure_clear(signature, descriptor->sizes.signature_bytes);
        *signature_len = 0U;
        return IavStatusCryptoFailure;
    }
    *signature_len = written;
    return IavStatusOk;
}

iav_status primula_signature_verify_mu(uint32_t algorithm,
                                       const uint8_t* public_key, size_t public_key_len,
                                       const uint8_t* mu, size_t mu_len,
                                       const uint8_t* signature, size_t signature_len)
{
    const signature_descriptor* descriptor = find_signature(algorithm);
    if (descriptor == NULL)
    {
        return IavStatusUnsupportedAlgorithm;
    }
    if (public_key == NULL || public_key_len != descriptor->sizes.public_key_bytes ||
        mu == NULL || mu_len != PRIMULA_MESSAGE_REPRESENTATIVE_SIZE ||
        signature == NULL || signature_len != descriptor->sizes.signature_bytes)
    {
        return IavStatusInvalidArgument;
    }
    const uint8 result = descriptor->verify_mu(signature, (uint32)signature_len, mu, public_key);
    if (result == ERR_OK)
    {
        return IavStatusOk;
    }
    return result == ERR_NOT_OK ? IavStatusVerificationFailed : IavStatusCryptoFailure;
}
