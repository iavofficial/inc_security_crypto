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

#include "primula_message_stream.h"
#include "FsmSw_Fips202.h"
#include "ML_DSA_44_api.h"
#include "ML_DSA_65_api.h"
#include "ML_DSA_87_api.h"
#include "ML_DSA_params.h"
#include "iav_primula_rng_internal.h"

#include <stdint.h>
#include <stdlib.h>

_Static_assert(CRHBYTES_ML_DSA == PRIMULA_MESSAGE_REPRESENTATIVE_SIZE,
               "The ML-DSA message representative must be 64 bytes");

struct primula_message_stream
{
    shake256incctx state;
};

enum { PRIMULA_ABSORB_CHUNK_SIZE = 65536U };

iav_status primula_message_stream_init(const uint8_t* public_key,
                                       size_t public_key_len,
                                       const uint8_t* context,
                                       size_t context_len,
                                       primula_message_stream** stream)
{
    if (stream == NULL || *stream != NULL || public_key == NULL ||
        (public_key_len != FSMSW_ML_DSA_44_CRYPTO_PUBLICKEYBYTES &&
         public_key_len != FSMSW_ML_DSA_65_CRYPTO_PUBLICKEYBYTES &&
         public_key_len != FSMSW_ML_DSA_87_CRYPTO_PUBLICKEYBYTES) ||
        context_len > 255U || (context == NULL && context_len != 0U))
    {
        return IavStatusInvalidArgument;
    }

    primula_message_stream* created = calloc(1U, sizeof(*created));
    if (created == NULL)
    {
        return IavStatusCryptoFailure;
    }
    uint8_t tr[TRBYTES_ML_DSA];
    const uint8_t prefix[2U] = {0U, (uint8_t)context_len};
    FsmSw_Fips202_Shake256(tr, TRBYTES_ML_DSA, public_key, (uint32)public_key_len);
    FsmSw_Fips202_Shake256_IncInit(&created->state);
    FsmSw_Fips202_Shake256_IncAbsorb(&created->state, tr, TRBYTES_ML_DSA);
    FsmSw_Fips202_Shake256_IncAbsorb(&created->state, prefix, 2U);
    if (context_len != 0U)
    {
        FsmSw_Fips202_Shake256_IncAbsorb(&created->state, context, (uint32)context_len);
    }
    iav_primula_secure_clear(tr, sizeof(tr));
    *stream = created;
    return IavStatusOk;
}

iav_status primula_message_stream_update(primula_message_stream* stream,
                                         const uint8_t* message,
                                         size_t message_len)
{
    if (stream == NULL || (message == NULL && message_len != 0U))
    {
        return IavStatusInvalidArgument;
    }
    while (message_len != 0U)
    {
        const uint32 chunk_len = message_len > PRIMULA_ABSORB_CHUNK_SIZE
                                     ? PRIMULA_ABSORB_CHUNK_SIZE : (uint32)message_len;
        FsmSw_Fips202_Shake256_IncAbsorb(&stream->state, message, chunk_len);
        message += chunk_len;
        message_len -= chunk_len;
    }
    return IavStatusOk;
}

iav_status primula_message_stream_snapshot_mu(const primula_message_stream* stream,
                                              uint8_t* mu,
                                              size_t mu_capacity)
{
    if (stream == NULL || mu == NULL)
    {
        return IavStatusInvalidArgument;
    }
    if (mu_capacity < PRIMULA_MESSAGE_REPRESENTATIVE_SIZE)
    {
        return IavStatusBufferTooSmall;
    }
    shake256incctx snapshot;
    FsmSw_Fips202_Shake256_IncCtxClone(&snapshot, &stream->state);
    FsmSw_Fips202_Shake256_IncFinalize(&snapshot);
    FsmSw_Fips202_Shake256_IncSqueeze(mu, CRHBYTES_ML_DSA, &snapshot);
    iav_primula_secure_clear(&snapshot, sizeof(snapshot));
    return IavStatusOk;
}

void primula_message_stream_destroy(primula_message_stream* stream)
{
    if (stream != NULL)
    {
        iav_primula_secure_clear(stream, sizeof(*stream));
        free(stream);
    }
}
