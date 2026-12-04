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

#ifndef SCORE_PQC_PROVIDER_NATIVE_PRIMULA_SIGNATURE_H
#define SCORE_PQC_PROVIDER_NATIVE_PRIMULA_SIGNATURE_H

#include "iav_primula_ffi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct primula_signature_sizes
{
    size_t public_key_bytes;
    size_t secret_key_bytes;
    size_t signature_bytes;
} primula_signature_sizes;

/// Query sizes for ML-DSA algorithm IDs 1, 2, and 3. Output changes only on success.
iav_status primula_signature_get_sizes(uint32_t algorithm, primula_signature_sizes* sizes);

/// Generate into separate caller-owned buffers using the registered entropy provider.
/// Capacities must hold the queried key sizes. Entropy failure clears the key outputs.
iav_status primula_signature_keypair(uint32_t algorithm,
                                     uint8_t* public_key, size_t public_capacity,
                                     uint8_t* secret_key, size_t secret_capacity);

/// Sign the 64-byte internal message representative using a generated secret key.
/// signature_len is input capacity and output length; too-small capacity reports the required size.
iav_status primula_signature_sign_mu(uint32_t algorithm,
                                     const uint8_t* secret_key, size_t secret_key_len,
                                     const uint8_t* mu, size_t mu_len,
                                     uint8_t* signature, size_t* signature_len);

/// Verify a well-sized signature. A cryptographic mismatch returns VerificationFailed;
/// malformed lengths/pointers return InvalidArgument.
iav_status primula_signature_verify_mu(uint32_t algorithm,
                                       const uint8_t* public_key, size_t public_key_len,
                                       const uint8_t* mu, size_t mu_len,
                                       const uint8_t* signature, size_t signature_len);

#ifdef __cplusplus
}
#endif

#endif  // SCORE_PQC_PROVIDER_NATIVE_PRIMULA_SIGNATURE_H
