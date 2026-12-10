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

// Controlled FFI for C++ validation tests only. Opaque sentinel handles are
// never dereferenced. No resources or cryptographic results are created.
#include "score/pqc_provider/include/pqc_provider_ffi.h"

extern "C" {
pqc_provider_status pqc_provider_keypair_generate(pqc_provider_algorithm, pqc_provider_key_handle**)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status pqc_provider_public_key_export(const pqc_provider_key_handle*, uint8_t*, size_t*)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status pqc_provider_sign(const pqc_provider_key_handle*, const uint8_t*, size_t, uint8_t*, size_t*)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status pqc_provider_verify(const pqc_provider_key_handle*, const uint8_t*, size_t, const uint8_t*, size_t)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status pqc_provider_verify_public_key(pqc_provider_algorithm,
                                                   const uint8_t*,
                                                   size_t,
                                                   const uint8_t*,
                                                   size_t,
                                                   const uint8_t*,
                                                   size_t)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status pqc_provider_sign_init(const pqc_provider_key_handle*, pqc_provider_sign_stream**)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status pqc_provider_sign_update(pqc_provider_sign_stream*, const uint8_t*, size_t)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status pqc_provider_sign_finalize(pqc_provider_sign_stream*, uint8_t*, size_t*)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

void pqc_provider_sign_stream_destroy(pqc_provider_sign_stream*) {}

pqc_provider_status pqc_provider_verify_init(const pqc_provider_key_handle*, pqc_provider_verify_stream**)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status pqc_provider_verify_public_key_init(pqc_provider_algorithm,
                                                        const uint8_t*,
                                                        size_t,
                                                        pqc_provider_verify_stream**)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status pqc_provider_verify_update(pqc_provider_verify_stream*, const uint8_t*, size_t)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status pqc_provider_verify_finalize(pqc_provider_verify_stream*, const uint8_t*, size_t)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

void pqc_provider_verify_stream_destroy(pqc_provider_verify_stream*) {}

pqc_provider_status pqc_provider_kem_keypair_generate(pqc_provider_algorithm, pqc_provider_key_handle**)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status pqc_provider_kem_public_key_export(const pqc_provider_key_handle*, uint8_t*, size_t*)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status
pqc_provider_kem_encapsulate(pqc_provider_algorithm, const uint8_t*, size_t, uint8_t*, size_t*, uint8_t*, size_t*)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

pqc_provider_status pqc_provider_kem_decapsulate(const pqc_provider_key_handle*,
                                                 const uint8_t*,
                                                 size_t,
                                                 uint8_t*,
                                                 size_t*)
{
    return PqcProviderStatusUnsupportedAlgorithm;
}

void pqc_provider_key_destroy(pqc_provider_key_handle*) {}

pqc_provider_status pqc_provider_random_bytes_provider_register(pqc_provider_random_bytes_callback callback, void*)
{
    return callback == nullptr ? PqcProviderStatusInvalidArgument : PqcProviderStatusOk;
}

}  // extern "C"
