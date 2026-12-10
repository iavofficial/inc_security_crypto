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

#ifndef SCORE_PQC_PROVIDER_NATIVE_PRIMULA_MESSAGE_STREAM_H
#define SCORE_PQC_PROVIDER_NATIVE_PRIMULA_MESSAGE_STREAM_H

#include "iav_primula_ffi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PRIMULA_MESSAGE_REPRESENTATIVE_SIZE 64U

typedef struct primula_message_stream primula_message_stream;

/// Initialize pure ML-DSA message processing from the public key and context.
/// public_key_len must match an ML-DSA public-key size; context_len is at most 255.
/// stream must point to a null output slot. On failure it remains null.
/// The key/context inputs are processed before return and are not retained.
iav_status primula_message_stream_init(const uint8_t* public_key,
                                       size_t public_key_len,
                                       const uint8_t* context,
                                       size_t context_len,
                                       primula_message_stream** stream);

/// Absorb a fragment immediately. Null data is allowed only for zero length.
/// Lengths exceeding the underlying uint32 API are processed in bounded pieces.
/// Invalid arguments leave the active state unchanged.
iav_status primula_message_stream_update(primula_message_stream* stream,
                                         const uint8_t* message,
                                         size_t message_len);

/// Calculate the 64-byte internal message representative from a state copy.
/// The active stream is unchanged so a failed signing/verification can retry.
/// mu_capacity must be at least PRIMULA_MESSAGE_REPRESENTATIVE_SIZE.
iav_status primula_message_stream_snapshot_mu(const primula_message_stream* stream,
                                              uint8_t* mu,
                                              size_t mu_capacity);

/// Wipe and release a live context. Null is allowed.
void primula_message_stream_destroy(primula_message_stream* stream);

#ifdef __cplusplus
}
#endif

#endif  // SCORE_PQC_PROVIDER_NATIVE_PRIMULA_MESSAGE_STREAM_H
