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

#include "score/crypto/src/daemon/provider/score_provider/pqc_provider/pqc_provider_random.hpp"
#include "score/pqc_provider/include/pqc_provider_ffi.h"

#include <openssl/rand.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>

namespace score::crypto::daemon::provider::score_provider::pqc_provider
{
namespace
{
constexpr std::size_t kRandomChunkSize{65536U};
static_assert(kRandomChunkSize <= static_cast<std::size_t>(std::numeric_limits<int>::max()));

int GeneratePrivateRandomBytes(std::uint8_t* output, std::size_t length, void*) noexcept
{
    if (output == nullptr && length != 0U)
    {
        return 1;
    }
    while (length != 0U)
    {
        const auto chunk = std::min(length, kRandomChunkSize);
        if (RAND_priv_bytes(output, static_cast<int>(chunk)) != 1)
        {
            return 1;
        }
        output += chunk;
        length -= chunk;
    }
    return 0;
}
}  // namespace

bool InitializePqcRandomProvider() noexcept
{
    // Function-local static initialization serializes concurrent provider startup.
    static const bool initialized = []() noexcept {
        const auto status = pqc_provider_random_bytes_provider_register(GeneratePrivateRandomBytes, nullptr);
        // With a non-null callback, InvalidArgument means a provider was already registered.
        return status == PqcProviderStatusOk || status == PqcProviderStatusInvalidArgument;
    }();
    return initialized;
}
}  // namespace score::crypto::daemon::provider::score_provider::pqc_provider
