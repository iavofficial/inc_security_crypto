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

#include <gtest/gtest.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

namespace
{
pqc_provider_random_bytes_callback callback{nullptr};
void* callback_data{nullptr};
unsigned registrations{0U};
bool fail_random{false};
std::vector<int> random_sizes;
}  // namespace

extern "C" pqc_provider_status pqc_provider_random_bytes_provider_register(
    pqc_provider_random_bytes_callback registered,
    void* user_data)
{
    ++registrations;
    callback = registered;
    callback_data = user_data;
    return PqcProviderStatusOk;
}

extern "C" int RAND_priv_bytes(unsigned char* output, int length)
{
    random_sizes.push_back(length);
    if (fail_random)
    {
        return 0;
    }
    std::memset(output, 0xA5, static_cast<std::size_t>(length));
    return 1;
}

namespace
{
using score::crypto::daemon::provider::score_provider::pqc_provider::InitializePqcRandomProvider;

TEST(PqcProviderRandomTest, InstallsOnceAndUsesProcessLifetimeCallback)
{
    ASSERT_TRUE(InitializePqcRandomProvider());
    ASSERT_NE(callback, nullptr);
    EXPECT_EQ(callback_data, nullptr);
    EXPECT_EQ(registrations, 1U);
    EXPECT_TRUE(InitializePqcRandomProvider());
    EXPECT_EQ(registrations, 1U);
}

TEST(PqcProviderRandomTest, FillsBoundedChunksWithoutTouchingGuards)
{
    ASSERT_TRUE(InitializePqcRandomProvider());
    fail_random = false;
    random_sizes.clear();
    random_sizes.reserve(4U);
    std::vector<std::uint8_t> bytes(65539U, 0U);
    ASSERT_EQ(callback(bytes.data() + 1U, 65537U, callback_data), 0);
    EXPECT_EQ(random_sizes, (std::vector<int>{65536, 1}));
    EXPECT_EQ(bytes.front(), 0U);
    EXPECT_EQ(bytes.back(), 0U);
    EXPECT_TRUE(std::all_of(bytes.begin() + 1, bytes.end() - 1, [](auto value) {
        return value == 0xA5U;
    }));
}

TEST(PqcProviderRandomTest, ReportsFailuresAndAcceptsEmptyRequests)
{
    ASSERT_TRUE(InitializePqcRandomProvider());
    random_sizes.clear();
    random_sizes.reserve(4U);
    std::uint8_t bytes[8U]{};
    fail_random = true;
    EXPECT_EQ(callback(bytes, sizeof(bytes), callback_data), 1);
    EXPECT_EQ(random_sizes, (std::vector<int>{8}));
    fail_random = false;
    EXPECT_EQ(callback(bytes, sizeof(bytes), callback_data), 0);
    EXPECT_EQ(callback(nullptr, 0U, callback_data), 0);
    EXPECT_EQ(callback(nullptr, 1U, callback_data), 1);
}
}  // namespace
