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

// Exercises the real C++ handler -> Rust FFI -> native Primula path with OpenSSL randomness.
#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/common/context/handler_init_params.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/sign_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/verify_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/sign/sign_executor.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/verify/verify_executor.hpp"
#include "score/crypto/src/daemon/provider/score_provider/pqc_provider/key_management/pqc_provider_key_handler.hpp"
#include "score/crypto/src/daemon/provider/score_provider/pqc_provider/operations/sign/pqc_provider_sign_handler.hpp"
#include "score/crypto/src/daemon/provider/score_provider/pqc_provider/operations/verify/pqc_provider_verify_handler.hpp"

#include "score/crypto/src/daemon/provider/score_provider/pqc_provider/pqc_provider_random.hpp"

#include <gtest/gtest.h>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "score/crypto/src/daemon/provider/score_provider/pqc_provider/pqc_provider_algorithm.hpp"

namespace
{
using namespace score::crypto::daemon;
using namespace score::crypto::daemon::provider::score_provider::pqc_provider;
using common::DaemonErrorCode;
using common::StreamOperationState;
namespace sign_ops = provider::handler::sign_handler_operations;
namespace verify_ops = provider::handler::verify_handler_operations;
constexpr common::ProviderId kProviderId{7U};

class PqcProviderNativeStreamingTest : public ::testing::TestWithParam<const char*>
{
  protected:
    ::score::crypto::AlgorithmDescriptor algorithm_{};
    std::unique_ptr<PqcProviderKeyHandler> key_;
    std::unique_ptr<PqcProviderSignHandler> sign_;
    std::unique_ptr<PqcProviderVerifyHandler> verify_;
    std::vector<std::uint8_t> signature_;

    void SetUp() override
    {
        ASSERT_TRUE(InitializePqcRandomProvider());
        algorithm_ = *::score::crypto::GetAlgorithmDescriptor(GetParam());
        const auto native_algorithm = Algorithm(algorithm_);
        ASSERT_TRUE(native_algorithm.has_value());
        pqc_provider_key_handle* native_key{nullptr};
        ASSERT_EQ(pqc_provider_keypair_generate(native_algorithm.value(), &native_key), PqcProviderStatusOk);
        ASSERT_NE(native_key, nullptr);
        key_management::ProviderKeyHandle handle{};
        handle.provider_id = kProviderId;
        handle.algorithm = algorithm_;
        handle.is_asymmetric = true;
        handle.material_kind = key_management::KeyMaterialKind::kPrivateKey;
        key_ = std::make_unique<PqcProviderKeyHandler>(native_key, std::vector<std::uint8_t>{}, handle);
        sign_ = std::make_unique<PqcProviderSignHandler>(
            std::make_unique<provider::score_provider::operations::sign::SignExecutor>(), algorithm_);
        verify_ = std::make_unique<PqcProviderVerifyHandler>(
            std::make_unique<provider::score_provider::operations::verify::VerifyExecutor>(), algorithm_);
        ASSERT_TRUE(sign_->InitializeContext(Params()).has_value());
        ASSERT_TRUE(verify_->InitializeContext(Params()).has_value());
        signature_.resize(algorithm_.output_size_bytes);
    }

    common::InitializationParams Params() const
    {
        common::InitializationParams params{};
        params.provider_id = kProviderId;
        params.bound_key_handler = key_.get();
        return params;
    }
    auto Sign(common::OperationAction action, common::RequestParameters request = {})
    {
        return sign_->Execute({common::actors::OP_ACTOR_SIGN_HANDLER, action}, request);
    }
    auto Verify(common::OperationAction action, common::RequestParameters request = {})
    {
        return verify_->Execute({common::actors::OP_ACTOR_VERIFY_HANDLER, action}, request);
    }
    score::cpp::span<std::uint8_t> Output()
    {
        return {signature_.data(), signature_.size()};
    }
    score::cpp::span<const std::uint8_t> Signature()
    {
        return {signature_.data(), signature_.size()};
    }
};

TEST_P(PqcProviderNativeStreamingTest, StreamingAndSingleShotInteroperateWithImportedPublicKeys)
{
    const auto native_algorithm = Algorithm(algorithm_);
    ASSERT_TRUE(native_algorithm.has_value());
    std::vector<std::uint8_t> public_key(algorithm_.encoded_public_key_size_bytes);
    std::size_t public_size = public_key.size();
    ASSERT_EQ(pqc_provider_public_key_export(key_->GetNativeHandle(), public_key.data(), &public_size),
              PqcProviderStatusOk);
    ASSERT_EQ(public_size, public_key.size());
    auto public_handle = key_->GetHandle();
    public_handle.material_kind = key_management::KeyMaterialKind::kPublicKey;
    PqcProviderKeyHandler imported{nullptr, std::move(public_key), public_handle};
    auto params = Params();
    params.bound_key_handler = &imported;
    ASSERT_TRUE(verify_->InitializeContext(params).has_value());

    // Empty and large messages cover no-update finalization and multiple SHAKE chunk boundaries.
    for (const auto length : {0U, 131073U})
    {
        std::vector<std::uint8_t> message(length);
        for (std::size_t i = 0; i < message.size(); ++i)
        {
            message[i] = static_cast<std::uint8_t>(i);
        }
        const score::cpp::span<const std::uint8_t> whole{message.data(), message.size()};
        ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
        for (std::size_t offset = 0; offset < message.size();)
        {
            const auto chunk = std::min<std::size_t>(65537U, message.size() - offset);
            ASSERT_TRUE(
                Sign(sign_ops::SIGN_UPDATE, {score::cpp::span<const std::uint8_t>{message.data() + offset, chunk}})
                    .has_value());
            offset += chunk;
        }
        const auto signed_result = Sign(sign_ops::SIGN_FINALIZE, {Output()});
        ASSERT_TRUE(signed_result.has_value());
        EXPECT_EQ(std::get<std::uint64_t>(signed_result->front()), algorithm_.output_size_bytes);
        auto verified = Verify(verify_ops::VERIFY_SS, {whole, Signature()});
        ASSERT_TRUE(verified.has_value());
        EXPECT_TRUE(std::get<bool>(verified->front()));

        ASSERT_TRUE(Sign(sign_ops::SIGN_SS, {whole, Output()}).has_value());
        ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
        ASSERT_TRUE(Verify(verify_ops::VERIFY_UPDATE, {whole}).has_value());
        verified = Verify(verify_ops::VERIFY_FINALIZE, {Signature()});
        ASSERT_TRUE(verified.has_value());
        EXPECT_TRUE(std::get<bool>(verified->front()));

        signature_[0] ^= 1U;
        ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
        ASSERT_TRUE(Verify(verify_ops::VERIFY_UPDATE, {whole}).has_value());
        verified = Verify(verify_ops::VERIFY_FINALIZE, {Signature()});
        ASSERT_TRUE(verified.has_value());
        EXPECT_FALSE(std::get<bool>(verified->front()));
        EXPECT_EQ(verify_->GetOperationState(), StreamOperationState::IDLE);
    }
    // Remove the borrowed imported-key binding before its local owner is destroyed.
    ASSERT_TRUE(verify_->InitializeContext(Params()).has_value());
}

TEST_P(PqcProviderNativeStreamingTest, BufferRetryPreservesStreamAndSingleShotIsBlockedAfterInit)
{
    const std::uint8_t message[]{1U, 2U, 3U};
    const score::cpp::span<const std::uint8_t> whole{message, sizeof(message)};
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    const auto blocked = Sign(sign_ops::SIGN_SS, {whole, Output()});
    ASSERT_FALSE(blocked.has_value());
    EXPECT_EQ(blocked.error(), DaemonErrorCode::kOperationInProgress);
    ASSERT_TRUE(Sign(sign_ops::SIGN_UPDATE, {whole}).has_value());
    std::uint8_t short_buffer[1U]{};
    const auto too_small =
        Sign(sign_ops::SIGN_FINALIZE, {score::cpp::span<std::uint8_t>{short_buffer, sizeof(short_buffer)}});
    ASSERT_FALSE(too_small.has_value());
    EXPECT_EQ(too_small.error(), DaemonErrorCode::kInsufficientBufferSize);
    ASSERT_TRUE(Sign(sign_ops::SIGN_FINALIZE, {Output()}).has_value());

    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    const auto verify_blocked = Verify(verify_ops::VERIFY_SS, {whole, Signature()});
    ASSERT_FALSE(verify_blocked.has_value());
    EXPECT_EQ(verify_blocked.error(), DaemonErrorCode::kOperationInProgress);
    ASSERT_TRUE(Verify(verify_ops::VERIFY_UPDATE, {whole}).has_value());
    const auto short_signature =
        Verify(verify_ops::VERIFY_FINALIZE, {score::cpp::span<const std::uint8_t>{short_buffer, sizeof(short_buffer)}});
    ASSERT_FALSE(short_signature.has_value());
    EXPECT_EQ(short_signature.error(), DaemonErrorCode::kInvalidArgument);
    const auto verified = Verify(verify_ops::VERIFY_FINALIZE, {Signature()});
    ASSERT_TRUE(verified.has_value());
    EXPECT_TRUE(std::get<bool>(verified->front()));
}

TEST_P(PqcProviderNativeStreamingTest, InitializedStreamsSurviveSourceKeyRelease)
{
    const std::uint8_t message[]{5U, 6U, 7U};
    const score::cpp::span<const std::uint8_t> whole{message, sizeof(message)};
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    ASSERT_TRUE(key_->Release().has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_UPDATE, {whole}).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_UPDATE, {whole}).has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_FINALIZE, {Output()}).has_value());
    const auto verified = Verify(verify_ops::VERIFY_FINALIZE, {Signature()});
    ASSERT_TRUE(verified.has_value());
    EXPECT_TRUE(std::get<bool>(verified->front()));
    EXPECT_FALSE(Sign(sign_ops::SIGN_INIT).has_value());
    EXPECT_FALSE(Verify(verify_ops::VERIFY_INIT).has_value());
}

TEST_P(PqcProviderNativeStreamingTest, RestartAndResetDiscardPreviousMessage)
{
    const std::uint8_t discarded[]{1U, 2U};
    const std::uint8_t message[]{3U, 4U};
    const score::cpp::span<const std::uint8_t> old{discarded, sizeof(discarded)};
    const score::cpp::span<const std::uint8_t> whole{message, sizeof(message)};
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_UPDATE, {old}).has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_UPDATE, {whole}).has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_FINALIZE, {Output()}).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_UPDATE, {old}).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_RESET).has_value());
    const auto verified = Verify(verify_ops::VERIFY_SS, {whole, Signature()});
    ASSERT_TRUE(verified.has_value());
    EXPECT_TRUE(std::get<bool>(verified->front()));
}

INSTANTIATE_TEST_SUITE_P(MlDsa,
                         PqcProviderNativeStreamingTest,
                         ::testing::Values("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"));
}  // namespace
