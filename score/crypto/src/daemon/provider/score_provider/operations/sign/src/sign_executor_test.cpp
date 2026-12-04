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

#include "score/crypto/src/daemon/provider/score_provider/operations/sign/sign_executor.hpp"
#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/sign_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/sign/score_sign_handler.hpp"

#include <gtest/gtest.h>

namespace score::crypto::daemon::provider::score_provider::operations::sign
{
namespace
{
namespace sign_ops = handler::sign_handler_operations;
constexpr auto kSignActor = common::actors::OP_ACTOR_SIGN_HANDLER;
using common::DaemonErrorCode;
using common::StreamOperationState;

class TestSignHandler final : public ScoreSignHandler
{
  public:
    TestSignHandler() : ScoreSignHandler{std::make_unique<SignExecutor>(), AlgorithmDescriptor{}} {}

    Expected<std::size_t, DaemonErrorCode> SingleShotSign(
        score::cpp::span<const std::uint8_t>, score::cpp::span<std::uint8_t> signature) override
    {
        ++calls;
        signature[0] = 0xA5U;
        signature[1] = 0x5AU;
        return std::size_t{2U};
    }

    unsigned calls{0U};
};

class SignExecutorTest : public ::testing::Test
{
  protected:
    TestSignHandler handler_;
    const std::uint8_t message_[1U]{1U};
    std::uint8_t signature_[2U]{};

    Expected<common::ResponseParameters, DaemonErrorCode> SingleShot()
    {
        common::RequestParameters request{
            score::cpp::span<const std::uint8_t>{message_, 1U},
            score::cpp::span<std::uint8_t>{signature_, 2U}};
        return handler_.Execute({kSignActor, sign_ops::SIGN_SS}, request);
    }
};

TEST_F(SignExecutorTest, SingleShotRunsWhenIdle)
{
    const auto result = SingleShot();
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->size(), 1U);
    EXPECT_EQ(std::get<std::uint64_t>(result->front()), 2U);
    EXPECT_EQ(handler_.calls, 1U);
    EXPECT_EQ(signature_[0], 0xA5U);
    EXPECT_EQ(signature_[1], 0x5AU);
    EXPECT_EQ(handler_.GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(SignExecutorTest, SingleShotRejectsInitializedAndActiveStreams)
{
    for (const auto state : {StreamOperationState::STREAM_INITIALIZED, StreamOperationState::STREAM_ACTIVE})
    {
        handler_.SetOperationState(state);
        const auto result = SingleShot();
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), DaemonErrorCode::kOperationInProgress);
        EXPECT_EQ(handler_.GetOperationState(), state);
    }
    EXPECT_EQ(handler_.calls, 0U);
    EXPECT_EQ(signature_[0], 0U);
    EXPECT_EQ(signature_[1], 0U);
}

TEST_F(SignExecutorTest, ResetAllowsSingleShotAfterInit)
{
    handler_.SetOperationState(StreamOperationState::STREAM_INITIALIZED);
    common::RequestParameters request;
    ASSERT_TRUE(handler_.Execute({kSignActor, sign_ops::SIGN_RESET}, request).has_value());
    EXPECT_EQ(handler_.GetOperationState(), StreamOperationState::IDLE);
    ASSERT_TRUE(SingleShot().has_value());
    EXPECT_EQ(handler_.calls, 1U);
}
}  // namespace
}  // namespace score::crypto::daemon::provider::score_provider::operations::sign
