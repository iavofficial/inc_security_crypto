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

// This test provides a controlled C ABI backend. It checks handler dispatch and
// ownership, not cryptographic correctness. Production still links the Rust FFI.
#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/common/context/handler_init_params.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/sign_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/verify_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/sign/sign_executor.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/verify/verify_executor.hpp"
#include "score/crypto/src/daemon/provider/score_provider/pqc_provider/key_management/pqc_provider_key_handler.hpp"
#include "score/crypto/src/daemon/provider/score_provider/pqc_provider/operations/sign/pqc_provider_sign_handler.hpp"
#include "score/crypto/src/daemon/provider/score_provider/pqc_provider/operations/verify/pqc_provider_verify_handler.hpp"

#include <gtest/gtest.h>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

struct pqc_provider_key_handle
{};
struct pqc_provider_sign_stream
{};
struct pqc_provider_verify_stream
{};

namespace
{
struct Backend
{
    pqc_provider_status init_status{PqcProviderStatusOk};
    pqc_provider_status update_status{PqcProviderStatusOk};
    pqc_provider_status finalize_status{PqcProviderStatusOk};
    bool partial_init{false};
    bool null_init{false};
    bool wrong_signature_size{false};
    std::size_t signature_size{2420U};
    unsigned sign_destroyed{0U};
    unsigned verify_destroyed{0U};
    unsigned native_verify_inits{0U};
    unsigned public_verify_inits{0U};
    unsigned single_shots{0U};
    const std::uint8_t* last_fragment{nullptr};
    const std::uint8_t* signature{nullptr};
    std::size_t signature_length{0U};
    std::vector<std::uint8_t> message;
    std::vector<std::uint8_t> public_key;
    pqc_provider_algorithm algorithm{PqcProviderAlgorithmMlDsa44};
} backend;

void Update(const std::uint8_t* message, std::size_t length)
{
    backend.last_fragment = message;
    if (backend.update_status == PqcProviderStatusOk && length != 0U)
    {
        backend.message.insert(backend.message.end(), message, message + length);
    }
}
}  // namespace

extern "C"
{
pqc_provider_status pqc_provider_sign_init(const pqc_provider_key_handle*, pqc_provider_sign_stream** stream)
{
    backend.message.clear();
    if (!backend.null_init && (backend.init_status == PqcProviderStatusOk || backend.partial_init))
    {
        *stream = new pqc_provider_sign_stream{};
    }
    return backend.init_status;
}
pqc_provider_status pqc_provider_sign_update(pqc_provider_sign_stream*, const std::uint8_t* message, std::size_t length)
{
    Update(message, length);
    return backend.update_status;
}
pqc_provider_status pqc_provider_sign_finalize(pqc_provider_sign_stream*, std::uint8_t* signature, std::size_t* length)
{
    if (backend.finalize_status == PqcProviderStatusOk)
    {
        std::fill_n(signature, backend.signature_size, 0xA5U);
        *length = backend.wrong_signature_size ? 1U : backend.signature_size;
    }
    return backend.finalize_status;
}
void pqc_provider_sign_stream_destroy(pqc_provider_sign_stream* stream)
{
    if (stream != nullptr)
    {
        ++backend.sign_destroyed;
        delete stream;
    }
}
pqc_provider_status pqc_provider_verify_init(const pqc_provider_key_handle*, pqc_provider_verify_stream** stream)
{
    ++backend.native_verify_inits;
    backend.message.clear();
    if (!backend.null_init && (backend.init_status == PqcProviderStatusOk || backend.partial_init))
    {
        *stream = new pqc_provider_verify_stream{};
    }
    return backend.init_status;
}
pqc_provider_status pqc_provider_verify_public_key_init(pqc_provider_algorithm algorithm,
    const std::uint8_t* key, std::size_t length, pqc_provider_verify_stream** stream)
{
    const auto status = pqc_provider_verify_init(nullptr, stream);
    --backend.native_verify_inits;
    ++backend.public_verify_inits;
    backend.algorithm = algorithm;
    backend.public_key.assign(key, key + length);
    return status;
}
pqc_provider_status pqc_provider_verify_update(pqc_provider_verify_stream*,
                                               const std::uint8_t* message,
                                               std::size_t length)
{
    Update(message, length);
    return backend.update_status;
}
pqc_provider_status pqc_provider_verify_finalize(pqc_provider_verify_stream*,
                                                 const std::uint8_t* signature,
                                                 std::size_t length)
{
    backend.signature = signature;
    backend.signature_length = length;
    return backend.finalize_status;
}
void pqc_provider_verify_stream_destroy(pqc_provider_verify_stream* stream)
{
    if (stream != nullptr)
    {
        ++backend.verify_destroyed;
        delete stream;
    }
}
void pqc_provider_key_destroy(pqc_provider_key_handle* key)
{
    delete key;
}
pqc_provider_status pqc_provider_sign(const pqc_provider_key_handle*, const std::uint8_t*, std::size_t,
    std::uint8_t*, std::size_t*)
{
    ++backend.single_shots;
    return PqcProviderStatusCryptoFailure;
}
pqc_provider_status pqc_provider_verify(const pqc_provider_key_handle*, const std::uint8_t*, std::size_t,
    const std::uint8_t*, std::size_t)
{
    ++backend.single_shots;
    return PqcProviderStatusCryptoFailure;
}
pqc_provider_status pqc_provider_verify_public_key(pqc_provider_algorithm, const std::uint8_t*, std::size_t,
    const std::uint8_t*, std::size_t, const std::uint8_t*, std::size_t)
{
    ++backend.single_shots;
    return PqcProviderStatusCryptoFailure;
}
}  // extern "C"

namespace
{
using namespace score::crypto::daemon;
using namespace score::crypto::daemon::provider::score_provider::pqc_provider;
using common::DaemonErrorCode;
using common::StreamOperationState;
namespace sign_ops = provider::handler::sign_handler_operations;
namespace verify_ops = provider::handler::verify_handler_operations;
constexpr common::ProviderId kProviderId{7U};

class PqcProviderStreamingTest : public ::testing::TestWithParam<const char*>
{
  protected:
    ::score::crypto::AlgorithmDescriptor algorithm_{};
    std::unique_ptr<PqcProviderKeyHandler> key_;
    std::unique_ptr<PqcProviderSignHandler> sign_;
    std::unique_ptr<PqcProviderVerifyHandler> verify_;
    std::vector<std::uint8_t> signature_;

    void SetUp() override
    {
        backend = Backend{};
        algorithm_ = *::score::crypto::GetAlgorithmDescriptor(GetParam());
        backend.signature_size = algorithm_.output_size_bytes;
        key_management::ProviderKeyHandle handle{};
        handle.provider_id = kProviderId;
        handle.algorithm = algorithm_;
        handle.is_asymmetric = true;
        handle.material_kind = key_management::KeyMaterialKind::kPrivateKey;
        key_ = std::make_unique<PqcProviderKeyHandler>(
            new pqc_provider_key_handle{}, std::vector<std::uint8_t>{}, handle);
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

TEST_P(PqcProviderStreamingTest, PassesFragmentsDirectlyAndFinalizesSignatures)
{
    const std::uint8_t first[]{1U, 2U};
    const std::uint8_t second[]{3U};
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_UPDATE, {score::cpp::span<const std::uint8_t>{first, 2U}}).has_value());
    EXPECT_EQ(backend.last_fragment, first);
    ASSERT_TRUE(Sign(sign_ops::SIGN_UPDATE, {score::cpp::span<const std::uint8_t>{second, 1U}}).has_value());
    EXPECT_EQ(backend.last_fragment, second);
    EXPECT_EQ(backend.message, (std::vector<std::uint8_t>{1U, 2U, 3U}));
    auto result = Sign(sign_ops::SIGN_FINALIZE, {Output()});
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->size(), 1U);
    EXPECT_EQ(std::get<std::uint64_t>(result->front()), algorithm_.output_size_bytes);
    EXPECT_EQ(signature_.front(), 0xA5U);
    EXPECT_EQ(backend.sign_destroyed, 1U);
    EXPECT_EQ(sign_->GetOperationState(), StreamOperationState::IDLE);
    EXPECT_EQ(backend.single_shots, 0U);
}

TEST_P(PqcProviderStreamingTest, VerifiesFragmentsAndReturnsFalseForInvalidSignature)
{
    const std::uint8_t fragment[]{1U, 2U};
    const std::uint8_t tail[]{3U};
    for (const auto status : {PqcProviderStatusOk, PqcProviderStatusVerificationFailed})
    {
        ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
        ASSERT_TRUE(Verify(verify_ops::VERIFY_UPDATE,
                           {score::cpp::span<const std::uint8_t>{fragment, 2U}}).has_value());
        EXPECT_EQ(backend.last_fragment, fragment);
        ASSERT_TRUE(Verify(verify_ops::VERIFY_UPDATE,
                           {score::cpp::span<const std::uint8_t>{tail, 1U}}).has_value());
        EXPECT_EQ(backend.last_fragment, tail);
        EXPECT_EQ(backend.message, (std::vector<std::uint8_t>{1U, 2U, 3U}));
        backend.finalize_status = status;
        const auto result = Verify(verify_ops::VERIFY_FINALIZE, {Signature()});
        ASSERT_TRUE(result.has_value());
        EXPECT_EQ(std::get<bool>(result->front()), status == PqcProviderStatusOk);
        EXPECT_EQ(backend.signature, signature_.data());
        EXPECT_EQ(backend.signature_length, signature_.size());
        EXPECT_EQ(verify_->GetOperationState(), StreamOperationState::IDLE);
    }
    EXPECT_EQ(backend.verify_destroyed, 2U);
    EXPECT_EQ(backend.native_verify_inits, 2U);
    EXPECT_EQ(backend.single_shots, 0U);
}

TEST_P(PqcProviderStreamingTest, HandlesEmptyMessagesAndEmptyUpdates)
{
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    EXPECT_TRUE(backend.message.empty());
    ASSERT_TRUE(Sign(sign_ops::SIGN_FINALIZE, {Output()}).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_FINALIZE, {Signature()}).has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_UPDATE, {score::cpp::span<const std::uint8_t>{}}).has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_FINALIZE, {Output()}).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_UPDATE, {score::cpp::span<const std::uint8_t>{}}).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_FINALIZE, {Signature()}).has_value());
    EXPECT_TRUE(backend.message.empty());
}

TEST_P(PqcProviderStreamingTest, ImportedPublicKeysUsePublicKeyStreamingInit)
{
    auto handle = key_->GetHandle();
    handle.material_kind = key_management::KeyMaterialKind::kPublicKey;
    std::vector<std::uint8_t> public_key(algorithm_.encoded_public_key_size_bytes, 0x42U);
    PqcProviderKeyHandler imported{nullptr, public_key, handle};
    auto params = Params();
    params.bound_key_handler = &imported;
    ASSERT_TRUE(verify_->InitializeContext(params).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    EXPECT_EQ(backend.native_verify_inits, 0U);
    EXPECT_EQ(backend.public_verify_inits, 1U);
    EXPECT_EQ(backend.public_key, public_key);
    EXPECT_EQ(static_cast<unsigned>(backend.algorithm),
              algorithm_.output_size_bytes == 2420U ? 1U : (algorithm_.output_size_bytes == 3309U ? 2U : 3U));
    ASSERT_TRUE(Verify(verify_ops::VERIFY_FINALIZE, {Signature()}).has_value());
    ASSERT_TRUE(imported.Release().has_value());
    const auto missing = Verify(verify_ops::VERIFY_INIT);
    ASSERT_FALSE(missing.has_value());
    EXPECT_EQ(missing.error(), DaemonErrorCode::kKeySlotEmpty);
}

TEST_P(PqcProviderStreamingTest, SingleShotsCannotInterruptInitializedOrActiveStreams)
{
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    for (unsigned iteration{0U}; iteration < 2U; ++iteration)
    {
        const auto sign = Sign(sign_ops::SIGN_SS, {Signature(), Output()});
        ASSERT_FALSE(sign.has_value());
        EXPECT_EQ(sign.error(), DaemonErrorCode::kOperationInProgress);
        const auto verify = Verify(verify_ops::VERIFY_SS, {Signature(), Signature()});
        ASSERT_FALSE(verify.has_value());
        EXPECT_EQ(verify.error(), DaemonErrorCode::kOperationInProgress);
        ASSERT_TRUE(Sign(sign_ops::SIGN_UPDATE, {Signature()}).has_value());
        ASSERT_TRUE(Verify(verify_ops::VERIFY_UPDATE, {Signature()}).has_value());
    }
    EXPECT_EQ(backend.single_shots, 0U);
    ASSERT_TRUE(Sign(sign_ops::SIGN_FINALIZE, {Output()}).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_FINALIZE, {Signature()}).has_value());
}

TEST_P(PqcProviderStreamingTest, FailedUpdatesAndFinalizationCanBeRetried)
{
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    backend.update_status = PqcProviderStatusCryptoFailure;
    const auto sign_update = Sign(sign_ops::SIGN_UPDATE, {Signature()});
    ASSERT_FALSE(sign_update.has_value());
    EXPECT_EQ(sign_update.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    const auto verify_update = Verify(verify_ops::VERIFY_UPDATE, {Signature()});
    ASSERT_FALSE(verify_update.has_value());
    EXPECT_EQ(verify_update.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(sign_->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
    EXPECT_EQ(verify_->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
    backend.update_status = PqcProviderStatusOk;
    ASSERT_TRUE(Sign(sign_ops::SIGN_UPDATE, {Signature()}).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_UPDATE, {Signature()}).has_value());
    backend.finalize_status = PqcProviderStatusCryptoFailure;
    const auto sign = Sign(sign_ops::SIGN_FINALIZE, {Output()});
    ASSERT_FALSE(sign.has_value());
    EXPECT_EQ(sign.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    const auto verify = Verify(verify_ops::VERIFY_FINALIZE, {Signature()});
    ASSERT_FALSE(verify.has_value());
    EXPECT_EQ(verify.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(sign_->GetOperationState(), StreamOperationState::STREAM_ACTIVE);
    EXPECT_EQ(verify_->GetOperationState(), StreamOperationState::STREAM_ACTIVE);
    EXPECT_EQ(backend.sign_destroyed, 0U);
    EXPECT_EQ(backend.verify_destroyed, 0U);
    backend.finalize_status = PqcProviderStatusOk;
    ASSERT_TRUE(Sign(sign_ops::SIGN_FINALIZE, {Output()}).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_FINALIZE, {Signature()}).has_value());
}

TEST_P(PqcProviderStreamingTest, InvalidFinalizationBuffersPreserveStreams)
{
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    std::uint8_t byte{};
    const auto sign = Sign(sign_ops::SIGN_FINALIZE, {score::cpp::span<std::uint8_t>{&byte, 1U}});
    ASSERT_FALSE(sign.has_value());
    EXPECT_EQ(sign.error(), DaemonErrorCode::kInsufficientBufferSize);
    const auto verify = Verify(verify_ops::VERIFY_FINALIZE, {score::cpp::span<const std::uint8_t>{&byte, 1U}});
    ASSERT_FALSE(verify.has_value());
    EXPECT_EQ(verify.error(), DaemonErrorCode::kInvalidArgument);
    ASSERT_TRUE(Sign(sign_ops::SIGN_FINALIZE, {Output()}).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_FINALIZE, {Signature()}).has_value());
}

TEST_P(PqcProviderStreamingTest, InitRestartResetRebindAndDestructionReleaseStreams)
{
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    EXPECT_EQ(backend.sign_destroyed, 1U);
    EXPECT_EQ(backend.verify_destroyed, 1U);
    ASSERT_TRUE(Sign(sign_ops::SIGN_RESET).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_RESET).has_value());
    EXPECT_EQ(backend.sign_destroyed, 2U);
    EXPECT_EQ(backend.verify_destroyed, 2U);
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    EXPECT_FALSE(sign_->InitializeContext({}).has_value());
    EXPECT_FALSE(verify_->InitializeContext({}).has_value());
    EXPECT_EQ(backend.sign_destroyed, 3U);
    EXPECT_EQ(backend.verify_destroyed, 3U);
    ASSERT_TRUE(sign_->InitializeContext(Params()).has_value());
    ASSERT_TRUE(verify_->InitializeContext(Params()).has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    sign_.reset();
    verify_.reset();
    EXPECT_EQ(backend.sign_destroyed, 4U);
    EXPECT_EQ(backend.verify_destroyed, 4U);
}

TEST_P(PqcProviderStreamingTest, FailedInitReleasesPartialStreamsAndRejectsNullSuccess)
{
    backend.init_status = PqcProviderStatusCryptoFailure;
    backend.partial_init = true;
    const auto sign = Sign(sign_ops::SIGN_INIT);
    ASSERT_FALSE(sign.has_value());
    EXPECT_EQ(sign.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    const auto verify = Verify(verify_ops::VERIFY_INIT);
    ASSERT_FALSE(verify.has_value());
    EXPECT_EQ(verify.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(backend.sign_destroyed, 1U);
    EXPECT_EQ(backend.verify_destroyed, 1U);
    EXPECT_EQ(sign_->GetOperationState(), StreamOperationState::IDLE);
    EXPECT_EQ(verify_->GetOperationState(), StreamOperationState::IDLE);
    backend.init_status = PqcProviderStatusOk;
    backend.null_init = true;
    EXPECT_FALSE(Sign(sign_ops::SIGN_INIT).has_value());
    EXPECT_FALSE(Verify(verify_ops::VERIFY_INIT).has_value());
}

TEST_P(PqcProviderStreamingTest, RejectsReleasedSigningKeysAndUpdatesWithoutInit)
{
    const auto update = sign_->UpdateSign({});
    ASSERT_FALSE(update.has_value());
    EXPECT_EQ(update.error(), DaemonErrorCode::kInvalidStreamOperation);
    const auto verify_update = verify_->UpdateVerify({});
    ASSERT_FALSE(verify_update.has_value());
    EXPECT_EQ(verify_update.error(), DaemonErrorCode::kInvalidStreamOperation);
    ASSERT_TRUE(key_->Release().has_value());
    const auto sign = Sign(sign_ops::SIGN_INIT);
    ASSERT_FALSE(sign.has_value());
    EXPECT_EQ(sign.error(), DaemonErrorCode::kKeySlotEmpty);
    const auto single_shot = sign_->SingleShotSign({}, Output());
    ASSERT_FALSE(single_shot.has_value());
    EXPECT_EQ(single_shot.error(), DaemonErrorCode::kKeySlotEmpty);
}

TEST_P(PqcProviderStreamingTest, UnexpectedSuccessfulSignatureLengthClosesStream)
{
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    backend.wrong_signature_size = true;
    const auto result = Sign(sign_ops::SIGN_FINALIZE, {Output()});
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(backend.sign_destroyed, 1U);
    EXPECT_EQ(sign_->GetOperationState(), StreamOperationState::IDLE);
    backend.wrong_signature_size = false;
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Sign(sign_ops::SIGN_FINALIZE, {Output()}).has_value());
}

TEST_P(PqcProviderStreamingTest, RejectsWrongActorsAndMissingUpdateData)
{
    common::RequestParameters request;
    const auto wrong_sign = sign_->Execute(
        {common::actors::OP_ACTOR_VERIFY_HANDLER, sign_ops::SIGN_INIT}, request);
    ASSERT_FALSE(wrong_sign.has_value());
    EXPECT_EQ(wrong_sign.error(), DaemonErrorCode::kInvalidOperation);
    const auto wrong_verify = verify_->Execute(
        {common::actors::OP_ACTOR_SIGN_HANDLER, verify_ops::VERIFY_INIT}, request);
    ASSERT_FALSE(wrong_verify.has_value());
    EXPECT_EQ(wrong_verify.error(), DaemonErrorCode::kInvalidOperation);
    ASSERT_TRUE(Sign(sign_ops::SIGN_INIT).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_INIT).has_value());
    const auto sign_update = Sign(sign_ops::SIGN_UPDATE);
    ASSERT_FALSE(sign_update.has_value());
    EXPECT_EQ(sign_update.error(), DaemonErrorCode::kInsufficientParameters);
    const auto verify_update = Verify(verify_ops::VERIFY_UPDATE);
    ASSERT_FALSE(verify_update.has_value());
    EXPECT_EQ(verify_update.error(), DaemonErrorCode::kInsufficientParameters);
    ASSERT_TRUE(Sign(sign_ops::SIGN_FINALIZE, {Output()}).has_value());
    ASSERT_TRUE(Verify(verify_ops::VERIFY_FINALIZE, {Signature()}).has_value());
}

INSTANTIATE_TEST_SUITE_P(MlDsa, PqcProviderStreamingTest, ::testing::Values("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"));
}  // namespace
