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

#include "score/crypto/src/daemon/provider/score_provider/pqc_provider/operations/verify/pqc_provider_verify_handler.hpp"

#include "score/crypto/src/daemon/provider/score_provider/pqc_provider/pqc_provider_algorithm.hpp"
#include "score/crypto/src/daemon/provider/score_provider/pqc_provider/key_management/pqc_provider_key_handler.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/verify/verify_executor.hpp"

#include <utility>

namespace score::crypto::daemon::provider::score_provider::pqc_provider
{
PqcProviderVerifyHandler::PqcProviderVerifyHandler(std::unique_ptr<operations::verify::VerifyExecutor> executor,
                                                 const AlgorithmDescriptor& algorithm)
    : ScoreVerifyHandler{std::move(executor), algorithm}
{
}

bool PqcProviderVerifyHandler::IsAlgorithmSupported(const AlgorithmDescriptor& algorithm) noexcept
{
    return IsSignatureSupported(algorithm);
}

Expected<std::monostate, common::DaemonErrorCode> PqcProviderVerifyHandler::ValidateAlgorithm() const
{
    if (!IsAlgorithmSupported(m_algorithm))
    {
        return make_unexpected(common::DaemonErrorCode::kUnsupportedAlgorithm);
    }
    return std::monostate{};
}

Expected<std::monostate, common::DaemonErrorCode> PqcProviderVerifyHandler::InitializeContext(
    const common::InitializationParams& init_params)
{
    static_cast<void>(Reset());
    m_key = nullptr;
    // Validate the algorithm and bind the non-owning key handler required
    // for signature verification.
    auto algorithm = ValidateAlgorithm();
    if (!algorithm.has_value())
    {
        return make_unexpected(algorithm.error());
    }
    auto base = ScoreVerifyHandler::InitializeContext(init_params);
    if (!base.has_value())
    {
        return make_unexpected(base.error());
    }
    const auto* bound_key = init_params.bound_key_handler;
    if (bound_key == nullptr || init_params.provider_id == common::kInvalidProviderId)
    {
        return make_unexpected(common::DaemonErrorCode::kInvalidArgument);
    }
    if (bound_key->GetProviderId() != init_params.provider_id)
    {
        return make_unexpected(common::DaemonErrorCode::kInvalidArgument);
    }
    const auto& handle = bound_key->GetHandle();
    if (handle.algorithm.id != m_algorithm.id || (handle.material_kind != key_management::KeyMaterialKind::kPublicKey &&
                                                  handle.material_kind != key_management::KeyMaterialKind::kPrivateKey))
    {
        return make_unexpected(common::DaemonErrorCode::kIncompatibleKeyType);
    }
    // The PqcProvider key factory creates PqcProviderKeyHandler instances for this provider.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-static-cast-downcast) -- provider identity checked above
    const auto* key = static_cast<const PqcProviderKeyHandler*>(bound_key);
    if (key->GetNativeHandle() == nullptr)
    {
        // Imported public keys are stored as bytes without a native backend handle.
        std::size_t encoded_public_key_size_bytes{0U};
        if (handle.material_kind != key_management::KeyMaterialKind::kPublicKey ||
            key->GetPublicKey(encoded_public_key_size_bytes) == nullptr ||
            encoded_public_key_size_bytes != m_algorithm.encoded_public_key_size_bytes)
        {
            return make_unexpected(common::DaemonErrorCode::kIncompatibleKeyType);
        }
    }
    m_key = key;
    return std::monostate{};
}

std::size_t PqcProviderVerifyHandler::GetSignatureSize() const noexcept
{
    return IsAlgorithmSupported(m_algorithm) ? m_algorithm.output_size_bytes : 0U;
}

Expected<bool, common::DaemonErrorCode> PqcProviderVerifyHandler::SingleShotVerify(
    score::cpp::span<const std::uint8_t> data,
    score::cpp::span<const std::uint8_t> signature)
{
    if (m_stream != nullptr)
    {
        return make_unexpected(common::DaemonErrorCode::kOperationInProgress);
    }
    if (data.data() == nullptr && !data.empty())
    {
        return make_unexpected(common::DaemonErrorCode::kInvalidArgument);
    }

    // Verify a complete message and signature in a single operation.
    auto algorithm = ValidateAlgorithm();
    if (!algorithm.has_value())
    {
        return make_unexpected(algorithm.error());
    }
    if (m_key == nullptr)
    {
        return make_unexpected(common::DaemonErrorCode::kKeySlotEmpty);
    }
    const auto* native_key = m_key->GetNativeHandle();
    std::size_t encoded_public_key_size_bytes{0U};
    const auto* public_key = m_key->GetPublicKey(encoded_public_key_size_bytes);
    // Release() clears both the native handle and the public-key bytes.
    if (native_key == nullptr &&
        (public_key == nullptr || encoded_public_key_size_bytes != m_algorithm.encoded_public_key_size_bytes))
    {
        return make_unexpected(common::DaemonErrorCode::kKeySlotEmpty);
    }
    if (signature.data() == nullptr || signature.size() != GetSignatureSize())
    {
        return make_unexpected(common::DaemonErrorCode::kInvalidArgument);
    }
    pqc_provider_status status;
    if (native_key != nullptr)
    {
        // Generated keys already have a native handle understood by the backend.
        status = pqc_provider_verify(native_key, data.data(), data.size(), signature.data(), signature.size());
    }
    else
    {
        // Imported public-key bytes belong to the handler bound through key management.
        // Pass their algorithm and size because there is no native handle to describe them.
        const auto signature_algorithm = Algorithm(m_algorithm);
        if (!signature_algorithm.has_value())
        {
            return make_unexpected(signature_algorithm.error());
        }
        status = pqc_provider_verify_public_key(signature_algorithm.value(),
                                                public_key,
                                                encoded_public_key_size_bytes,
                                                data.data(),
                                                data.size(),
                                                signature.data(),
                                                signature.size());
    }
    // Map backend verification status to the handler contract: an invalid
    // signature returns false, while backend errors are returned as failures.
    if (status == PqcProviderStatusVerificationFailed)
    {
        return false;
    }
    if (status != PqcProviderStatusOk)
    {
        return make_unexpected(common::DaemonErrorCode::kAlgorithmExecutionFailed);
    }
    return true;
}

Expected<std::monostate, common::DaemonErrorCode> PqcProviderVerifyHandler::Reset()
{
    m_stream.reset();
    return ScoreVerifyHandler::Reset();
}

Expected<std::monostate, common::DaemonErrorCode> PqcProviderVerifyHandler::InitVerify()
{
    // INIT restarts the operation, as required by the executor state machine.
    static_cast<void>(Reset());
    const auto algorithm = ValidateAlgorithm();
    if (!algorithm.has_value())
    {
        return make_unexpected(algorithm.error());
    }
    if (m_key == nullptr)
    {
        return make_unexpected(common::DaemonErrorCode::kKeySlotEmpty);
    }
    pqc_provider_verify_stream* stream{nullptr};
    pqc_provider_status status;
    const auto* native_key = m_key->GetNativeHandle();
    if (native_key != nullptr)
    {
        status = pqc_provider_verify_init(native_key, &stream);
    }
    else
    {
        std::size_t public_key_size{0U};
        const auto* public_key = m_key->GetPublicKey(public_key_size);
        if (public_key == nullptr || public_key_size != m_algorithm.encoded_public_key_size_bytes)
        {
            return make_unexpected(common::DaemonErrorCode::kKeySlotEmpty);
        }
        const auto signature_algorithm = Algorithm(m_algorithm);
        if (!signature_algorithm.has_value())
        {
            return make_unexpected(signature_algorithm.error());
        }
        status = pqc_provider_verify_public_key_init(signature_algorithm.value(), public_key, public_key_size, &stream);
    }
    // Adopt first so even a partially initialized backend result is released.
    m_stream.reset(stream);
    if (status != PqcProviderStatusOk || m_stream == nullptr)
    {
        m_stream.reset();
        return make_unexpected(common::DaemonErrorCode::kAlgorithmExecutionFailed);
    }
    return std::monostate{};
}

Expected<std::monostate, common::DaemonErrorCode> PqcProviderVerifyHandler::UpdateVerify(
    score::cpp::span<const std::uint8_t> data)
{
    if (m_stream == nullptr)
    {
        return make_unexpected(common::DaemonErrorCode::kInvalidStreamOperation);
    }
    if (data.data() == nullptr && !data.empty())
    {
        return make_unexpected(common::DaemonErrorCode::kInvalidArgument);
    }
    if (pqc_provider_verify_update(m_stream.get(), data.data(), data.size()) != PqcProviderStatusOk)
    {
        return make_unexpected(common::DaemonErrorCode::kAlgorithmExecutionFailed);
    }
    return std::monostate{};
}

Expected<bool, common::DaemonErrorCode> PqcProviderVerifyHandler::FinalizeVerify(
    score::cpp::span<const std::uint8_t> signature)
{
    if (m_stream == nullptr)
    {
        return make_unexpected(common::DaemonErrorCode::kInvalidStreamOperation);
    }
    if (signature.data() == nullptr || signature.size() != GetSignatureSize())
    {
        return make_unexpected(common::DaemonErrorCode::kInvalidArgument);
    }
    const auto status = pqc_provider_verify_finalize(m_stream.get(), signature.data(), signature.size());
    if (status != PqcProviderStatusOk && status != PqcProviderStatusVerificationFailed)
    {
        return make_unexpected(common::DaemonErrorCode::kAlgorithmExecutionFailed);
    }
    static_cast<void>(Reset());
    return status == PqcProviderStatusOk;
}

}  // namespace score::crypto::daemon::provider::score_provider::pqc_provider
