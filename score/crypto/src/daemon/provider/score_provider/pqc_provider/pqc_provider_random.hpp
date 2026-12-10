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

#ifndef SCORE_CRYPTO_DAEMON_PROVIDER_PQC_PROVIDER_RANDOM_HPP
#define SCORE_CRYPTO_DAEMON_PROVIDER_PQC_PROVIDER_RANDOM_HPP

namespace score::crypto::daemon::provider::score_provider::pqc_provider
{
/// Install the process-lifetime OpenSSL private-DRBG callback once.
/// Preserve a random provider already registered by the platform.
[[nodiscard]] bool InitializePqcRandomProvider() noexcept;
}  // namespace score::crypto::daemon::provider::score_provider::pqc_provider

#endif  // SCORE_CRYPTO_DAEMON_PROVIDER_PQC_PROVIDER_RANDOM_HPP
