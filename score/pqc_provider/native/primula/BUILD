# *******************************************************************************
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# See the NOTICE file(s) distributed with this work for additional
# information regarding copyright ownership.
#
# This program and the accompanying materials are made available under the
# terms of the Apache License Version 2.0 which is available at
# https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0
# *******************************************************************************

load("@rules_cc//cc:defs.bzl", "cc_library", "cc_test")

# Signature-only native implementation. The registered RNG adapter is used
# instead of the vendor CommonLib implementation's deterministic generator.
cc_library(
    name = "primula_ml_dsa",
    linkstatic = True,
    srcs = glob(["src/ML_DSA/**/*.c"]) + [
        "src/primula_message_stream.c",
        "src/primula_signature.c",
        "src/Libs/FsmSw_CommonLib_adapter.c",
        "src/Libs/FsmSw_Fips202.c",
        "src/Libs/iav_primula_rng.c",
    ],
    hdrs = glob([
        "include/*.h",
        "src/**/*.h",
    ]),
    copts = [
        "-std=c11",
        "-include",
        "Platform_Types.h",
    ],
    includes = [
        "include",
        "src",
        "src/Libs",
        "src/ML_DSA",
        "src/ML_DSA/common",
        "src/ML_DSA/ML_DSA_44",
        "src/ML_DSA/ML_DSA_65",
        "src/ML_DSA/ML_DSA_87",
    ],
    visibility = [
        "//score/pqc_provider:__pkg__",
        "//score/pqc_provider:__subpackages__",
    ],
)

cc_test(
    name = "ml_dsa_prepared_message_test",
    srcs = ["tests/ml_dsa_prepared_message_test.c"],
    copts = ["-std=c11"],
    deps = [":primula_ml_dsa"],
)
