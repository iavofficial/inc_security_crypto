load("@rules_cc//cc:defs.bzl", "cc_library", "cc_test")

cc_test(
    name = "pqc_provider_key_management_test",
    srcs = ["pqc_provider_key_management_test.cpp"],
    deps = [
        ":pqc_provider_stub_ffi",
        "//score/crypto/src/daemon/common",
        "//score/crypto/src/daemon/data_manager",
        "//score/crypto/src/daemon/key_management",
        "//score/crypto/src/daemon/key_management:key_management_headers",
        "//score/crypto/src/daemon/provider/executors:key_mgmt_executor",
        "//score/crypto/src/daemon/provider/score_provider/pqc_provider:pqc_provider_cpp",
        "@googletest//:gtest_main",
    ],
)

cc_test(
    name = "pqc_provider_signature_test",
    srcs = ["pqc_provider_signature_test.cpp"],
    deps = [
        ":pqc_provider_stub_ffi",
        "//score/crypto/src/daemon/common",
        "//score/crypto/src/daemon/provider/handler:sign_handler_operations",
        "//score/crypto/src/daemon/provider/score_provider/pqc_provider:pqc_provider_cpp",
        "//score/crypto/src/daemon/provider/score_provider/operations/sign:score_sign_handler",
        "@googletest//:gtest_main",
    ],
)

cc_test(
    name = "pqc_provider_verification_test",
    srcs = ["pqc_provider_verification_test.cpp"],
    deps = [
        ":pqc_provider_stub_ffi",
        "//score/crypto/src/daemon/common",
        "//score/crypto/src/daemon/provider/handler:verify_handler_operations",
        "//score/crypto/src/daemon/provider/score_provider/pqc_provider:pqc_provider_cpp",
        "//score/crypto/src/daemon/provider/score_provider/operations/verify:score_verify_handler",
        "@googletest//:gtest_main",
    ],
)

cc_test(
    name = "pqc_provider_streaming_test",
    srcs = ["pqc_provider_streaming_test.cpp"],
    deps = [
        "//score/crypto/src/daemon/common",
        "//score/crypto/src/daemon/provider/handler:sign_handler_operations",
        "//score/crypto/src/daemon/provider/handler:verify_handler_operations",
        "//score/crypto/src/daemon/provider/score_provider/pqc_provider:pqc_provider_signature_handlers",
        "//score/crypto/src/daemon/provider/score_provider/operations/sign:score_sign_handler",
        "//score/crypto/src/daemon/provider/score_provider/operations/verify:score_verify_handler",
        "//score/pqc_provider:pqc_provider_ffi_headers",
        "@googletest//:gtest_main",
    ],
)

# These validation tests use sentinel handles and simulated backend failures.
# Real native cryptography is exercised by the Rust/native test targets.
cc_library(
    name = "pqc_provider_stub_ffi",
    testonly = True,
    srcs = ["test_pqc_provider_stub_ffi.cpp"],
    deps = ["//score/pqc_provider:pqc_provider_ffi_headers"],
)

cc_test(
    name = "pqc_provider_random_test",
    srcs = ["pqc_provider_random_test.cpp"],
    deps = [
        "//score/crypto/src/daemon/provider/score_provider/pqc_provider:pqc_provider_random",
        "//score/pqc_provider:pqc_provider_ffi_headers",
        "@googletest//:gtest_main",
    ],
)

cc_test(
    name = "pqc_provider_native_streaming_test",
    srcs = ["pqc_provider_native_streaming_test.cpp"],
    deps = [
        "//score/crypto/src/daemon/common",
        "//score/crypto/src/daemon/provider/handler:sign_handler_operations",
        "//score/crypto/src/daemon/provider/handler:verify_handler_operations",
        "//score/crypto/src/daemon/provider/score_provider/pqc_provider:pqc_provider_random",
        "//score/crypto/src/daemon/provider/score_provider/pqc_provider:pqc_provider_signature_handlers",
        "//score/crypto/src/daemon/provider/score_provider/operations/sign:score_sign_handler",
        "//score/crypto/src/daemon/provider/score_provider/operations/verify:score_verify_handler",
        "//score/pqc_provider:pqc_provider_staticlib",
        "//score/pqc_provider:pqc_provider_ffi_headers",
        "@googletest//:gtest_main",
    ],
)
