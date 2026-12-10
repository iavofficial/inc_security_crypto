<!--
Copyright (c) 2026 Contributors to the Eclipse Foundation
SPDX-License-Identifier: Apache-2.0
-->

# Primula ML-DSA source origin

Source repository: https://github.com/iavofficial/inc_security_crypto

Source branch: `origin/feature/issue-80-integrate-iav-primula`

Pinned source commit: `fc4b5c7a561ab6ebffb97b8ea344d1962b4be1f4`

The source selection contains ML-DSA-44, ML-DSA-65, ML-DSA-87, their shared
implementation, incremental SHAKE support, platform types, and the existing
registered RNG adapter. Original copyright notices, SPDX identifiers, LICENSE,
and NOTICE are retained. Other algorithm implementations are outside this
selection.

Vendor algorithm sources are copied without algorithm changes. Project-owned
include paths are relocated from `score/iav_primula/` to
`score/pqc_provider/native/primula/` in:

- `src/Libs/FsmSw_CommonLib_adapter.c`
- `src/Libs/iav_primula_rng.c`

The original public C header is retained for the existing RNG registration
contract. Its other function declarations do not constitute implementations
of those functions in this source selection.

The native build target is `//score/pqc_provider/native/primula:primula_ml_dsa`.
This import makes that target available; connecting the Rust FFI and adding
incremental ML-DSA entry points are separate integration steps.

## Local streaming preparation

ML-DSA-44, ML-DSA-65, and ML-DSA-87 now have internal `Signature_FromMu` and `Verify_FromMu` entry points.
They reuse the existing signature/verification arithmetic with an already
computed 64-byte ML-DSA message representative. The original context-aware and
single-shot entry points retain their message-hashing behavior.

A shared differential test exercises all three parameter sets against their
existing single-shot paths, including empty messages and non-empty ML-DSA
contexts.

The project-owned `primula_message_stream` helper absorbs the pure ML-DSA
public-key/context prefix and message fragments into a fixed-size SHAKE state.
Its snapshot operation produces the internal message representative without
consuming the active state. Native differential tests compare its output to
both independent message hashing and the existing single-shot signature path.

The project-owned `primula_signature` adapter queries native buffer sizes,
dispatches the three ML-DSA parameter sets, translates native return codes, and
checks caller buffers. Key generation checks the registered entropy provider
and clears outputs on entropy failure. These functions form the private native
interface for the Rust bridge.

The private Rust bridge owns generated key bytes and native message contexts,
wipes secret vectors on drop, queries native sizes, and translates native
status values. Rust tests exercise real native key generation, chunked versus
whole-message hashing, signing/verification, key snapshots, and failure paths.
The exported stable FFI is connected in subsequent integration steps.

Stable FFI key generation/export/destruction now own checked Rust allocations.
Secret bytes are wiped by the native-backed Rust key destructor. The FFI exposes
one-time random-provider registration; signature/KEM operation entry points are
connected in subsequent steps.

Exported single-shot and incremental signature operations now use the same
native message-state and signature primitives. Streams own key/public-key
snapshots and reject reuse after completion. Buffer/argument errors preserve
active state; successful and cryptographically invalid verification both finish
it. Exported-FFI tests exercise all three variants, empty/large messages,
interoperability, retries, and source-key release.

Daemon provider initialization installs a process-lifetime OpenSSL private-DRBG
callback before creating its key factory. Random requests are handled in bounded
chunks and failures propagate to native key generation. An already registered
platform random provider is preserved.
