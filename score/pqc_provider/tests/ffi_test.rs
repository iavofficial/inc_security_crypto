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

use pqc_provider::{
    pqc_provider_algorithm, pqc_provider_kem_decapsulate, pqc_provider_kem_encapsulate,
    pqc_provider_kem_keypair_generate, pqc_provider_kem_public_key_export,
    pqc_provider_key_destroy, pqc_provider_key_handle, pqc_provider_keypair_generate,
    pqc_provider_public_key_export, pqc_provider_sign, pqc_provider_status, pqc_provider_verify,
    pqc_provider_verify_public_key,
};

#[test]
fn kem_operations_remain_unsupported() {
    // These are minimal placeholder values for the current stub operations:
    // key remains null, length is a dummy size parameter, and byte provides a
    // minimal message or data reference.
    let mut key: *mut pqc_provider_key_handle = core::ptr::null_mut();
    let mut length = 0usize;
    let byte = 0u8;

    // KEM key management follows the same stub contract.
    assert_eq!(
        pqc_provider_kem_keypair_generate(
            pqc_provider_algorithm::PqcProviderAlgorithmMlKem512,
            &mut key
        ),
        pqc_provider_status::PqcProviderStatusUnsupportedAlgorithm
    );
    assert_eq!(
        pqc_provider_kem_public_key_export(key, core::ptr::null_mut(), &mut length),
        pqc_provider_status::PqcProviderStatusUnsupportedAlgorithm
    );

    // KEM operations also remain unsupported in the current backend stub.
    assert_eq!(
        pqc_provider_kem_encapsulate(
            pqc_provider_algorithm::PqcProviderAlgorithmMlKem512,
            &byte,
            0,
            core::ptr::null_mut(),
            &mut length,
            core::ptr::null_mut(),
            &mut length,
        ),
        pqc_provider_status::PqcProviderStatusUnsupportedAlgorithm
    );
    assert_eq!(
        pqc_provider_kem_decapsulate(key, &byte, 0, core::ptr::null_mut(), &mut length),
        pqc_provider_status::PqcProviderStatusUnsupportedAlgorithm
    );

    // SAFETY: cleanup explicitly accepts a null handle.
    unsafe { pqc_provider_key_destroy(key) };
}

#[test]
fn ffi_status_and_algorithm_values_are_stable() {
    // Status values are part of the stable C ABI.
    assert_eq!(pqc_provider_status::PqcProviderStatusOk as u32, 0);
    assert_eq!(
        pqc_provider_status::PqcProviderStatusInvalidArgument as u32,
        1
    );
    assert_eq!(
        pqc_provider_status::PqcProviderStatusBufferTooSmall as u32,
        2
    );
    assert_eq!(
        pqc_provider_status::PqcProviderStatusUnsupportedAlgorithm as u32,
        3
    );
    assert_eq!(
        pqc_provider_status::PqcProviderStatusVerificationFailed as u32,
        4
    );
    assert_eq!(
        pqc_provider_status::PqcProviderStatusCryptoFailure as u32,
        5
    );

    // Algorithm values must match the #[repr(C)] declarations in the C header.
    assert_eq!(
        pqc_provider_algorithm::PqcProviderAlgorithmMlDsa44 as u32,
        1
    );
    assert_eq!(
        pqc_provider_algorithm::PqcProviderAlgorithmMlDsa65 as u32,
        2
    );
    assert_eq!(
        pqc_provider_algorithm::PqcProviderAlgorithmMlDsa87 as u32,
        3
    );
    assert_eq!(
        pqc_provider_algorithm::PqcProviderAlgorithmMlKem512 as u32,
        10
    );
    assert_eq!(
        pqc_provider_algorithm::PqcProviderAlgorithmMlKem768 as u32,
        11
    );
    assert_eq!(
        pqc_provider_algorithm::PqcProviderAlgorithmMlKem1024 as u32,
        12
    );
}

use core::ffi::c_void;
use std::sync::Once;

static RANDOM_SETUP: Once = Once::new();

// Reproducible fixture for this test process only.
unsafe extern "C" fn fixture_random_bytes(output: *mut u8, length: usize, _: *mut c_void) -> i32 {
    // SAFETY: native code provides a writable output region; it does not invoke this for a null zero-length region.
    unsafe { core::ptr::write_bytes(output, 0, length) };
    0
}

fn setup_random() {
    RANDOM_SETUP.call_once(|| {
        // SAFETY: the static callback is thread-safe, retains nothing, and never unwinds.
        let status = unsafe {
            pqc_provider::pqc_provider_random_bytes_provider_register(
                Some(fixture_random_bytes),
                core::ptr::null_mut(),
            )
        };
        assert_eq!(status, pqc_provider_status::PqcProviderStatusOk);
    });
}

struct GeneratedKey(*mut pqc_provider_key_handle);

impl Drop for GeneratedKey {
    fn drop(&mut self) {
        // SAFETY: this wrapper exclusively owns one generated handle and drops it once.
        unsafe { pqc_provider_key_destroy(self.0) };
    }
}

fn generate_key(algorithm: pqc_provider_algorithm) -> GeneratedKey {
    setup_random();
    let mut key = core::ptr::null_mut();
    // SAFETY: key is a writable null output slot.
    assert_eq!(
        unsafe { pqc_provider_keypair_generate(algorithm, &mut key) },
        pqc_provider_status::PqcProviderStatusOk
    );
    assert!(!key.is_null());
    GeneratedKey(key)
}

#[test]
fn generated_keys_export_public_bytes_and_report_capacity() {
    for (algorithm, expected_size) in [
        (pqc_provider_algorithm::PqcProviderAlgorithmMlDsa44, 1312),
        (pqc_provider_algorithm::PqcProviderAlgorithmMlDsa65, 1952),
        (pqc_provider_algorithm::PqcProviderAlgorithmMlDsa87, 2592),
    ] {
        let key = generate_key(algorithm);
        let mut length = 0;
        // SAFETY: live key, valid length slot, and a null output used to query required capacity.
        assert_eq!(
            unsafe { pqc_provider_public_key_export(key.0, core::ptr::null_mut(), &mut length) },
            pqc_provider_status::PqcProviderStatusBufferTooSmall
        );
        assert_eq!(length, expected_size);
        let mut public = vec![0; length];
        // SAFETY: the separate output vector has the reported capacity.
        assert_eq!(
            unsafe { pqc_provider_public_key_export(key.0, public.as_mut_ptr(), &mut length) },
            pqc_provider_status::PqcProviderStatusOk
        );
        assert_eq!(length, expected_size);
        let mut repeated = vec![0; length];
        // SAFETY: a separate live output buffer and a valid length slot.
        assert_eq!(
            unsafe { pqc_provider_public_key_export(key.0, repeated.as_mut_ptr(), &mut length) },
            pqc_provider_status::PqcProviderStatusOk
        );
        assert_eq!(public, repeated);
    }
}

#[test]
fn key_arguments_reject_null_slots_and_do_not_overwrite_live_handles() {
    let algorithm = pqc_provider_algorithm::PqcProviderAlgorithmMlDsa44;
    // SAFETY: null arguments are explicitly checked before dereference.
    assert_eq!(
        unsafe { pqc_provider_keypair_generate(algorithm, core::ptr::null_mut()) },
        pqc_provider_status::PqcProviderStatusInvalidArgument
    );
    let key = generate_key(algorithm);
    let mut live_slot = key.0;
    // SAFETY: the slot is initialized and writable; an occupied slot must be rejected.
    assert_eq!(
        unsafe { pqc_provider_keypair_generate(algorithm, &mut live_slot) },
        pqc_provider_status::PqcProviderStatusInvalidArgument
    );
    assert_eq!(live_slot, key.0);
    // SAFETY: null length is rejected without accessing the output.
    assert_eq!(
        unsafe {
            pqc_provider_public_key_export(key.0, core::ptr::null_mut(), core::ptr::null_mut())
        },
        pqc_provider_status::PqcProviderStatusInvalidArgument
    );
    let mut length = 0;
    // SAFETY: null key is rejected before access.
    assert_eq!(
        unsafe {
            pqc_provider_public_key_export(core::ptr::null(), core::ptr::null_mut(), &mut length)
        },
        pqc_provider_status::PqcProviderStatusInvalidArgument
    );
    let mut unsupported_key = core::ptr::null_mut();
    // SAFETY: a valid null output slot, with a supported enum that is not a signature algorithm.
    assert_eq!(
        unsafe {
            pqc_provider_keypair_generate(
                pqc_provider_algorithm::PqcProviderAlgorithmMlKem512,
                &mut unsupported_key,
            )
        },
        pqc_provider_status::PqcProviderStatusUnsupportedAlgorithm
    );
    assert!(unsupported_key.is_null());
}

#[test]
fn random_registration_rejects_null_and_repeated_callbacks() {
    // SAFETY: null callbacks are explicitly rejected.
    assert_eq!(
        unsafe {
            pqc_provider::pqc_provider_random_bytes_provider_register(None, core::ptr::null_mut())
        },
        pqc_provider_status::PqcProviderStatusInvalidArgument
    );
    setup_random();
    // SAFETY: static callback/lifetime contract is valid; repeated registration must be rejected.
    assert_eq!(
        unsafe {
            pqc_provider::pqc_provider_random_bytes_provider_register(
                Some(fixture_random_bytes),
                core::ptr::null_mut(),
            )
        },
        pqc_provider_status::PqcProviderStatusInvalidArgument
    );
}

use pqc_provider::{
    pqc_provider_sign_finalize, pqc_provider_sign_init, pqc_provider_sign_stream,
    pqc_provider_sign_stream_destroy, pqc_provider_sign_update, pqc_provider_verify_finalize,
    pqc_provider_verify_init, pqc_provider_verify_public_key_init, pqc_provider_verify_stream,
    pqc_provider_verify_stream_destroy, pqc_provider_verify_update,
};

struct SignStream(*mut pqc_provider_sign_stream);
impl Drop for SignStream {
    fn drop(&mut self) {
        // SAFETY: this wrapper uniquely owns the live stream, destroyed once.
        unsafe { pqc_provider_sign_stream_destroy(self.0) };
    }
}
struct VerifyStream(*mut pqc_provider_verify_stream);
impl Drop for VerifyStream {
    fn drop(&mut self) {
        // SAFETY: this wrapper uniquely owns the live stream, destroyed once.
        unsafe { pqc_provider_verify_stream_destroy(self.0) };
    }
}

fn export_public(key: &GeneratedKey) -> Vec<u8> {
    let mut length = 0;
    // SAFETY: live key and a valid initialized length slot; null output queries capacity.
    assert_eq!(
        unsafe { pqc_provider_public_key_export(key.0, core::ptr::null_mut(), &mut length) },
        pqc_provider_status::PqcProviderStatusBufferTooSmall
    );
    let mut public = vec![0; length];
    // SAFETY: the output vector has sufficient capacity.
    assert_eq!(
        unsafe { pqc_provider_public_key_export(key.0, public.as_mut_ptr(), &mut length) },
        pqc_provider_status::PqcProviderStatusOk
    );
    public
}
fn sign_stream(key: &GeneratedKey) -> SignStream {
    let mut raw = core::ptr::null_mut();
    // SAFETY: live key and writable null output slot.
    assert_eq!(
        unsafe { pqc_provider_sign_init(key.0, &mut raw) },
        pqc_provider_status::PqcProviderStatusOk
    );
    assert!(!raw.is_null());
    SignStream(raw)
}
fn verify_stream(key: &GeneratedKey) -> VerifyStream {
    let mut raw = core::ptr::null_mut();
    // SAFETY: live key and writable null output slot.
    assert_eq!(
        unsafe { pqc_provider_verify_init(key.0, &mut raw) },
        pqc_provider_status::PqcProviderStatusOk
    );
    assert!(!raw.is_null());
    VerifyStream(raw)
}
fn imported_stream(algorithm: pqc_provider_algorithm, public: &[u8]) -> VerifyStream {
    let mut raw = core::ptr::null_mut();
    // SAFETY: accessible public-key slice and writable null output slot.
    assert_eq!(
        unsafe {
            pqc_provider_verify_public_key_init(algorithm, public.as_ptr(), public.len(), &mut raw)
        },
        pqc_provider_status::PqcProviderStatusOk
    );
    VerifyStream(raw)
}
fn feed_sign(stream: &SignStream, message: &[u8]) {
    if !message.is_empty() {
        let split = 1;
        // SAFETY: a live exclusive stream and input slices that remain accessible for each call.
        unsafe {
            assert_eq!(
                pqc_provider_sign_update(stream.0, message[..split].as_ptr(), split),
                pqc_provider_status::PqcProviderStatusOk
            );
            assert_eq!(
                pqc_provider_sign_update(stream.0, core::ptr::null(), 0),
                pqc_provider_status::PqcProviderStatusOk
            );
            assert_eq!(
                pqc_provider_sign_update(
                    stream.0,
                    message[split..].as_ptr(),
                    message.len() - split
                ),
                pqc_provider_status::PqcProviderStatusOk
            );
        }
    }
}
fn feed_verify(stream: &VerifyStream, message: &[u8]) {
    if !message.is_empty() {
        let split = message.len() / 2;
        // SAFETY: a live exclusive stream and accessible input slices.
        unsafe {
            assert_eq!(
                pqc_provider_verify_update(stream.0, message[..split].as_ptr(), split),
                pqc_provider_status::PqcProviderStatusOk
            );
            assert_eq!(
                pqc_provider_verify_update(
                    stream.0,
                    message[split..].as_ptr(),
                    message.len() - split
                ),
                pqc_provider_status::PqcProviderStatusOk
            );
        }
    }
}

#[test]
fn signature_single_shot_and_streaming_interoperate_for_all_variants() {
    for (algorithm, size) in [
        (pqc_provider_algorithm::PqcProviderAlgorithmMlDsa44, 2420),
        (pqc_provider_algorithm::PqcProviderAlgorithmMlDsa65, 3309),
        (pqc_provider_algorithm::PqcProviderAlgorithmMlDsa87, 4627),
    ] {
        let key = generate_key(algorithm);
        let public = export_public(&key);
        let large = vec![0x5A; 65537];
        for message in [&[][..], &b"chunked message"[..], large.as_slice()] {
            let mut single = vec![0; size];
            let mut length = size;
            // SAFETY: all buffers are live, separate, correctly sized; key is live.
            unsafe {
                assert_eq!(
                    pqc_provider_sign(
                        key.0,
                        message.as_ptr(),
                        message.len(),
                        single.as_mut_ptr(),
                        &mut length
                    ),
                    pqc_provider_status::PqcProviderStatusOk
                );
                assert_eq!(
                    pqc_provider_verify(
                        key.0,
                        message.as_ptr(),
                        message.len(),
                        single.as_ptr(),
                        single.len()
                    ),
                    pqc_provider_status::PqcProviderStatusOk
                );
                assert_eq!(
                    pqc_provider_verify_public_key(
                        algorithm,
                        public.as_ptr(),
                        public.len(),
                        message.as_ptr(),
                        message.len(),
                        single.as_ptr(),
                        single.len()
                    ),
                    pqc_provider_status::PqcProviderStatusOk
                );
            }
            assert_eq!(length, size);
            let signing = sign_stream(&key);
            feed_sign(&signing, message);
            let mut small = [0xA5; 1];
            let mut capacity = 1;
            // SAFETY: live stream and a valid small output/length slot; it must reject without consumption.
            assert_eq!(
                unsafe { pqc_provider_sign_finalize(signing.0, small.as_mut_ptr(), &mut capacity) },
                pqc_provider_status::PqcProviderStatusBufferTooSmall
            );
            assert_eq!(capacity, size);
            assert_eq!(small, [0xA5]);
            let mut streamed = vec![0; size];
            // SAFETY: live stream and correctly sized writable output.
            assert_eq!(
                unsafe {
                    pqc_provider_sign_finalize(signing.0, streamed.as_mut_ptr(), &mut capacity)
                },
                pqc_provider_status::PqcProviderStatusOk
            );
            assert_eq!(single, streamed);
            // SAFETY: the finalized handle remains allocated; repeated operations are rejected.
            unsafe {
                assert_eq!(
                    pqc_provider_sign_update(signing.0, core::ptr::null(), 0),
                    pqc_provider_status::PqcProviderStatusInvalidArgument
                );
                assert_eq!(
                    pqc_provider_sign_finalize(signing.0, streamed.as_mut_ptr(), &mut capacity),
                    pqc_provider_status::PqcProviderStatusInvalidArgument
                );
                assert_eq!(
                    pqc_provider_verify(
                        key.0,
                        message.as_ptr(),
                        message.len(),
                        streamed.as_ptr(),
                        streamed.len()
                    ),
                    pqc_provider_status::PqcProviderStatusOk
                );
            }
            for verification in [verify_stream(&key), imported_stream(algorithm, &public)] {
                feed_verify(&verification, message);
                // SAFETY: live stream; invalid length is rejected before reading signature bytes and does not consume it.
                assert_eq!(
                    unsafe {
                        pqc_provider_verify_finalize(
                            verification.0,
                            single.as_ptr(),
                            single.len() - 1,
                        )
                    },
                    pqc_provider_status::PqcProviderStatusInvalidArgument
                );
                // SAFETY: accessible valid signature and live exclusive stream.
                assert_eq!(
                    unsafe {
                        pqc_provider_verify_finalize(verification.0, single.as_ptr(), single.len())
                    },
                    pqc_provider_status::PqcProviderStatusOk
                );
                // SAFETY: finalized handle is still allocated, so invalid-state rejection is safe to check.
                assert_eq!(
                    unsafe { pqc_provider_verify_update(verification.0, core::ptr::null(), 0) },
                    pqc_provider_status::PqcProviderStatusInvalidArgument
                );
            }
            let invalid = imported_stream(algorithm, &public);
            feed_verify(&invalid, message);
            streamed[0] ^= 1;
            // SAFETY: well-sized mutated signature; cryptographic failure completes the stream.
            unsafe {
                assert_eq!(
                    pqc_provider_verify_finalize(invalid.0, streamed.as_ptr(), streamed.len()),
                    pqc_provider_status::PqcProviderStatusVerificationFailed
                );
                assert_eq!(
                    pqc_provider_verify_update(invalid.0, core::ptr::null(), 0),
                    pqc_provider_status::PqcProviderStatusInvalidArgument
                );
            }
        }
    }
}

#[test]
fn active_streams_own_key_material_after_source_release() {
    for (algorithm, size) in [
        (pqc_provider_algorithm::PqcProviderAlgorithmMlDsa44, 2420),
        (pqc_provider_algorithm::PqcProviderAlgorithmMlDsa65, 3309),
        (pqc_provider_algorithm::PqcProviderAlgorithmMlDsa87, 4627),
    ] {
        let key = generate_key(algorithm);
        let mut public = export_public(&key);
        let signing = sign_stream(&key);
        let native_verification = verify_stream(&key);
        let imported = imported_stream(algorithm, &public);
        drop(key);
        public.fill(0);
        let message = b"key snapshots outlive the original";
        feed_sign(&signing, message);
        feed_verify(&native_verification, message);
        feed_verify(&imported, message);
        let mut signature = vec![0; size];
        let mut length = size;
        // SAFETY: live independent streams and accessible signature buffers.
        unsafe {
            assert_eq!(
                pqc_provider_sign_finalize(signing.0, signature.as_mut_ptr(), &mut length),
                pqc_provider_status::PqcProviderStatusOk
            );
            assert_eq!(
                pqc_provider_verify_finalize(
                    native_verification.0,
                    signature.as_ptr(),
                    signature.len()
                ),
                pqc_provider_status::PqcProviderStatusOk
            );
            assert_eq!(
                pqc_provider_verify_finalize(imported.0, signature.as_ptr(), signature.len()),
                pqc_provider_status::PqcProviderStatusOk
            );
        }
    }
}

#[test]
fn stream_invalid_arguments_leave_initialization_slots_and_active_states_reusable() {
    let algorithm = pqc_provider_algorithm::PqcProviderAlgorithmMlDsa44;
    let mut sign_raw = core::ptr::null_mut();
    let mut verify_raw = core::ptr::null_mut();
    let mut length = 0;
    // SAFETY: these null arguments are explicitly rejected before access; output slots are valid and null.
    unsafe {
        assert_eq!(
            pqc_provider_sign_init(core::ptr::null(), &mut sign_raw),
            pqc_provider_status::PqcProviderStatusInvalidArgument
        );
        assert_eq!(
            pqc_provider_verify_init(core::ptr::null(), &mut verify_raw),
            pqc_provider_status::PqcProviderStatusInvalidArgument
        );
        assert_eq!(
            pqc_provider_sign_update(core::ptr::null_mut(), core::ptr::null(), 0),
            pqc_provider_status::PqcProviderStatusInvalidArgument
        );
        assert_eq!(
            pqc_provider_verify_update(core::ptr::null_mut(), core::ptr::null(), 0),
            pqc_provider_status::PqcProviderStatusInvalidArgument
        );
        assert_eq!(
            pqc_provider_sign_finalize(core::ptr::null_mut(), core::ptr::null_mut(), &mut length),
            pqc_provider_status::PqcProviderStatusInvalidArgument
        );
        assert_eq!(
            pqc_provider_verify_finalize(core::ptr::null_mut(), core::ptr::null(), 0),
            pqc_provider_status::PqcProviderStatusInvalidArgument
        );
        pqc_provider_sign_stream_destroy(core::ptr::null_mut());
        pqc_provider_verify_stream_destroy(core::ptr::null_mut());
        assert_eq!(
            pqc_provider_verify_public_key_init(algorithm, core::ptr::null(), 0, &mut verify_raw),
            pqc_provider_status::PqcProviderStatusInvalidArgument
        );
    }
    assert!(sign_raw.is_null());
    assert!(verify_raw.is_null());
    let key = generate_key(algorithm);
    let signing = sign_stream(&key);
    let original = signing.0;
    let mut occupied = original;
    // SAFETY: valid live key/output slot; occupied slots and invalid input regions are rejected.
    unsafe {
        assert_eq!(
            pqc_provider_sign_init(key.0, &mut occupied),
            pqc_provider_status::PqcProviderStatusInvalidArgument
        );
        assert_eq!(occupied, original);
        assert_eq!(
            pqc_provider_sign_update(signing.0, core::ptr::null(), 1),
            pqc_provider_status::PqcProviderStatusInvalidArgument
        );
        assert_eq!(
            pqc_provider_sign_update(signing.0, b"x".as_ptr(), usize::MAX),
            pqc_provider_status::PqcProviderStatusInvalidArgument
        );
    }
    let mut signature = vec![0; 2420];
    length = signature.len();
    // SAFETY: the active state survived invalid updates and can sign the empty message.
    unsafe {
        assert_eq!(
            pqc_provider_sign_finalize(signing.0, signature.as_mut_ptr(), &mut length),
            pqc_provider_status::PqcProviderStatusOk
        );
        assert_eq!(
            pqc_provider_verify(
                key.0,
                core::ptr::null(),
                0,
                signature.as_ptr(),
                signature.len()
            ),
            pqc_provider_status::PqcProviderStatusOk
        );
    }
}
