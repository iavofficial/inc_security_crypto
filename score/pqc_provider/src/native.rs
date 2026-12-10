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

//! Private Rust ownership and calls for the Primula native implementation.

use super::{pqc_provider_algorithm, pqc_provider_status};
use core::ffi::c_void;
use core::ptr::NonNull;

const MU_SIZE: usize = 64;
type Result<T> = core::result::Result<T, pqc_provider_status>;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SignatureSizes {
    public_key_bytes: usize,
    secret_key_bytes: usize,
    signature_bytes: usize,
}

#[repr(C)]
struct MessageHandle {
    _private: [u8; 0],
}

pub(super) type RandomBytesCallback = unsafe extern "C" fn(*mut u8, usize, *mut c_void) -> i32;

extern "C" {
    fn primula_signature_get_sizes(algorithm: u32, sizes: *mut SignatureSizes) -> u32;
    fn primula_signature_keypair(
        algorithm: u32,
        public_key: *mut u8,
        public_capacity: usize,
        secret_key: *mut u8,
        secret_capacity: usize,
    ) -> u32;
    fn primula_signature_sign_mu(
        algorithm: u32,
        secret_key: *const u8,
        secret_key_len: usize,
        mu: *const u8,
        mu_len: usize,
        signature: *mut u8,
        signature_len: *mut usize,
    ) -> u32;
    fn primula_signature_verify_mu(
        algorithm: u32,
        public_key: *const u8,
        public_key_len: usize,
        mu: *const u8,
        mu_len: usize,
        signature: *const u8,
        signature_len: usize,
    ) -> u32;
    fn primula_message_stream_init(
        public_key: *const u8,
        public_key_len: usize,
        context: *const u8,
        context_len: usize,
        stream: *mut *mut MessageHandle,
    ) -> u32;
    fn primula_message_stream_update(
        stream: *mut MessageHandle,
        message: *const u8,
        message_len: usize,
    ) -> u32;
    fn primula_message_stream_snapshot_mu(
        stream: *const MessageHandle,
        mu: *mut u8,
        capacity: usize,
    ) -> u32;
    fn primula_message_stream_destroy(stream: *mut MessageHandle);
    fn iav_primula_secure_clear(memory: *mut c_void, length: usize);
    fn iav_random_bytes_provider_register(
        callback: Option<RandomBytesCallback>,
        user_data: *mut c_void,
    ) -> u32;
}

fn native_error(status: u32) -> pqc_provider_status {
    use pqc_provider_status::*;
    match status {
        1 => PqcProviderStatusInvalidArgument,
        2 => PqcProviderStatusBufferTooSmall,
        3 => PqcProviderStatusUnsupportedAlgorithm,
        4 => PqcProviderStatusVerificationFailed,
        _ => PqcProviderStatusCryptoFailure,
    }
}

fn check_status(status: u32) -> Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(native_error(status))
    }
}

pub(super) fn signature_parameters(algorithm: pqc_provider_algorithm) -> Result<(usize, usize)> {
    let mut sizes = SignatureSizes::default();
    // SAFETY: sizes is an initialized C-layout output structure.
    check_status(unsafe { primula_signature_get_sizes(algorithm as u32, &mut sizes) })?;
    Ok((sizes.public_key_bytes, sizes.signature_bytes))
}

fn zeroed_bytes(length: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| pqc_provider_status::PqcProviderStatusCryptoFailure)?;
    bytes.resize(length, 0);
    Ok(bytes)
}

pub(super) fn copy_bytes(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut copy = zeroed_bytes(bytes.len())?;
    copy.copy_from_slice(bytes);
    Ok(copy)
}

struct SecretBytes(Vec<u8>);

impl Drop for SecretBytes {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            // SAFETY: the live vector exclusively owns this writable region.
            unsafe { iav_primula_secure_clear(self.0.as_mut_ptr().cast(), self.0.len()) };
        }
    }
}

pub(super) struct SignatureKey {
    algorithm: pqc_provider_algorithm,
    sizes: SignatureSizes,
    public: Vec<u8>,
    secret: SecretBytes,
}

impl SignatureKey {
    pub(super) fn generate(algorithm: pqc_provider_algorithm) -> Result<Self> {
        let mut sizes = SignatureSizes::default();
        // SAFETY: sizes is an initialized C-layout output structure.
        check_status(unsafe { primula_signature_get_sizes(algorithm as u32, &mut sizes) })?;
        let mut public = zeroed_bytes(sizes.public_key_bytes)?;
        let mut secret = SecretBytes(zeroed_bytes(sizes.secret_key_bytes)?);
        // SAFETY: the separate live vectors have the capacities reported by native code.
        check_status(unsafe {
            primula_signature_keypair(
                algorithm as u32,
                public.as_mut_ptr(),
                public.len(),
                secret.0.as_mut_ptr(),
                secret.0.len(),
            )
        })?;
        Ok(Self {
            algorithm,
            sizes,
            public,
            secret,
        })
    }

    pub(super) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            algorithm: self.algorithm,
            sizes: self.sizes,
            public: copy_bytes(&self.public)?,
            secret: SecretBytes(copy_bytes(&self.secret.0)?),
        })
    }

    pub(super) fn algorithm(&self) -> pqc_provider_algorithm {
        self.algorithm
    }
    pub(super) fn public_key(&self) -> &[u8] {
        &self.public
    }
    pub(super) fn signature_size(&self) -> usize {
        self.sizes.signature_bytes
    }

    pub(super) fn sign_mu(&self, mu: &[u8; MU_SIZE], output: &mut [u8]) -> Result<usize> {
        let mut length = output.len();
        // SAFETY: all slices are live for this call; native code validates the capacities.
        check_status(unsafe {
            primula_signature_sign_mu(
                self.algorithm as u32,
                self.secret.0.as_ptr(),
                self.secret.0.len(),
                mu.as_ptr(),
                mu.len(),
                output.as_mut_ptr(),
                &mut length,
            )
        })?;
        if length != self.sizes.signature_bytes {
            return Err(pqc_provider_status::PqcProviderStatusCryptoFailure);
        }
        Ok(length)
    }
}

pub(super) fn verify_mu(
    algorithm: pqc_provider_algorithm,
    public: &[u8],
    mu: &[u8; MU_SIZE],
    signature: &[u8],
) -> Result<bool> {
    // SAFETY: all immutable slices remain live and native code validates their lengths.
    let status = unsafe {
        primula_signature_verify_mu(
            algorithm as u32,
            public.as_ptr(),
            public.len(),
            mu.as_ptr(),
            mu.len(),
            signature.as_ptr(),
            signature.len(),
        )
    };
    match status {
        0 => Ok(true),
        4 => Ok(false),
        _ => Err(native_error(status)),
    }
}

pub(super) struct MessageStream(NonNull<MessageHandle>);

impl MessageStream {
    pub(super) fn new(public_key: &[u8], context: &[u8]) -> Result<Self> {
        let mut raw = core::ptr::null_mut();
        // SAFETY: the input slices are live; raw is a null output slot. Native code consumes the inputs immediately.
        let status = unsafe {
            primula_message_stream_init(
                public_key.as_ptr(),
                public_key.len(),
                context.as_ptr(),
                context.len(),
                &mut raw,
            )
        };
        if status != 0 {
            if !raw.is_null() {
                // SAFETY: any returned context is owned by this initializer.
                unsafe { primula_message_stream_destroy(raw) };
            }
            return Err(native_error(status));
        }
        NonNull::new(raw)
            .map(Self)
            .ok_or(pqc_provider_status::PqcProviderStatusCryptoFailure)
    }

    pub(super) fn update(&mut self, bytes: &[u8]) -> Result<()> {
        // SAFETY: self owns the live context exclusively, and the input slice lives through the call.
        check_status(unsafe {
            primula_message_stream_update(self.0.as_ptr(), bytes.as_ptr(), bytes.len())
        })
    }

    pub(super) fn snapshot_mu(&self) -> Result<[u8; MU_SIZE]> {
        let mut mu = [0; MU_SIZE];
        // SAFETY: the owned context is live; native code only reads it and writes into this correctly sized array.
        check_status(unsafe {
            primula_message_stream_snapshot_mu(self.0.as_ptr(), mu.as_mut_ptr(), mu.len())
        })?;
        Ok(mu)
    }
}

impl Drop for MessageStream {
    fn drop(&mut self) {
        // SAFETY: this non-cloneable wrapper owns exactly one native context.
        unsafe { primula_message_stream_destroy(self.0.as_ptr()) };
    }
}

/// Register a process-lifetime, thread-safe random-byte callback.
///
/// # Safety
/// The callback and user_data must remain valid for the process lifetime, obey
/// the native callback contract, and never unwind through the C call boundary.
pub(super) unsafe fn register_random_provider(
    callback: Option<RandomBytesCallback>,
    user_data: *mut c_void,
) -> Result<()> {
    // SAFETY: the caller is responsible for the callback lifetime and native contract.
    check_status(unsafe { iav_random_bytes_provider_register(callback, user_data) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    static FAIL_RANDOM: AtomicBool = AtomicBool::new(false);

    // Reproducible fixture for this test executable only; no production fallback is installed.
    unsafe extern "C" fn fixture_random_bytes(
        output: *mut u8,
        length: usize,
        _: *mut c_void,
    ) -> i32 {
        if FAIL_RANDOM.load(Ordering::Relaxed) {
            return 1;
        }
        // SAFETY: native code supplies a writable buffer of exactly length bytes.
        unsafe { core::ptr::write_bytes(output, 0, length) };
        0
    }

    #[test]
    fn native_bridge_preserves_variants_ownership_and_failures() {
        // SAFETY: this static callback is thread-safe, never unwinds, and retains no pointers.
        unsafe { register_random_provider(Some(fixture_random_bytes), core::ptr::null_mut()) }
            .unwrap();
        for (algorithm, expected_public, expected_signature) in [
            (
                pqc_provider_algorithm::PqcProviderAlgorithmMlDsa44,
                1312,
                2420,
            ),
            (
                pqc_provider_algorithm::PqcProviderAlgorithmMlDsa65,
                1952,
                3309,
            ),
            (
                pqc_provider_algorithm::PqcProviderAlgorithmMlDsa87,
                2592,
                4627,
            ),
        ] {
            let original = SignatureKey::generate(algorithm).unwrap();
            assert_eq!(original.algorithm(), algorithm);
            assert_eq!(original.public_key().len(), expected_public);
            assert_eq!(original.signature_size(), expected_signature);
            let key = original.try_clone().unwrap();
            let public = original.public_key().to_vec();
            let mut chunks = MessageStream::new(original.public_key(), b"context").unwrap();
            chunks.update(b"native ").unwrap();
            chunks.update(&[]).unwrap();
            chunks.update(b"stream test").unwrap();
            let mu = chunks.snapshot_mu().unwrap();
            assert_eq!(chunks.snapshot_mu().unwrap(), mu);
            let mut whole = MessageStream::new(original.public_key(), b"context").unwrap();
            whole.update(b"native stream test").unwrap();
            assert_eq!(whole.snapshot_mu().unwrap(), mu);
            drop(original);

            let mut signature = vec![0; key.signature_size()];
            assert_eq!(
                key.sign_mu(&mu, &mut signature).unwrap(),
                expected_signature
            );
            assert!(verify_mu(algorithm, &public, &mu, &signature).unwrap());
            assert_eq!(
                key.sign_mu(&mu, &mut [0; 1]).unwrap_err(),
                pqc_provider_status::PqcProviderStatusBufferTooSmall
            );
            assert_eq!(
                verify_mu(algorithm, &public, &mu, &signature[..signature.len() - 1]).unwrap_err(),
                pqc_provider_status::PqcProviderStatusInvalidArgument
            );
            signature[0] ^= 1;
            assert!(!verify_mu(algorithm, &public, &mu, &signature).unwrap());
        }
        assert!(matches!(
            SignatureKey::generate(pqc_provider_algorithm::PqcProviderAlgorithmMlKem512),
            Err(pqc_provider_status::PqcProviderStatusUnsupportedAlgorithm)
        ));
        assert!(matches!(
            MessageStream::new(&[], &[]),
            Err(pqc_provider_status::PqcProviderStatusInvalidArgument)
        ));
        FAIL_RANDOM.store(true, Ordering::Relaxed);
        assert!(matches!(
            SignatureKey::generate(pqc_provider_algorithm::PqcProviderAlgorithmMlDsa44),
            Err(pqc_provider_status::PqcProviderStatusCryptoFailure)
        ));
        FAIL_RANDOM.store(false, Ordering::Relaxed);
        assert!(
            SignatureKey::generate(pqc_provider_algorithm::PqcProviderAlgorithmMlDsa44).is_ok()
        );
    }
}
