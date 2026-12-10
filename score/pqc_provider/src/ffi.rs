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

//! Rust side of the stable C ABI for the PQC Provider PQC backend.
//!
//! Cryptographic implementation types are intentionally not exposed to C++.
//! This module owns the opaque Rust key handle and translates failures to
//! stable `pqc_provider_status` values. Signature key management uses the native
//! Primula backend. Single-shot and incremental ML-DSA operations share the same
//! native message processing and signing/verification implementation. KEM remains unsupported.

use core::ffi::c_void;

mod native;

#[repr(C)]
/// Opaque key handle exposed through the C ABI.
///
/// The handle contents are private to Rust and must not be accessed by C++
/// callers.
pub struct pqc_provider_key_handle {
    _private: [u8; 0],
}

/// Opaque backend-owned incremental signing context exposed through the C ABI.
/// Its contents are private; callers serialize operations and destroy it exactly once.
#[repr(C)]
pub struct pqc_provider_sign_stream {
    _private: [u8; 0],
}

/// Opaque backend-owned incremental verification context exposed through the C ABI.
/// Its contents are private; callers serialize operations and destroy it exactly once.
#[repr(C)]
pub struct pqc_provider_verify_stream {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Status codes exchanged through the C ABI.
///
/// The numeric values must remain synchronized with `pqc_provider_ffi.h`.
pub enum pqc_provider_status {
    PqcProviderStatusOk = 0,              // Operation completed successfully.
    PqcProviderStatusInvalidArgument = 1, // One or more arguments are invalid.
    PqcProviderStatusBufferTooSmall = 2,  // An output buffer cannot hold the result.
    PqcProviderStatusUnsupportedAlgorithm = 3, // The requested algorithm is not supported.
    PqcProviderStatusVerificationFailed = 4, // Verification completed and the signature is invalid.
    PqcProviderStatusCryptoFailure = 5,   // The backend failed during a cryptographic operation.
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Algorithms exchanged through the C ABI.
///
/// The numeric values must remain synchronized with `pqc_provider_ffi.h`.
pub enum pqc_provider_algorithm {
    PqcProviderAlgorithmMlDsa44 = 1,    // ML-DSA-44 signature algorithm.
    PqcProviderAlgorithmMlDsa65 = 2,    // ML-DSA-65 signature algorithm.
    PqcProviderAlgorithmMlDsa87 = 3,    // ML-DSA-87 signature algorithm.
    PqcProviderAlgorithmMlKem512 = 10,  // ML-KEM-512 key-encapsulation algorithm.
    PqcProviderAlgorithmMlKem768 = 11,  // ML-KEM-768 key-encapsulation algorithm.
    PqcProviderAlgorithmMlKem1024 = 12, // ML-KEM-1024 key-encapsulation algorithm.
}

/// Return the status used by the currently unimplemented backend operations.
fn unsupported() -> pqc_provider_status {
    pqc_provider_status::PqcProviderStatusUnsupportedAlgorithm
}

// The `extern "C"` ABI and `no_mangle` attribute preserve the C-compatible
// calling convention and exported symbol names declared in pqc_provider_ffi.h.

pub type pqc_provider_random_bytes_callback =
    unsafe extern "C" fn(*mut u8, usize, *mut c_void) -> i32;

type FfiResult<T> = core::result::Result<T, pqc_provider_status>;

fn ffi_status(body: impl FnOnce() -> FfiResult<()>) -> pqc_provider_status {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(Ok(())) => pqc_provider_status::PqcProviderStatusOk,
        Ok(Err(status)) => status,
        Err(_) => pqc_provider_status::PqcProviderStatusCryptoFailure,
    }
}

fn allocate_handle<T>(value: T) -> FfiResult<*mut T> {
    let layout = std::alloc::Layout::new::<T>();
    debug_assert!(layout.size() != 0);
    // SAFETY: layout describes the concrete, non-zero-sized owned handle type.
    let raw = unsafe { std::alloc::alloc(layout) }.cast::<T>();
    if raw.is_null() {
        return Err(pqc_provider_status::PqcProviderStatusCryptoFailure);
    }
    // SAFETY: raw is correctly sized/aligned, uninitialized storage uniquely owned here.
    unsafe { raw.write(value) };
    Ok(raw)
}

/// Install the process-lifetime native random-byte provider exactly once.
///
/// # Safety
/// callback and user_data must obey the native lifetime/threading contract,
/// and callback must never unwind across the C boundary.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_random_bytes_provider_register(
    callback: Option<pqc_provider_random_bytes_callback>,
    user_data: *mut c_void,
) -> pqc_provider_status {
    ffi_status(|| {
        // SAFETY: the caller is responsible for the callback and user-data contract.
        unsafe { native::register_random_provider(callback, user_data) }
    })
}

// ---------------------------------------------------------------------------
// Signature key management
// ---------------------------------------------------------------------------

/// Generate an owned native ML-DSA key pair.
///
/// # Safety
/// key must be a valid writable pointer to an output slot initialized to null.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_keypair_generate(
    algorithm: pqc_provider_algorithm,
    key: *mut *mut pqc_provider_key_handle,
) -> pqc_provider_status {
    ffi_status(|| {
        if key.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: the caller provides a live initialized output slot.
        if !unsafe { *key }.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        let material = native::SignatureKey::generate(algorithm)?;
        let owned = allocate_handle(material)?;
        // SAFETY: the writable output slot receives ownership of this concrete allocation.
        unsafe { *key = owned.cast() };
        Ok(())
    })
}

/// Export the public bytes of a generated key; report required capacity when too small.
///
/// # Safety
/// key must be a live generated handle. output_len is a valid initialized size
/// pointer, and non-null output must address at least the supplied capacity.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_public_key_export(
    key: *const pqc_provider_key_handle,
    output: *mut u8,
    output_len: *mut usize,
) -> pqc_provider_status {
    ffi_status(|| {
        if key.is_null() || output_len.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: this opaque handle was produced from a SignatureKey allocation.
        let material = unsafe { &*key.cast::<native::SignatureKey>() };
        let public = material.public_key();
        // SAFETY: the caller supplies a live initialized length slot.
        let capacity = unsafe { *output_len };
        if capacity < public.len() {
            // SAFETY: the length slot is writable; no output bytes are touched on this path.
            unsafe { *output_len = public.len() };
            return Err(pqc_provider_status::PqcProviderStatusBufferTooSmall);
        }
        if output.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: the caller's separate output buffer has sufficient capacity.
        unsafe { core::ptr::copy_nonoverlapping(public.as_ptr(), output, public.len()) };
        // SAFETY: output_len is writable and receives the number of bytes copied.
        unsafe { *output_len = public.len() };
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// KEM key management
// ---------------------------------------------------------------------------

/// Generate a KEM key pair.
///
/// This entry point is currently a placeholder and returns
/// `PqcProviderStatusUnsupportedAlgorithm`.
#[no_mangle]
pub extern "C" fn pqc_provider_kem_keypair_generate(
    _algorithm: pqc_provider_algorithm,
    _key: *mut *mut pqc_provider_key_handle,
) -> pqc_provider_status {
    unsupported()
}

/// Export a KEM public key.
///
/// This entry point is currently a placeholder and returns
/// `PqcProviderStatusUnsupportedAlgorithm`.
#[no_mangle]
pub extern "C" fn pqc_provider_kem_public_key_export(
    _key: *const pqc_provider_key_handle,
    _output: *mut u8,
    _output_len: *mut usize,
) -> pqc_provider_status {
    unsupported()
}

struct SigningStream {
    key: native::SignatureKey,
    message: native::MessageStream,
    finished: bool,
}

struct VerificationStream {
    algorithm: pqc_provider_algorithm,
    public: Vec<u8>,
    signature_size: usize,
    message: native::MessageStream,
    finished: bool,
}

/// # Safety
/// Non-null key is a live handle created by keypair_generate and remains live for the borrow.
unsafe fn signature_key<'a>(
    key: *const pqc_provider_key_handle,
) -> FfiResult<&'a native::SignatureKey> {
    if key.is_null() {
        return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
    }
    // SAFETY: the caller guarantees a live allocation of the concrete key type.
    Ok(unsafe { &*key.cast::<native::SignatureKey>() })
}

/// # Safety
/// Non-null bytes must remain accessible and immutable for the returned borrow.
unsafe fn input_bytes<'a>(bytes: *const u8, length: usize) -> FfiResult<&'a [u8]> {
    if length == 0 {
        return Ok(&[]);
    }
    if bytes.is_null()
        || length > isize::MAX as usize
        || (bytes as usize).checked_add(length).is_none()
    {
        return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
    }
    // SAFETY: the caller supplies accessible memory; length/address bounds have been checked.
    Ok(unsafe { core::slice::from_raw_parts(bytes, length) })
}

/// # Safety
/// bytes must address an exclusively writable region of at least length bytes.
unsafe fn output_bytes<'a>(bytes: *mut u8, length: usize) -> FfiResult<&'a mut [u8]> {
    if bytes.is_null()
        || length > isize::MAX as usize
        || (bytes as usize).checked_add(length).is_none()
    {
        return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
    }
    // SAFETY: the caller guarantees the checked writable region is exclusively accessible.
    Ok(unsafe { core::slice::from_raw_parts_mut(bytes, length) })
}

fn verification_state(
    algorithm: pqc_provider_algorithm,
    public: &[u8],
) -> FfiResult<VerificationStream> {
    let (public_size, signature_size) = native::signature_parameters(algorithm)?;
    if public.len() != public_size {
        return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
    }
    let public = native::copy_bytes(public)?;
    let message = native::MessageStream::new(&public, &[])?;
    Ok(VerificationStream {
        algorithm,
        public,
        signature_size,
        message,
        finished: false,
    })
}

fn verification_result(valid: bool) -> FfiResult<()> {
    if valid {
        Ok(())
    } else {
        Err(pqc_provider_status::PqcProviderStatusVerificationFailed)
    }
}

// ---------------------------------------------------------------------------
// Signature operations
// ---------------------------------------------------------------------------

/// Sign a complete message using the same native message processing as streaming.
///
/// # Safety
/// key is live; message addresses message_len readable bytes (null allowed for empty input).
/// signature_len is an initialized writable size slot; signature has that capacity and does not overlap key storage.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_sign(
    key: *const pqc_provider_key_handle,
    message: *const u8,
    message_len: usize,
    signature: *mut u8,
    signature_len: *mut usize,
) -> pqc_provider_status {
    ffi_status(|| {
        if signature_len.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: key must remain live throughout the operation.
        let key = unsafe { signature_key(key) }?;
        let expected = key.signature_size();
        // SAFETY: signature_len is a live initialized size slot.
        if unsafe { *signature_len } < expected {
            // SAFETY: signature_len is writable.
            unsafe { *signature_len = expected };
            return Err(pqc_provider_status::PqcProviderStatusBufferTooSmall);
        }
        let mu = {
            // SAFETY: the caller supplies readable message data for this scoped borrow.
            let bytes = unsafe { input_bytes(message, message_len) }?;
            let mut state = native::MessageStream::new(key.public_key(), &[])?;
            state.update(bytes)?;
            state.snapshot_mu()?
        };
        // SAFETY: the caller supplies the required writable output region; message borrows have ended.
        let output = unsafe { output_bytes(signature, expected) }?;
        let written = key.sign_mu(&mu, output)?;
        // SAFETY: signature_len is a writable size slot.
        unsafe { *signature_len = written };
        Ok(())
    })
}

/// Verify a complete message using a generated native key.
///
/// # Safety
/// key is live and all non-empty input buffers are accessible for their supplied lengths.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_verify(
    key: *const pqc_provider_key_handle,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> pqc_provider_status {
    ffi_status(|| {
        // SAFETY: the caller provides a live key handle.
        let key = unsafe { signature_key(key) }?;
        if signature_len != key.signature_size() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        let mu = {
            // SAFETY: the caller provides accessible message input.
            let bytes = unsafe { input_bytes(message, message_len) }?;
            let mut state = native::MessageStream::new(key.public_key(), &[])?;
            state.update(bytes)?;
            state.snapshot_mu()?
        };
        // SAFETY: the signature is accessible and its algorithm-defined length was checked.
        let signature = unsafe { input_bytes(signature, signature_len) }?;
        verification_result(native::verify_mu(
            key.algorithm(),
            key.public_key(),
            &mu,
            signature,
        )?)
    })
}

/// Verify a complete message using imported public-key bytes.
///
/// # Safety
/// All non-empty buffers must be accessible for their supplied lengths.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_verify_public_key(
    algorithm: pqc_provider_algorithm,
    public_key: *const u8,
    public_key_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> pqc_provider_status {
    ffi_status(|| {
        let (public_size, signature_size) = native::signature_parameters(algorithm)?;
        if public_key_len != public_size || signature_len != signature_size {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: the algorithm-sized public-key input is accessible throughout this call.
        let public = unsafe { input_bytes(public_key, public_key_len) }?;
        let mu = {
            // SAFETY: the caller supplies accessible message input.
            let bytes = unsafe { input_bytes(message, message_len) }?;
            let mut state = native::MessageStream::new(public, &[])?;
            state.update(bytes)?;
            state.snapshot_mu()?
        };
        // SAFETY: the signature length was checked and the caller supplies accessible bytes.
        let signature = unsafe { input_bytes(signature, signature_len) }?;
        verification_result(native::verify_mu(algorithm, public, &mu, signature)?)
    })
}

// ---------------------------------------------------------------------------
// Incremental signing
// ---------------------------------------------------------------------------

/// Initialize signing with an owned key snapshot and a native message state.
///
/// # Safety
/// key is live during initialization; stream is a writable output slot initialized to null.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_sign_init(
    key: *const pqc_provider_key_handle,
    stream: *mut *mut pqc_provider_sign_stream,
) -> pqc_provider_status {
    ffi_status(|| {
        if stream.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: the caller supplies an initialized output slot.
        if !unsafe { *stream }.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: the key is live for this call; the returned clone owns all necessary material.
        let key = unsafe { signature_key(key) }?.try_clone()?;
        let message = native::MessageStream::new(key.public_key(), &[])?;
        let owned = allocate_handle(SigningStream {
            key,
            message,
            finished: false,
        })?;
        // SAFETY: the output slot receives ownership of the concrete allocation.
        unsafe { *stream = owned.cast() };
        Ok(())
    })
}

/// Absorb a message fragment into a live signing stream.
///
/// # Safety
/// stream is a live signing handle, used exclusively during this call; input bytes are accessible.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_sign_update(
    stream: *mut pqc_provider_sign_stream,
    message: *const u8,
    message_len: usize,
) -> pqc_provider_status {
    ffi_status(|| {
        if stream.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: this is an exclusively used live SigningStream allocation.
        let state = unsafe { &mut *stream.cast::<SigningStream>() };
        if state.finished {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: input lives through this call; native code consumes it before returning.
        state
            .message
            .update(unsafe { input_bytes(message, message_len) }?)
    })
}

/// Finalize once; argument/buffer errors preserve the active stream for retry.
///
/// # Safety
/// stream is live and exclusively used; signature_len is writable/initialized, and output has its capacity.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_sign_finalize(
    stream: *mut pqc_provider_sign_stream,
    signature: *mut u8,
    signature_len: *mut usize,
) -> pqc_provider_status {
    ffi_status(|| {
        if stream.is_null() || signature_len.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: the caller exclusively uses a live SigningStream allocation.
        let state = unsafe { &mut *stream.cast::<SigningStream>() };
        if state.finished {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        let expected = state.key.signature_size();
        // SAFETY: signature_len is a valid initialized size slot.
        if unsafe { *signature_len } < expected {
            // SAFETY: the slot is writable and no output bytes are touched on this path.
            unsafe { *signature_len = expected };
            return Err(pqc_provider_status::PqcProviderStatusBufferTooSmall);
        }
        // SAFETY: the caller provides the required writable output region.
        let output = unsafe { output_bytes(signature, expected) }?;
        let mu = state.message.snapshot_mu()?;
        let written = state.key.sign_mu(&mu, output)?;
        state.finished = true;
        // SAFETY: signature_len is writable.
        unsafe { *signature_len = written };
        Ok(())
    })
}

/// Wipe and release a signing stream; null is allowed.
///
/// # Safety
/// Non-null stream is a live signing handle destroyed exactly once, without concurrent use.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_sign_stream_destroy(stream: *mut pqc_provider_sign_stream) {
    if !stream.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: the allocation used this concrete type and the same global allocator as Box.
            unsafe { drop(Box::from_raw(stream.cast::<SigningStream>())) };
        }));
    }
}

// ---------------------------------------------------------------------------
// Incremental verification
// ---------------------------------------------------------------------------

/// Initialize verification with an owned public-key snapshot.
///
/// # Safety
/// key is live during initialization; stream is a writable null output slot.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_verify_init(
    key: *const pqc_provider_key_handle,
    stream: *mut *mut pqc_provider_verify_stream,
) -> pqc_provider_status {
    ffi_status(|| {
        if stream.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: stream is an initialized writable slot.
        if !unsafe { *stream }.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: the generated key remains live during creation of the independent public snapshot.
        let key = unsafe { signature_key(key) }?;
        let state = verification_state(key.algorithm(), key.public_key())?;
        let owned = allocate_handle(state)?;
        // SAFETY: the output slot receives ownership of the new allocation.
        unsafe { *stream = owned.cast() };
        Ok(())
    })
}

/// Initialize verification with imported public-key bytes copied before return.
///
/// # Safety
/// public_key is accessible for public_key_len bytes; stream is a writable null output slot.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_verify_public_key_init(
    algorithm: pqc_provider_algorithm,
    public_key: *const u8,
    public_key_len: usize,
    stream: *mut *mut pqc_provider_verify_stream,
) -> pqc_provider_status {
    ffi_status(|| {
        if stream.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: stream is a live initialized output slot.
        if !unsafe { *stream }.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        let (expected, _) = native::signature_parameters(algorithm)?;
        if public_key_len != expected {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: the checked public-key region is accessible for this call.
        let public = unsafe { input_bytes(public_key, public_key_len) }?;
        let owned = allocate_handle(verification_state(algorithm, public)?)?;
        // SAFETY: the initialized writable slot receives ownership.
        unsafe { *stream = owned.cast() };
        Ok(())
    })
}

/// Absorb a message fragment into a live verification stream.
///
/// # Safety
/// stream is a live verification handle, used exclusively; input bytes are accessible for this call.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_verify_update(
    stream: *mut pqc_provider_verify_stream,
    message: *const u8,
    message_len: usize,
) -> pqc_provider_status {
    ffi_status(|| {
        if stream.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: this is an exclusively used live VerificationStream allocation.
        let state = unsafe { &mut *stream.cast::<VerificationStream>() };
        if state.finished {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: the input bytes are accessible and consumed before this call returns.
        state
            .message
            .update(unsafe { input_bytes(message, message_len) }?)
    })
}

/// Return Ok/VerificationFailed and finish; other errors leave the stream reusable.
///
/// # Safety
/// stream is a live exclusively used verification handle; signature bytes are accessible for the supplied length.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_verify_finalize(
    stream: *mut pqc_provider_verify_stream,
    signature: *const u8,
    signature_len: usize,
) -> pqc_provider_status {
    ffi_status(|| {
        if stream.is_null() {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: the caller exclusively uses a live VerificationStream allocation.
        let state = unsafe { &mut *stream.cast::<VerificationStream>() };
        if state.finished || signature_len != state.signature_size {
            return Err(pqc_provider_status::PqcProviderStatusInvalidArgument);
        }
        // SAFETY: the algorithm-sized signature bytes are accessible for this call.
        let signature = unsafe { input_bytes(signature, signature_len) }?;
        let mu = state.message.snapshot_mu()?;
        let valid = native::verify_mu(state.algorithm, &state.public, &mu, signature)?;
        state.finished = true;
        verification_result(valid)
    })
}

/// Release a verification stream; null is allowed.
///
/// # Safety
/// Non-null stream is a live verification handle destroyed exactly once, without concurrent use.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_verify_stream_destroy(
    stream: *mut pqc_provider_verify_stream,
) {
    if !stream.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: the allocation used this concrete type and the global allocator.
            unsafe { drop(Box::from_raw(stream.cast::<VerificationStream>())) };
        }));
    }
}

// ---------------------------------------------------------------------------
// KEM operations
// ---------------------------------------------------------------------------

/// Encapsulate a shared secret using a public KEM key.
///
/// This entry point is currently a placeholder and returns
/// `PqcProviderStatusUnsupportedAlgorithm`.
#[no_mangle]
pub extern "C" fn pqc_provider_kem_encapsulate(
    _algorithm: pqc_provider_algorithm,
    _public_key: *const u8,
    _public_key_len: usize,
    _ciphertext: *mut u8,
    _ciphertext_len: *mut usize,
    _shared_secret: *mut u8,
    _shared_secret_len: *mut usize,
) -> pqc_provider_status {
    unsupported()
}

/// Decapsulate a shared secret using a private KEM key.
///
/// This entry point is currently a placeholder and returns
/// `PqcProviderStatusUnsupportedAlgorithm`.
#[no_mangle]
pub extern "C" fn pqc_provider_kem_decapsulate(
    _key: *const pqc_provider_key_handle,
    _ciphertext: *const u8,
    _ciphertext_len: usize,
    _shared_secret: *mut u8,
    _shared_secret_len: *mut usize,
) -> pqc_provider_status {
    unsupported()
}

// ---------------------------------------------------------------------------
// Resource cleanup
// ---------------------------------------------------------------------------

/// Destroy a generated key and wipe its secret bytes. Null is allowed.
///
/// # Safety
/// Non-null key must be a live handle generated by this API and destroyed exactly once.
/// It must not be used by another operation during destruction.
#[no_mangle]
pub unsafe extern "C" fn pqc_provider_key_destroy(key: *mut pqc_provider_key_handle) {
    if !key.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: allocation used the same concrete type and global allocator as Box.
            unsafe { drop(Box::from_raw(key.cast::<native::SignatureKey>())) };
        }));
    }
}

/// Keep the opaque pointer type referenced without exposing its representation.
#[allow(dead_code)]
fn _opaque_pointer_marker(_: *const c_void) {}
