//! Portable, runtime-dispatched SIMD byte-scanning primitives (zero external crates).
//!
//! Compile-time target stays on the universal baseline (`x86-64` SSE2 / `aarch64` ARMv8-A NEON)
//! so release binaries never crash with `SIGILL` on older VPS CPUs (e.g. `qemu64` or ARMv8.0).
//! At runtime, CPU features (`AVX2` on x86-64, `SVE` on aarch64) are detected once and cached
//! in an `AtomicU8`, then dispatched cleanly to `#[target_feature]` kernels.

use std::sync::atomic::{AtomicU8, Ordering};

const BACKEND_UNINIT: u8 = 0;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const BACKEND_SCALAR: u8 = 1;
#[cfg(target_arch = "x86_64")]
const BACKEND_X86_SSE2: u8 = 2;
#[cfg(target_arch = "x86_64")]
const BACKEND_X86_AVX2: u8 = 3;
#[cfg(target_arch = "aarch64")]
const BACKEND_ARM_NEON: u8 = 4;
#[cfg(target_arch = "aarch64")]
const BACKEND_ARM_SVE: u8 = 5;

static DETECTED_BACKEND: AtomicU8 = AtomicU8::new(BACKEND_UNINIT);

#[inline]
fn detect_backend_slow() -> u8 {
    let chosen = {
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx2") {
                BACKEND_X86_AVX2
            } else {
                BACKEND_X86_SSE2
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("sve") {
                BACKEND_ARM_SVE
            } else {
                BACKEND_ARM_NEON
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            BACKEND_SCALAR
        }
    };
    DETECTED_BACKEND.store(chosen, Ordering::Relaxed);
    chosen
}

#[inline(always)]
fn backend() -> u8 {
    let v = DETECTED_BACKEND.load(Ordering::Relaxed);
    if v != BACKEND_UNINIT {
        v
    } else {
        detect_backend_slow()
    }
}

/// Returns the human-readable name of the active runtime SIMD backend.
#[allow(dead_code)]
pub(crate) fn active_simd_backend() -> &'static str {
    match backend() {
        #[cfg(target_arch = "x86_64")]
        BACKEND_X86_AVX2 => "x86_64-avx2",
        #[cfg(target_arch = "x86_64")]
        BACKEND_X86_SSE2 => "x86_64-sse2",
        #[cfg(target_arch = "aarch64")]
        BACKEND_ARM_SVE => "aarch64-sve",
        #[cfg(target_arch = "aarch64")]
        BACKEND_ARM_NEON => "aarch64-neon",
        _ => "scalar",
    }
}

#[inline(always)]
pub(crate) fn find_byte_scalar(haystack: &[u8], needle: u8) -> Option<usize> {
    let mut i = 0usize;
    while i < haystack.len() {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline(always)]
pub(crate) fn all_in_ascii_range_scalar(data: &[u8], lo: u8, hi: u8) -> bool {
    if lo > hi {
        return data.is_empty();
    }
    let span = hi - lo;
    let mut i = 0usize;
    while i < data.len() {
        if data[i].wrapping_sub(lo) > span {
            return false;
        }
        i += 1;
    }
    true
}

/// Finds the first index of `needle` in `haystack` using runtime-dispatched SIMD.
#[inline]
pub(crate) fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    if haystack.len() < 16 {
        return find_byte_scalar(haystack, needle);
    }
    match backend() {
        #[cfg(target_arch = "x86_64")]
        BACKEND_X86_AVX2 => {
            // SAFETY: `detect_backend_slow` verified `avx2` support via `is_x86_feature_detected!`.
            unsafe { find_byte_avx2(haystack, needle) }
        }
        #[cfg(target_arch = "x86_64")]
        BACKEND_X86_SSE2 => {
            // SAFETY: SSE2 is a mandatory baseline feature on all `x86_64` targets.
            unsafe { find_byte_sse2(haystack, needle) }
        }
        #[cfg(target_arch = "aarch64")]
        BACKEND_ARM_SVE => {
            if haystack.len() >= 64 {
                // SAFETY: `detect_backend_slow` verified `sve` support via `is_aarch64_feature_detected!`.
                unsafe { find_byte_sve(haystack, needle) }
            } else {
                // SAFETY: NEON is a mandatory baseline feature on all `aarch64` targets.
                unsafe { find_byte_neon(haystack, needle) }
            }
        }
        #[cfg(target_arch = "aarch64")]
        BACKEND_ARM_NEON => {
            // SAFETY: NEON is a mandatory baseline feature on all `aarch64` targets.
            unsafe { find_byte_neon(haystack, needle) }
        }
        _ => find_byte_scalar(haystack, needle),
    }
}

/// Finds the first index of `\r\n` in `haystack` using runtime-dispatched SIMD.
#[inline]
pub(crate) fn find_crlf(haystack: &[u8]) -> Option<usize> {
    if haystack.len() < 2 {
        return None;
    }
    let mut offset = 0usize;
    let search_end = haystack.len() - 1;
    while offset < search_end {
        let rel = find_byte(&haystack[offset..search_end], b'\r')?;
        let pos = offset + rel;
        if haystack[pos + 1] == b'\n' {
            return Some(pos);
        }
        offset = pos + 1;
    }
    None
}

/// Returns true iff every byte `b` in `data` satisfies `lo <= b && b <= hi`.
#[inline]
pub(crate) fn all_in_ascii_range(data: &[u8], lo: u8, hi: u8) -> bool {
    if lo > hi {
        return data.is_empty();
    }
    if data.len() < 16 {
        return all_in_ascii_range_scalar(data, lo, hi);
    }
    match backend() {
        #[cfg(target_arch = "x86_64")]
        BACKEND_X86_AVX2 => {
            // SAFETY: `detect_backend_slow` verified `avx2` support via `is_x86_feature_detected!`.
            unsafe { all_in_ascii_range_avx2(data, lo, hi) }
        }
        #[cfg(target_arch = "x86_64")]
        BACKEND_X86_SSE2 => {
            // SAFETY: SSE2 is a mandatory baseline feature on all `x86_64` targets.
            unsafe { all_in_ascii_range_sse2(data, lo, hi) }
        }
        #[cfg(target_arch = "aarch64")]
        BACKEND_ARM_SVE => {
            if data.len() >= 64 {
                // SAFETY: `detect_backend_slow` verified `sve` support via `is_aarch64_feature_detected!`.
                unsafe { all_in_ascii_range_sve(data, lo, hi) }
            } else {
                // SAFETY: NEON is a mandatory baseline feature on all `aarch64` targets.
                unsafe { all_in_ascii_range_neon(data, lo, hi) }
            }
        }
        #[cfg(target_arch = "aarch64")]
        BACKEND_ARM_NEON => {
            // SAFETY: NEON is a mandatory baseline feature on all `aarch64` targets.
            unsafe { all_in_ascii_range_neon(data, lo, hi) }
        }
        _ => all_in_ascii_range_scalar(data, lo, hi),
    }
}

// ---------- x86_64 kernels (SSE2 baseline + runtime AVX2) ----------

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
// SAFETY: Caller must guarantee SSE2 is supported (mandatory on x86_64).
pub(crate) unsafe fn find_byte_sse2(haystack: &[u8], needle: u8) -> Option<usize> {
    use std::arch::x86_64::{_mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8};
    let len = haystack.len();
    let ptr = haystack.as_ptr();
    let v_needle = _mm_set1_epi8(needle as i8);
    let mut i = 0usize;
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len`, so reading 16 unaligned bytes at `ptr.add(i)` is within `haystack`.
        let chunk = unsafe { _mm_loadu_si128(ptr.add(i) as *const _) };
        let mask = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, v_needle)) as u32;
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 16;
    }
    find_byte_scalar(&haystack[i..], needle).map(|rel| i + rel)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
// SAFETY: Caller must verify `std::is_x86_feature_detected!("avx2")` before invoking.
pub(crate) unsafe fn find_byte_avx2(haystack: &[u8], needle: u8) -> Option<usize> {
    use std::arch::x86_64::{
        _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8,
    };
    let len = haystack.len();
    let ptr = haystack.as_ptr();
    let v_needle = _mm256_set1_epi8(needle as i8);
    let mut i = 0usize;
    while i + 32 <= len {
        // SAFETY: `i + 32 <= len`, so reading 32 unaligned bytes at `ptr.add(i)` is within `haystack`.
        let chunk = unsafe { _mm256_loadu_si256(ptr.add(i) as *const _) };
        let mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_needle)) as u32;
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 32;
    }
    // SAFETY: SSE2 is a mandatory baseline feature on all `x86_64` targets.
    unsafe { find_byte_sse2(&haystack[i..], needle) }.map(|rel| i + rel)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
// SAFETY: Caller must guarantee SSE2 is supported (mandatory on x86_64) and `lo <= hi`.
pub(crate) unsafe fn all_in_ascii_range_sse2(data: &[u8], lo: u8, hi: u8) -> bool {
    use std::arch::x86_64::{
        _mm_cmpeq_epi8, _mm_loadu_si128, _mm_max_epu8, _mm_movemask_epi8, _mm_set1_epi8,
        _mm_sub_epi8,
    };
    let len = data.len();
    let ptr = data.as_ptr();
    let v_lo = _mm_set1_epi8(lo as i8);
    let v_span = _mm_set1_epi8((hi - lo) as i8);
    let mut i = 0usize;
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len`, so reading 16 unaligned bytes at `ptr.add(i)` is within `data`.
        let chunk = unsafe { _mm_loadu_si128(ptr.add(i) as *const _) };
        let shifted = _mm_sub_epi8(chunk, v_lo);
        let ok_mask = _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_max_epu8(shifted, v_span), v_span));
        if ok_mask != 0xFFFF {
            return false;
        }
        i += 16;
    }
    all_in_ascii_range_scalar(&data[i..], lo, hi)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
// SAFETY: Caller must verify `std::is_x86_feature_detected!("avx2")` before invoking and `lo <= hi`.
pub(crate) unsafe fn all_in_ascii_range_avx2(data: &[u8], lo: u8, hi: u8) -> bool {
    use std::arch::x86_64::{
        _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_max_epu8, _mm256_movemask_epi8,
        _mm256_set1_epi8, _mm256_sub_epi8,
    };
    let len = data.len();
    let ptr = data.as_ptr();
    let v_lo = _mm256_set1_epi8(lo as i8);
    let v_span = _mm256_set1_epi8((hi - lo) as i8);
    let mut i = 0usize;
    while i + 32 <= len {
        // SAFETY: `i + 32 <= len`, so reading 32 unaligned bytes at `ptr.add(i)` is within `data`.
        let chunk = unsafe { _mm256_loadu_si256(ptr.add(i) as *const _) };
        let shifted = _mm256_sub_epi8(chunk, v_lo);
        let ok_mask =
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_max_epu8(shifted, v_span), v_span));
        if ok_mask != -1i32 {
            return false;
        }
        i += 32;
    }
    // SAFETY: SSE2 is a mandatory baseline feature on all `x86_64` targets.
    unsafe { all_in_ascii_range_sse2(&data[i..], lo, hi) }
}

// ---------- aarch64 kernels (NEON baseline + runtime SVE) ----------

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
// SAFETY: Caller must guarantee NEON is supported (mandatory on aarch64).
pub(crate) unsafe fn find_byte_neon(haystack: &[u8], needle: u8) -> Option<usize> {
    use std::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8};
    let len = haystack.len();
    let ptr = haystack.as_ptr();
    let v_needle = vdupq_n_u8(needle);
    let mut i = 0usize;
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len`, so reading 16 bytes at `ptr.add(i)` is within `haystack`.
        let chunk = unsafe { vld1q_u8(ptr.add(i)) };
        let eq = vceqq_u8(chunk, v_needle);
        if vmaxvq_u8(eq) != 0 {
            return find_byte_scalar(&haystack[i..i + 16], needle).map(|rel| i + rel);
        }
        i += 16;
    }
    find_byte_scalar(&haystack[i..], needle).map(|rel| i + rel)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sve")]
// SAFETY: Caller must verify `std::arch::is_aarch64_feature_detected!("sve")` before invoking.
pub(crate) unsafe fn find_byte_sve(haystack: &[u8], needle: u8) -> Option<usize> {
    let mut i = 0usize;
    let len = haystack.len();
    while i + 64 <= len {
        let block = &haystack[i..i + 64];
        let mut any = 0u8;
        for &b in block {
            any |= u8::from(b == needle);
        }
        if any != 0 {
            return find_byte_scalar(block, needle).map(|rel| i + rel);
        }
        i += 64;
    }
    // SAFETY: NEON is a mandatory baseline feature on all `aarch64` targets.
    unsafe { find_byte_neon(&haystack[i..], needle) }.map(|rel| i + rel)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
// SAFETY: Caller must guarantee NEON is supported (mandatory on aarch64) and `lo <= hi`.
pub(crate) unsafe fn all_in_ascii_range_neon(data: &[u8], lo: u8, hi: u8) -> bool {
    use std::arch::aarch64::{vcgtq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vsubq_u8};
    let len = data.len();
    let ptr = data.as_ptr();
    let v_lo = vdupq_n_u8(lo);
    let v_span = vdupq_n_u8(hi - lo);
    let mut i = 0usize;
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len`, so reading 16 bytes at `ptr.add(i)` is within `data`.
        let chunk = unsafe { vld1q_u8(ptr.add(i)) };
        let shifted = vsubq_u8(chunk, v_lo);
        if vmaxvq_u8(vcgtq_u8(shifted, v_span)) != 0 {
            return false;
        }
        i += 16;
    }
    all_in_ascii_range_scalar(&data[i..], lo, hi)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sve")]
// SAFETY: Caller must verify `std::arch::is_aarch64_feature_detected!("sve")` before invoking and `lo <= hi`.
pub(crate) unsafe fn all_in_ascii_range_sve(data: &[u8], lo: u8, hi: u8) -> bool {
    let span = hi - lo;
    let mut i = 0usize;
    let len = data.len();
    while i + 64 <= len {
        let block = &data[i..i + 64];
        let mut bad = 0u8;
        for &b in block {
            bad |= u8::from(b.wrapping_sub(lo) > span);
        }
        if bad != 0 {
            return false;
        }
        i += 64;
    }
    // SAFETY: NEON is a mandatory baseline feature on all `aarch64` targets.
    unsafe { all_in_ascii_range_neon(&data[i..], lo, hi) }
}
