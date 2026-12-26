//! Portable, runtime-dispatched SIMD byte-scanning primitives (zero external crates).
//!
//! Compile-time target stays on the universal baseline (`x86-64` SSE2 / `aarch64` ARMv8-A NEON);
//! on `x86_64`, `AVX2` is detected once at runtime and cached in an `AtomicU8`.

#[cfg(target_arch = "x86_64")]
use std::sync::atomic::{AtomicU8, Ordering};

#[cfg(target_arch = "x86_64")]
static DETECTED_BACKEND: AtomicU8 = AtomicU8::new(0); // 0=uninit, 1=sse2, 2=avx2

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn detect_x86_backend_slow() -> u8 {
    let chosen = if std::is_x86_feature_detected!("avx2") { 2 } else { 1 };
    DETECTED_BACKEND.store(chosen, Ordering::Relaxed);
    chosen
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn x86_has_avx2() -> bool {
    let v = DETECTED_BACKEND.load(Ordering::Relaxed);
    (if v != 0 { v } else { detect_x86_backend_slow() }) == 2
}

#[inline(always)]
pub(crate) fn find_byte_scalar(haystack: &[u8], needle: u8) -> Option<usize> {
    haystack.iter().position(|&b| b == needle)
}

#[inline(always)]
pub(crate) fn all_in_ascii_range_scalar(data: &[u8], lo: u8, hi: u8) -> bool {
    if lo > hi {
        return data.is_empty();
    }
    let span = hi - lo;
    data.iter().all(|&b| b.wrapping_sub(lo) <= span)
}

#[inline]
pub(crate) fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    if haystack.len() < 16 {
        return find_byte_scalar(haystack, needle);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if x86_has_avx2() {
            // SAFETY: `detect_x86_backend_slow` verified `avx2` support via `is_x86_feature_detected!`.
            unsafe { find_byte_avx2(haystack, needle) }
        } else {
            // SAFETY: SSE2 is a mandatory baseline feature on all `x86_64` targets.
            unsafe { find_byte_sse2(haystack, needle) }
        }
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is a mandatory baseline feature on all `aarch64` targets.
    unsafe {
        find_byte_neon(haystack, needle)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    find_byte_scalar(haystack, needle)
}

#[inline]
pub(crate) fn find_crlf(haystack: &[u8]) -> Option<usize> {
    if haystack.len() < 2 {
        return None;
    }
    let (mut offset, search_end) = (0usize, haystack.len() - 1);
    while offset < search_end {
        let pos = offset + find_byte(&haystack[offset..search_end], b'\r')?;
        if haystack[pos + 1] == b'\n' {
            return Some(pos);
        }
        offset = pos + 1;
    }
    None
}

#[inline]
pub(crate) fn all_in_ascii_range(data: &[u8], lo: u8, hi: u8) -> bool {
    if lo > hi {
        return data.is_empty();
    }
    if data.len() < 16 {
        return all_in_ascii_range_scalar(data, lo, hi);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if x86_has_avx2() {
            // SAFETY: `detect_x86_backend_slow` verified `avx2` support via `is_x86_feature_detected!`.
            unsafe { all_in_ascii_range_avx2(data, lo, hi) }
        } else {
            // SAFETY: SSE2 is a mandatory baseline feature on all `x86_64` targets.
            unsafe { all_in_ascii_range_sse2(data, lo, hi) }
        }
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is a mandatory baseline feature on all `aarch64` targets.
    unsafe {
        all_in_ascii_range_neon(data, lo, hi)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    all_in_ascii_range_scalar(data, lo, hi)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
pub(crate) unsafe fn find_byte_sse2(haystack: &[u8], needle: u8) -> Option<usize> {
    use std::arch::x86_64::{_mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8};
    let (len, ptr, v_needle, mut i) = (haystack.len(), haystack.as_ptr(), _mm_set1_epi8(needle as i8), 0usize);
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len`, so reading 16 unaligned bytes at `ptr.add(i)` is within `haystack`.
        let mask = _mm_movemask_epi8(_mm_cmpeq_epi8(unsafe { _mm_loadu_si128(ptr.add(i).cast()) }, v_needle)) as u32;
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 16;
    }
    find_byte_scalar(&haystack[i..], needle).map(|rel| i + rel)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn find_byte_avx2(haystack: &[u8], needle: u8) -> Option<usize> {
    use std::arch::x86_64::{_mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8};
    let (len, ptr, v_needle, mut i) = (haystack.len(), haystack.as_ptr(), _mm256_set1_epi8(needle as i8), 0usize);
    while i + 32 <= len {
        // SAFETY: `i + 32 <= len`, so reading 32 unaligned bytes at `ptr.add(i)` is within `haystack`.
        let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast()) };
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
pub(crate) unsafe fn all_in_ascii_range_sse2(data: &[u8], lo: u8, hi: u8) -> bool {
    use std::arch::x86_64::{
        _mm_cmpeq_epi8, _mm_loadu_si128, _mm_max_epu8, _mm_movemask_epi8, _mm_set1_epi8, _mm_sub_epi8,
    };
    let (len, ptr, v_lo, v_span, mut i) =
        (data.len(), data.as_ptr(), _mm_set1_epi8(lo as i8), _mm_set1_epi8((hi - lo) as i8), 0usize);
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len`, so reading 16 unaligned bytes at `ptr.add(i)` is within `data`.
        let shifted = _mm_sub_epi8(unsafe { _mm_loadu_si128(ptr.add(i).cast()) }, v_lo);
        if _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_max_epu8(shifted, v_span), v_span)) != 0xFFFF {
            return false;
        }
        i += 16;
    }
    all_in_ascii_range_scalar(&data[i..], lo, hi)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn all_in_ascii_range_avx2(data: &[u8], lo: u8, hi: u8) -> bool {
    use std::arch::x86_64::{
        _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_max_epu8, _mm256_movemask_epi8, _mm256_set1_epi8, _mm256_sub_epi8,
    };
    let (len, ptr, v_lo, v_span, mut i) =
        (data.len(), data.as_ptr(), _mm256_set1_epi8(lo as i8), _mm256_set1_epi8((hi - lo) as i8), 0usize);
    while i + 32 <= len {
        // SAFETY: `i + 32 <= len`, so reading 32 unaligned bytes at `ptr.add(i)` is within `data`.
        let shifted = _mm256_sub_epi8(unsafe { _mm256_loadu_si256(ptr.add(i).cast()) }, v_lo);
        if _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_max_epu8(shifted, v_span), v_span)) != -1i32 {
            return false;
        }
        i += 32;
    }
    // SAFETY: SSE2 is a mandatory baseline feature on all `x86_64` targets.
    unsafe { all_in_ascii_range_sse2(&data[i..], lo, hi) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn find_byte_neon(haystack: &[u8], needle: u8) -> Option<usize> {
    use std::arch::aarch64::{
        vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
    };
    let (len, ptr, v_needle, mut i) = (haystack.len(), haystack.as_ptr(), vdupq_n_u8(needle), 0usize);
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len`, so reading 16 bytes at `ptr.add(i)` is within `haystack`.
        let eq = vceqq_u8(unsafe { vld1q_u8(ptr.add(i)) }, v_needle);
        let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(vreinterpretq_u16_u8(eq))));
        if mask != 0 {
            #[cfg(target_endian = "little")]
            return Some(i + (mask.trailing_zeros() >> 2) as usize);
            #[cfg(target_endian = "big")]
            return find_byte_scalar(&haystack[i..i + 16], needle).map(|rel| i + rel);
        }
        i += 16;
    }
    find_byte_scalar(&haystack[i..], needle).map(|rel| i + rel)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn all_in_ascii_range_neon(data: &[u8], lo: u8, hi: u8) -> bool {
    use std::arch::aarch64::{vcgtq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vsubq_u8};
    let (len, ptr, v_lo, v_span, mut i) = (data.len(), data.as_ptr(), vdupq_n_u8(lo), vdupq_n_u8(hi - lo), 0usize);
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len`, so reading 16 bytes at `ptr.add(i)` is within `data`.
        let shifted = vsubq_u8(unsafe { vld1q_u8(ptr.add(i)) }, v_lo);
        if vmaxvq_u8(vcgtq_u8(shifted, v_span)) != 0 {
            return false;
        }
        i += 16;
    }
    all_in_ascii_range_scalar(&data[i..], lo, hi)
}
