// SPDX-License-Identifier: AGPL-3.0-or-later
//! Independent, dependency-free Rust implementation of signature_scan.h.
//! All scan data, pattern bytes, cursors and output pages remain caller-owned.
//! Internal state fits on the stack, with no I/O, allocation, or retained pointers.
//! Unsafe code is restricted to the C boundary and runtime-gated SIMD.
#![deny(unsafe_op_in_unsafe_fn)]

use std::mem::{align_of, size_of};
use std::slice;

const DONE: i32 = 0;
const MORE: i32 = 1;
const INVALID: i32 = -1;
const OVERFLOW: i32 = -2;
const MAX_PATTERNS: usize = 64;
const MAX_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct MatchV1 {
    pub offset: u64,
    pub pattern_id: u32,
    pub reserved: u32,
}

const _: () = assert!(size_of::<MatchV1>() == 16);
const _: () = assert!(std::mem::offset_of!(MatchV1, pattern_id) == 8);

struct Plan {
    head: [u8; 256],
    next: [u8; MAX_PATTERNS],
    lo: [u8; 16],
    hi: [u8; 16],
}

// Fixed 352-byte plan; future changes must not silently expand scan storage.
const _: () = assert!(size_of::<Plan>() == 352);

impl Plan {
    fn new(patterns: &[u8], starts: &[u32]) -> Self {
        let mut plan = Self {
            head: [0; 256],
            next: [0; MAX_PATTERNS],
            lo: [0; 16],
            hi: [0; 16],
        };
        // One-based links in registration order for each first byte.
        for id in (0..starts.len() - 1).rev() {
            let b = patterns[starts[id] as usize] as usize;
            plan.next[id] = plan.head[b];
            plan.head[b] = (id + 1) as u8;
            let table = if b < 128 { &mut plan.lo } else { &mut plan.hi };
            table[b & 15] |= 1u8 << ((b >> 4) & 7);
        }
        plan
    }

    fn scalar_mask(&self, bytes: &[u8]) -> u32 {
        let mut mask = 0u32;
        for (i, &b) in bytes.iter().enumerate() {
            if self.head[b as usize] != 0 {
                mask |= 1u32 << i;
            }
        }
        mask
    }

    #[inline]
    fn mask(&self, bytes: &[u8], simd: bool) -> u32 {
        #[cfg(all(target_arch = "x86_64", not(feature = "force-scalar")))]
        if simd && bytes.len() == 16 {
            // SAFETY: Runtime CPU detection and exact input span guarantee
            // SSSE3 availability and 16 readable bytes.
            return unsafe { candidate_mask16(bytes, self) };
        }
        let _ = simd;
        self.scalar_mask(bytes)
    }
}

#[inline]
fn have_simd() -> bool {
    #[cfg(all(target_arch = "x86_64", not(feature = "force-scalar")))]
    {
        std::arch::is_x86_feature_detected!("ssse3")
    }
    #[cfg(not(all(target_arch = "x86_64", not(feature = "force-scalar"))))]
    {
        false
    }
}

#[cfg(all(target_arch = "x86_64", not(feature = "force-scalar")))]
#[target_feature(enable = "ssse3")]
unsafe fn candidate_mask16(bytes: &[u8], plan: &Plan) -> u32 {
    use std::arch::x86_64::*;
    // SAFETY: caller proved length==16; each plan table is exactly 16
    // bytes, and _mm_loadu_si128 imposes no alignment requirement.
    let (v, rows0, rows1) = unsafe {
        (
            _mm_loadu_si128(bytes.as_ptr().cast()),
            _mm_loadu_si128(plan.lo.as_ptr().cast()),
            _mm_loadu_si128(plan.hi.as_ptr().cast()),
        )
    };
    let hi = _mm_and_si128(_mm_srli_epi16(v, 4), _mm_set1_epi8(15));
    let bit_index = _mm_setr_epi8(1, 2, 4, 8, 16, 32, 64, -128, 1, 2, 4, 8, 16, 32, 64, -128);
    let bits = _mm_shuffle_epi8(bit_index, hi);
    let rows = _mm_or_si128(
        _mm_shuffle_epi8(rows0, v),
        _mm_shuffle_epi8(rows1, _mm_xor_si128(v, _mm_set1_epi8(-128))),
    );
    let misses = _mm_cmpeq_epi8(_mm_and_si128(rows, bits), _mm_setzero_si128());
    (!_mm_movemask_epi8(misses) as u32) & 0xFFFF
}

// A destination may be uninitialized, so do not make a mutable [MatchV1] over
// it. Writes use the FFI callback; the safe scan algorithm sees only capacity.
struct Page {
    pos: usize,
    id: usize,
    written: usize,
}

fn scan(
    data: &[u8],
    base: u64,
    stop: usize,
    patterns: &[u8],
    starts: &[u32],
    initial_pos: usize,
    initial_id: usize,
    capacity: usize,
    mut emit: impl FnMut(usize, MatchV1),
) -> Page {
    let plan = Plan::new(patterns, starts);
    let simd = have_simd();
    let mut produced = 0;
    let mut block = initial_pos;
    while block < stop {
        let span = (stop - block).min(16);
        let mut mask = plan.mask(&data[block..block + span], simd);
        while mask != 0 {
            let at = block + mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let min_id = if at == initial_pos { initial_id } else { 0 };
            let mut link = plan.head[data[at] as usize];
            while link != 0 {
                let id = (link - 1) as usize;
                link = plan.next[id];
                if id < min_id {
                    continue;
                }
                let pattern = &patterns[starts[id] as usize..starts[id + 1] as usize];
                let len = pattern.len();
                if len > data.len() - at {
                    continue;
                }
                let end = at + len;
                // The first byte is already known. Reject a different last
                // byte before comparing the middle; common false prefixes
                // need not trigger a call to a full slice comparison.
                if len > 1 && data[end - 1] != pattern[len - 1] {
                    continue;
                }
                if len > 2 && data[at + 1..end - 1] != pattern[1..len - 1] {
                    continue;
                }
                emit(produced, MatchV1 {
                    offset: base + at as u64,
                    pattern_id: id as u32,
                    reserved: 0,
                });
                produced += 1;
                if produced == capacity {
                    return Page {
                        pos: if link != 0 { at } else { at + 1 },
                        id: if link != 0 { (link - 1) as usize } else { 0 },
                        written: produced,
                    };
                }
            }
        }
        block += span;
    }
    Page { pos: stop, id: 0, written: produced }
}

#[inline]
fn valid_range<T>(ptr: *const T, count: usize) -> bool {
    if ptr.is_null() || (ptr as usize) % align_of::<T>() != 0 {
        return false;
    }
    match size_of::<T>().checked_mul(count) {
        Some(bytes) => bytes <= isize::MAX as usize && (ptr as usize).checked_add(bytes).is_some(),
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn ur_scan_abi_version() -> u32 {
    1
}

/// Same contract and statuses as the C header, including the negative return
/// behavior for malformed values and unsigned absolute offsets.
///
/// # Safety
/// Caller must supply initialized, aligned readable input arrays and aligned,
/// writable, non-aliasing output arrays/cursors, each at least its declared
/// size. No pointer may outlive its allocation or be concurrently modified.
/// Pointer null/alignment/range checks cannot validate accessible memory.
#[no_mangle]
pub unsafe extern "C" fn ur_scan_v1(
    data: *const u8,
    data_len: u32,
    base: u64,
    stop: u32,
    patterns: *const u8,
    patterns_len: u32,
    starts: *const u32,
    count: u32,
    pos: *mut u32,
    pattern_cursor: *mut u32,
    out: *mut MatchV1,
    capacity: u32,
    written: *mut u32,
) -> i32 {
    if !valid_range(written, 1) {
        return INVALID;
    }
    // SAFETY: Single writable scalar with the caller's lifetime and alignment.
    unsafe { written.write(0) };
    let count = count as usize;
    let data_len = data_len as usize;
    let patterns_len = patterns_len as usize;
    let cap = capacity as usize;
    let stop = stop as usize;
    if count == 0
        || count > MAX_PATTERNS
        || cap == 0
        || stop > data_len
        || patterns_len < count
        || patterns_len > count * MAX_BYTES
        || !valid_range(patterns, patterns_len)
        || !valid_range(starts, count + 1)
        || !valid_range(out, cap)
        || !valid_range(pos, 1)
        || !valid_range(pattern_cursor, 1)
        || (data_len != 0 && !valid_range(data, data_len))
    {
        return INVALID;
    }
    // SAFETY: C contract supplies readable cursor scalars and pattern
    // descriptors of the validated length.
    let (initial_pos, initial_id, starts) = unsafe {
        (
            pos.read() as usize,
            pattern_cursor.read() as usize,
            slice::from_raw_parts(starts, count + 1),
        )
    };
    if initial_pos > stop || initial_id >= count || (initial_pos == stop && initial_id != 0) {
        return INVALID;
    }
    if data_len != 0 && base.checked_add(data_len as u64 - 1).is_none() {
        return OVERFLOW;
    }
    if starts[0] != 0
        || starts[count] as usize != patterns_len
        || starts.windows(2).any(|w| w[0] >= w[1] || (w[1] - w[0]) as usize > MAX_BYTES)
    {
        return INVALID;
    }
    if initial_pos == stop {
        return DONE;
    }
    // SAFETY: A nonempty start window implies nonempty data. Both ranges
    // have valid lengths/addresses by the pointer checks and C preconditions.
    let (data, patterns) = unsafe {
        (
            slice::from_raw_parts(data, data_len),
            slice::from_raw_parts(patterns, patterns_len),
        )
    };
    let page = scan(data, base, stop, patterns, starts, initial_pos, initial_id, cap, |i, m| {
        // SAFETY: scan emits at most cap results, in order, and the caller's
        // destination is properly aligned, writable, and disjoint from inputs.
        unsafe { out.add(i).write(m) };
    });
    // SAFETY: caller owns three distinct writable scalars; validated cursor
    // positions/capacity ensure conversion back to u32 is exact.
    unsafe {
        pos.write(page.pos as u32);
        pattern_cursor.write(page.id as u32);
        written.write(page.written as u32);
    }
    if page.pos == stop { DONE } else { MORE }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_mask_including_all_256_values() {
        for set in 0..4 {
            let patterns: Vec<u8> = (0..64).map(|i| (set * 64 + i) as u8).collect();
            let starts: Vec<u32> = (0..=64).collect();
            let plan = Plan::new(&patterns, &starts);
            for first in 0..=255 {
                let block: [u8; 16] = std::array::from_fn(|i| (first + i) as u8);
                assert_eq!(plan.mask(&block, have_simd()), plan.scalar_mask(&block));
            }
        }
    }

    #[test]
    fn last_possible_offset_and_pagination() {
        let bank = [b'a', b'a', b'a'];
        let starts = [0, 1, 3];
        let mut output = [MatchV1::default(); 1];
        let mut pos = 0;
        let mut id = 0;
        loop {
            let page = scan(&b"aa"[..], u64::MAX - 1, 2, &bank, &starts,
                            pos, id, 1, |i, m| output[i] = m);
            assert_eq!(page.written, 1);
            let expected = match (pos, id) {
                (0, 0) => MatchV1 { offset: u64::MAX - 1, pattern_id: 0, reserved: 0 },
                (0, 1) => MatchV1 { offset: u64::MAX - 1, pattern_id: 1, reserved: 0 },
                (1, 0) => MatchV1 { offset: u64::MAX, pattern_id: 0, reserved: 0 },
                _ => panic!("unexpected cursor"),
            };
            assert_eq!(output[0], expected);
            pos = page.pos;
            id = page.id;
            if pos == 2 { break; }
            if pos == 1 && id == 1 {
                let page = scan(b"aa", u64::MAX - 1, 2, &bank, &starts, pos, id, 1,
                                |_, _| panic!("should not emit truncated signature"));
                assert_eq!((page.pos, page.id, page.written), (2, 0, 0));
                break;
            }
        }
    }
}
