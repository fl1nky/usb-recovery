// SPDX-License-Identifier: AGPL-3.0-or-later
//! Baseline sequential JPEG Huffman interval validation, ABI v1.
//! Mirrors jpeg_fragments.py's entropy(raw, blocks, mcus) without checkpoint.
//! Structural syntax only: no JPEG pixels, coefficients, reconstruction, or
//! authenticity claim. Restart/EOI markers are the caller's responsibility.
//! No I/O, allocation, retained pointers, mutable global state, or dependencies.
#![deny(unsafe_op_in_unsafe_fn)]

use std::mem::{align_of, size_of};
use std::slice;

const VALID: i32 = 1;
const INVALID_ENTROPY: i32 = 0;
const INVALID_CONFIG: i32 = -1;
const LIMIT: i32 = -2;
const MAX_INPUT: usize = 64 * 1024;
const MAX_BLOCKS: u32 = 32768;
const MAX_TABLES: usize = 8;
const MAX_COMPONENT_BLOCKS: usize = 10;
const MAX_SYMBOLS: usize = 256;
const MAX_TABLE_BYTES: usize = 16 + MAX_SYMBOLS;

#[derive(Clone, Copy)]
struct Table {
    // At most eight fixed tables; fast8 stores (length << 8) | symbol.
    first: [u32; 16],
    count: [u32; 16],
    start: [usize; 16],
    values: [u8; MAX_SYMBOLS],
    fast8: [u16; 256],
}

impl Table {
    const EMPTY: Self = Self {
        first: [0; 16],
        count: [0; 16],
        start: [0; 16],
        values: [0; MAX_SYMBOLS],
        fast8: [0; 256],
    };

    // The supplied representation is the original canonical DHT encoding.
    // Python headers can accept larger unusual tables; those fall back.
    fn parse(&mut self, data: &[u8]) -> Result<(), i32> {
        if data.len() < 17 {
            return Err(INVALID_CONFIG);
        }
        if data.len() > MAX_TABLE_BYTES {
            return Err(LIMIT);
        }
        let count = data[..16].iter().map(|&v| v as usize).sum::<usize>();
        if count == 0 || count != data.len() - 16 {
            return Err(INVALID_CONFIG);
        }
        self.values[..count].copy_from_slice(&data[16..]);
        let mut code = 0u32;
        let mut at = 0usize;
        for (i, &n) in data[..16].iter().enumerate() {
            let len = (i + 1) as u32;
            let n = n as u32;
            // Last all-one code is illegal even if the table is otherwise full.
            if code + n > (1u32 << len) || (n > 0 && code + n == (1u32 << len)) {
                return Err(INVALID_CONFIG);
            }
            self.first[i] = code;
            self.count[i] = n;
            self.start[i] = at;
            if len <= 8 {
                for j in 0..n {
                    let lo = ((code + j) << (8 - len)) as usize;
                    let hi = ((code + j + 1) << (8 - len)) as usize;
                    let entry = ((len as u16) << 8) | self.values[at + j as usize] as u16;
                    self.fast8[lo..hi].fill(entry);
                }
            }
            code = (code + n) << 1;
            at += n as usize;
        }
        Ok(())
    }
}

const _: () = assert!(size_of::<[Table; MAX_TABLES]>() <= 16 * 1024);

struct Bits<'a> {
    raw: &'a [u8],
    at: usize,
    value: u8,
    remaining: u32,
}

impl<'a> Bits<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0, value: 0, remaining: 0 }
    }

    // FF00 is a single entropy byte. Unstuffed FF, including restart/EOI
    // and FF at EOF, is never accepted as entropy.
    #[inline]
    fn next_byte(&self) -> Option<(u8, usize)> {
        let v = *self.raw.get(self.at)?;
        if v != 255 {
            return Some((v, self.at + 1));
        }
        if self.raw.get(self.at + 1) == Some(&0) {
            Some((v, self.at + 2))
        } else {
            None
        }
    }

    #[inline]
    fn refill(&mut self) -> Option<()> {
        let (byte, new_at) = self.next_byte()?;
        self.value = byte;
        self.at = new_at;
        self.remaining = 8;
        Some(())
    }

    #[inline]
    fn get(&mut self, mut count: u32) -> Option<u32> {
        let mut result = 0u32;
        while count != 0 {
            if self.remaining == 0 {
                self.refill()?;
            }
            let amount = count.min(self.remaining);
            self.remaining -= amount;
            count -= amount;
            result = (result << amount)
                | ((self.value as u32 >> self.remaining) & ((1u32 << amount)-1));
        }
        Some(result)
    }

    #[inline]
    fn skip(&mut self, mut count: u32) -> Option<()> {
        while count > self.remaining {
            count -= self.remaining;
            self.refill()?;
        }
        self.remaining -= count;
        Some(())
    }

    #[inline]
    fn peek8(&self) -> Option<u8> {
        if self.remaining == 8 {
            return Some(self.value);
        }
        let (next, _) = self.next_byte()?;
        let rem = self.remaining;
        let low = (self.value as u32) & ((1u32 << rem)-1);
        Some(((low << (8-rem)) | ((next as u32) >> rem)) as u8)
    }

    #[inline]
    fn symbol(&mut self, table: &Table) -> Option<u8> {
        if let Some(prefix) = self.peek8() {
            let entry = table.fast8[prefix as usize];
            if entry != 0 {
                self.skip((entry >> 8) as u32)?;
                return Some(entry as u8);
            }
        }
        // EOF/marker during speculative lookahead does not by itself reject
        // a short code that is wholly contained in the remaining bits.
        let mut code = 0u32;
        for i in 0..16 {
            code = (code << 1) | self.get(1)?;
            if let Some(offset) = code.checked_sub(table.first[i]) {
                if offset < table.count[i] {
                    return Some(table.values[table.start[i] + offset as usize]);
                }
            }
        }
        None
    }

    #[inline]
    fn finish(&self) -> bool {
        let mask = (1u32 << self.remaining)-1;
        self.at == self.raw.len() && ((self.value as u32) & mask) == mask
    }
}

#[inline]
fn block(bits: &mut Bits<'_>, dc: &Table, ac: &Table) -> Option<()> {
    let category = bits.symbol(dc)?;
    if category > 11 {
        return None;
    }
    bits.skip(category as u32)?;
    let mut coefficient = 1u32;
    while coefficient < 64 {
        let symbol = bits.symbol(ac)?;
        if symbol == 0 {
            break;
        }
        if symbol == 0xf0 {
            coefficient += 16;
            if coefficient > 64 {
                return None;
            }
            continue;
        }
        let run = (symbol >> 4) as u32;
        let size = (symbol & 15) as u32;
        if size == 0 || size > 10 {
            return None;
        }
        coefficient += run;
        if coefficient >= 64 {
            return None;
        }
        bits.skip(size)?;
        coefficient += 1;
    }
    Some(())
}

fn validate(raw: &[u8], encoded_tables: &[u8], starts: &[u32],
            pairs: &[u8], mcus: u32) -> i32 {
    let ntable = starts.len() - 1;
    if starts[0] != 0 || starts[ntable] as usize != encoded_tables.len()
        || pairs.iter().any(|&v| v as usize >= ntable)
    {
        return INVALID_CONFIG;
    }
    let mut tables = [Table::EMPTY; MAX_TABLES];
    for (table, bounds) in tables.iter_mut().zip(starts.windows(2)) {
        let begin = bounds[0] as usize;
        let end = bounds[1] as usize;
        if begin >= end || end > encoded_tables.len() {
            return INVALID_CONFIG;
        }
        if let Err(status) = table.parse(&encoded_tables[begin..end]) {
            return status;
        }
    }
    let mut bits = Bits::new(raw);
    for _ in 0..mcus {
        for pair in pairs.chunks_exact(2) {
            if block(&mut bits, &tables[pair[0] as usize], &tables[pair[1] as usize]).is_none() {
                return INVALID_ENTROPY;
            }
        }
    }
    if bits.finish() { VALID } else { INVALID_ENTROPY }
}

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
pub extern "C" fn ur_jpeg_entropy_abi_version() -> u32 {
    1
}

/// ABI v1: canonical DHT tables (16 count bytes + symbols), partitioned by
/// starts[table_count + 1], and paired DC/AC indices per MCU block.
/// Returns 1=valid syntax and padding, 0=invalid entropy, -1=invalid metadata,
/// -2=bounded domain exceeded. Negative values permit managed fallback.
///
/// # Safety
/// Caller provides readable, aligned, initialized ranges of the declared
/// lengths. Arrays remain alive and immutable throughout the call. Null
/// raw pointer accepted only for an empty input. No output pointer needed.
#[no_mangle]
pub unsafe extern "C" fn ur_jpeg_entropy_v1(
    raw: *const u8,
    raw_len: u32,
    tables: *const u8,
    tables_len: u32,
    starts: *const u32,
    table_count: u32,
    block_pairs: *const u8,
    block_count: u32,
    mcus: u32,
) -> i32 {
    let raw_len = raw_len as usize;
    let tables_len = tables_len as usize;
    let table_count = table_count as usize;
    let pairs = block_count as usize;
    if table_count == 0 || pairs == 0 {
        return INVALID_CONFIG;
    }
    if raw_len > MAX_INPUT || table_count > MAX_TABLES || pairs > MAX_COMPONENT_BLOCKS
        || tables_len > MAX_TABLES * MAX_TABLE_BYTES
        || mcus.checked_mul(block_count).map_or(true, |v| v > MAX_BLOCKS)
    {
        return LIMIT;
    }
    if tables_len < 17 * table_count
        || (raw_len != 0 && !valid_range(raw, raw_len))
        || !valid_range(tables, tables_len) || !valid_range(starts, table_count + 1)
        || !valid_range(block_pairs, pairs * 2)
    {
        return INVALID_CONFIG;
    }
    // SAFETY: FFI preconditions ensure validity of these bounded read-only
    // ranges for the duration of this call. No aliasing write is performed.
    let (raw, tables, starts, pairs) = unsafe {
        (
            if raw_len == 0 { &[][..] } else { slice::from_raw_parts(raw, raw_len) },
            slice::from_raw_parts(tables, tables_len),
            slice::from_raw_parts(starts, table_count + 1),
            slice::from_raw_parts(block_pairs, pairs * 2),
        )
    };
    validate(raw, tables, starts, pairs, mcus)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pair(dc: u8, ac: u8) -> ([u8; 34], [u32; 3]) {
        let mut table = [0; 34];
        table[0] = 1;
        table[16] = dc;
        table[17] = 1;
        table[33] = ac;
        (table, [0,17,34])
    }

    #[test]
    fn padding_and_block_count() {
        let (tables, starts) = pair(0,0);
        let run = |raw: &[u8], n| validate(raw,&tables,&starts,&[0,1],n);
        assert_eq!(run(&[0x3f],1),VALID);
        assert_eq!(run(&[0],4),VALID);
        assert_eq!(run(&[0],1),INVALID_ENTROPY);
        assert_eq!(run(&[0x3f,0],1),INVALID_ENTROPY);
        assert_eq!(run(&[0x3f],2),INVALID_ENTROPY);
        assert_eq!(run(&[],0),VALID);
        assert_eq!(run(&[],1),INVALID_ENTROPY);
    }

    #[test]
    fn category_runs_and_marker_stuffing() {
        let (tables, starts) = pair(12,0);
        assert_eq!(validate(&[0x3f],&tables,&starts,&[0,1],1),INVALID_ENTROPY);
        let (tables, starts) = pair(0,0xf0);
        assert_eq!(validate(&[0x07],&tables,&starts,&[0,1],1),INVALID_ENTROPY);
        let (tables, starts) = pair(11,0);
        // DC code=0, amplitude eleven ones, AC code=0, final pad ones.
        // 0x7f 0xf7 (four DC bits remaining, then AC zero and three ones).
        assert_eq!(validate(&[0x7f,0xf7],&tables,&starts,&[0,1],1),VALID);
        assert_eq!(validate(&[0xff,0xd0],&tables,&starts,&[0,1],1),INVALID_ENTROPY);
        assert_eq!(validate(&[0x7f,0xff],&tables,&starts,&[0,1],1),INVALID_ENTROPY);
    }
}
