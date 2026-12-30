// This file is part of Rundler.
//
// Rundler is free software: you can redistribute it and/or modify it under the
// terms of the GNU Lesser General Public License as published by the Free Software
// Foundation, either version 3 of the License, or (at your option) any later version.
//
// Rundler is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
// See the GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along with Rundler.
// If not, see https://www.gnu.org/licenses/.

//! Raw FastLZ FFI bindings

// Credit to https://github.com/mvertescher/fastlz-rs/blob/master/src/lib.rs

#![warn(unused_crate_dependencies)]
#![deny(unused_must_use, rust_2018_idioms)]
#![doc(test(
    no_crate_inject,
    attr(deny(warnings, rust_2018_idioms), allow(dead_code, unused_variables))
))]

use core::ffi::c_void;

// This is a generated binding of the fastlz C library at commit
// 344eb4025f9ae866ebf7a2ec48850f7113a97a42 as required by the fastlz implementation by
// solady's LibZip.sol here: https://github.com/Vectorized/solady/blob/8b0601e1573ed17a583fdab2b2ebfb895507ec15/src/utils/LibZip.sol#L19
include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

/// The smallest output buffer FastLZ accepts, whatever the size of the input.
const MIN_OUTPUT_LEN: usize = 66;

/// Returns the size of the output buffer that [`compress`] needs for an input
/// of `input_len` bytes: 5% larger than the input, and at least 66 bytes.
pub const fn min_output_len(input_len: usize) -> usize {
    let len = input_len + input_len / 20 + 1;
    if len < MIN_OUTPUT_LEN {
        MIN_OUTPUT_LEN
    } else {
        len
    }
}

/// Compress a block of data in the input buffer and returns the size of
/// compressed block. The size of input buffer is specified by length. The
/// minimum input buffer size is 16.
///
/// The output buffer must be at least 5% larger than the input buffer
/// and can not be smaller than 66 bytes.
///
/// If the input is not compressible, the return value might be larger than
/// length (input buffer size).
///
/// The input buffer and the output buffer can not overlap.
///
/// # Panics
///
/// Panics if the output buffer is smaller than [`min_output_len`], or if the
/// input is larger than `i32::MAX` bytes.
///
/// MODIFICATION: Always use level 1 compression to match LibZip.sol
///
/// Original credit to https://github.com/mvertescher/fastlz-rs/blob/master/src/lib.rs
pub fn compress<'a>(input: &[u8], output: &'a mut [u8]) -> &'a mut [u8] {
    // FastLZ does not know the size of the output buffer, so this must be checked before the call.
    assert!(
        output.len() >= min_output_len(input.len()),
        "Output buffer too small!"
    );
    let input_len = i32::try_from(input.len()).expect("Input buffer too large!");

    // An empty slice can have a dangling pointer, which FastLZ would read through.
    if input.is_empty() {
        return &mut output[..0];
    }

    let in_ptr: *const c_void = input as *const _ as *const c_void;
    let out_ptr: *mut c_void = output as *mut _ as *mut c_void;
    let size = unsafe { fastlz_compress_level(1, in_ptr, input_len, out_ptr) };

    let ret: &mut [u8] =
        unsafe { core::slice::from_raw_parts_mut(out_ptr as *mut _, size as usize) };
    ret
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pseudo-random bytes, which FastLZ can not compress.
    fn incompressible(len: usize) -> Vec<u8> {
        let mut x: u32 = 0x12345678;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn test_min_output_len() {
        assert_eq!(min_output_len(0), 66);
        assert_eq!(min_output_len(62), 66);
        assert_eq!(min_output_len(63), 67);
        assert_eq!(min_output_len(4096), 4301);
    }

    #[test]
    fn test_compress_round_trip_at_min_output_len() {
        for len in [1, 12, 16, 32, 33, 62, 63, 64, 1000, 4096, 100_000] {
            for input in [incompressible(len), vec![0; len]] {
                let mut output = vec![0; min_output_len(len)];
                let compressed = compress(&input, &mut output);

                let mut decompressed = vec![0u8; len];
                let size = unsafe {
                    fastlz_decompress(
                        compressed.as_ptr().cast(),
                        compressed.len() as i32,
                        decompressed.as_mut_ptr().cast(),
                        len as i32,
                    )
                };
                assert_eq!(size as usize, len);
                assert_eq!(decompressed, input);
            }
        }
    }

    #[test]
    fn test_compress_empty_input() {
        let mut output = vec![0; min_output_len(0)];
        assert!(compress(&[], &mut output).is_empty());
    }

    #[test]
    #[should_panic(expected = "Output buffer too small!")]
    fn test_compress_rejects_small_output() {
        let input = incompressible(4096);
        let mut output = vec![0; min_output_len(input.len()) - 1];
        compress(&input, &mut output);
    }
}
