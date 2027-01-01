//! Scrypt BlockMix used with reusable ROMix workspaces.
//!
//! The x86 SSE2 path follows the RustCrypto `scrypt` crate so reused buffers
//! keep the same output and the same SIMD kernel. On aarch64 the scalar
//! Salsa20/8 kernel is kept: a 4-wide NEON BlockMix serializes the four
//! column chains that the out-of-order core already runs in parallel.

#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse2"))]
mod pivot {
    pub(crate) const PIVOT_ABCD: [usize; 16] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];

    pub(crate) const INVERSE_PIVOT_ABCD: [usize; 16] = const {
        let mut index = [0; 16];
        let mut i = 0;
        while i < 16 {
            let mut inverse = 0;
            while inverse < 16 {
                if PIVOT_ABCD[inverse] == i {
                    index[i] = inverse;
                    break;
                }
                inverse += 1;
            }
            i += 1;
        }
        index
    };
}

#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse2"))]
pub(crate) fn shuffle_in(b: &mut [u8]) {
    use pivot::PIVOT_ABCD;

    for chunk in b.as_chunks_mut::<64>().0 {
        let mut t = [0u32; 16];
        for (c, b) in chunk.as_chunks::<4>().0.iter().zip(t.iter_mut()) {
            *b = u32::from_ne_bytes(*c);
        }
        chunk.as_chunks_mut::<4>().0.iter_mut().enumerate().for_each(|(i, b)| {
            b.copy_from_slice(&t[PIVOT_ABCD[i]].to_ne_bytes());
        });
    }
}

#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse2"))]
pub(crate) fn shuffle_out(b: &mut [u8]) {
    use pivot::INVERSE_PIVOT_ABCD;

    for chunk in b.as_chunks_mut::<64>().0 {
        let mut t = [0u32; 16];
        for (c, b) in chunk.as_chunks::<4>().0.iter().zip(t.iter_mut()) {
            *b = u32::from_ne_bytes(*c);
        }
        chunk.as_chunks_mut::<4>().0.iter_mut().enumerate().for_each(|(i, b)| {
            b.copy_from_slice(&t[INVERSE_PIVOT_ABCD[i]].to_ne_bytes());
        });
    }
}

#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse2"))]
pub(crate) fn scrypt_block_mix(input: &[u8], output: &mut [u8]) {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;

    macro_rules! mm_rol_epi32x {
        ($w:expr, $amt:literal) => {{
            let w = $w;
            _mm_or_si128(_mm_slli_epi32(w, $amt), _mm_srli_epi32(w, 32 - $amt))
        }};
    }

    let last_block = &input[input.len() - 64..];

    let mut a = unsafe { _mm_loadu_si128(last_block.as_ptr().cast()) };
    let mut b = unsafe { _mm_loadu_si128(last_block.as_ptr().add(16).cast()) };
    let mut c = unsafe { _mm_loadu_si128(last_block.as_ptr().add(32).cast()) };
    let mut d = unsafe { _mm_loadu_si128(last_block.as_ptr().add(48).cast()) };

    for (i, chunk) in input.chunks(64).enumerate() {
        let pos = if i % 2 == 0 {
            (i / 2) * 64
        } else {
            (i / 2) * 64 + input.len() / 2
        };

        unsafe {
            a = _mm_xor_si128(a, _mm_loadu_si128(chunk.as_ptr().cast()));
            b = _mm_xor_si128(b, _mm_loadu_si128(chunk.as_ptr().add(16).cast()));
            c = _mm_xor_si128(c, _mm_loadu_si128(chunk.as_ptr().add(32).cast()));
            d = _mm_xor_si128(d, _mm_loadu_si128(chunk.as_ptr().add(48).cast()));

            let saves = [a, b, c, d];

            for _ in 0..8 {
                b = _mm_xor_si128(b, mm_rol_epi32x!(_mm_add_epi32(a, d), 7));
                c = _mm_xor_si128(c, mm_rol_epi32x!(_mm_add_epi32(b, a), 9));
                d = _mm_xor_si128(d, mm_rol_epi32x!(_mm_add_epi32(c, b), 13));
                a = _mm_xor_si128(a, mm_rol_epi32x!(_mm_add_epi32(d, c), 18));

                d = _mm_shuffle_epi32(d, 0b00_11_10_01);
                c = _mm_shuffle_epi32(c, 0b01_00_11_10);
                b = _mm_shuffle_epi32(b, 0b10_01_00_11);
                (b, d) = (d, b);
            }

            a = _mm_add_epi32(a, saves[0]);
            b = _mm_add_epi32(b, saves[1]);
            c = _mm_add_epi32(c, saves[2]);
            d = _mm_add_epi32(d, saves[3]);

            _mm_storeu_si128(output.as_mut_ptr().add(pos).cast(), a);
            _mm_storeu_si128(output.as_mut_ptr().add(pos + 16).cast(), b);
            _mm_storeu_si128(output.as_mut_ptr().add(pos + 32).cast(), c);
            _mm_storeu_si128(output.as_mut_ptr().add(pos + 48).cast(), d);
        }
    }
}

#[cfg(not(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse2")))]
pub(crate) fn shuffle_in(_input: &mut [u8]) {}

#[cfg(not(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse2")))]
pub(crate) fn shuffle_out(_input: &mut [u8]) {}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) fn scrypt_block_mix(input: &[u8], output: &mut [u8]) {
    scalar::scrypt_block_mix(input, output);
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) fn scrypt_block_mix_xor(x: &[u8], y: &[u8], output: &mut [u8]) {
    scalar::scrypt_block_mix_xor(x, y, output);
}

#[cfg(all(
    not(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse2")),
    not(target_arch = "aarch64")
))]
pub(crate) fn scrypt_block_mix(input: &[u8], output: &mut [u8]) {
    salsa_crate::scrypt_block_mix(input, output);
}

#[cfg(any(test, target_arch = "aarch64"))]
mod scalar {
    #[inline(always)]
    fn load_u32x16(bytes: &[u8]) -> [u32; 16] {
        let mut words = [0u32; 16];
        for (chunk, word) in bytes.as_chunks::<4>().0.iter().zip(words.iter_mut()) {
            *word = u32::from_le_bytes(*chunk);
        }
        words
    }

    #[inline(always)]
    fn store_u32x16(words: &[u32; 16], bytes: &mut [u8]) {
        for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words.iter()) {
            *chunk = word.to_le_bytes();
        }
    }

    #[inline(always)]
    fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        state[b] ^= state[a].wrapping_add(state[d]).rotate_left(7);
        state[c] ^= state[b].wrapping_add(state[a]).rotate_left(9);
        state[d] ^= state[c].wrapping_add(state[b]).rotate_left(13);
        state[a] ^= state[d].wrapping_add(state[c]).rotate_left(18);
    }

    #[inline(always)]
    fn salsa20_8(state: &mut [u32; 16]) {
        let original = *state;

        for _ in 0..4 {
            quarter_round(state, 0, 4, 8, 12);
            quarter_round(state, 5, 9, 13, 1);
            quarter_round(state, 10, 14, 2, 6);
            quarter_round(state, 15, 3, 7, 11);

            quarter_round(state, 0, 1, 2, 3);
            quarter_round(state, 5, 6, 7, 4);
            quarter_round(state, 10, 11, 8, 9);
            quarter_round(state, 15, 12, 13, 14);
        }

        for (word, original) in state.iter_mut().zip(original.iter()) {
            *word = word.wrapping_add(*original);
        }
    }

    #[inline(always)]
    fn mix_chunks(
        mut x: [u32; 16], input_len: usize, output: &mut [u8], mut xor_chunk: impl FnMut(usize, &mut [u32; 16]),
    ) {
        let chunks = input_len / 64;
        for i in 0..chunks {
            xor_chunk(i, &mut x);
            salsa20_8(&mut x);

            let pos = if i % 2 == 0 {
                (i / 2) * 64
            } else {
                (i / 2) * 64 + input_len / 2
            };
            store_u32x16(&x, &mut output[pos..pos + 64]);
        }
    }

    #[inline(always)]
    pub(super) fn scrypt_block_mix(input: &[u8], output: &mut [u8]) {
        debug_assert_eq!(input.len() % 128, 0, "input must be a multiple of 128");
        debug_assert_eq!(output.len(), input.len(), "output must be same length as input");

        let x = load_u32x16(&input[input.len() - 64..]);
        mix_chunks(x, input.len(), output, |i, state| {
            let chunk = load_u32x16(&input[i * 64..i * 64 + 64]);
            for (word, chunk_word) in state.iter_mut().zip(chunk.iter()) {
                *word ^= *chunk_word;
            }
        });
    }

    #[inline(always)]
    pub(super) fn scrypt_block_mix_xor(x_in: &[u8], y: &[u8], output: &mut [u8]) {
        debug_assert_eq!(x_in.len() % 128, 0, "input must be a multiple of 128");
        debug_assert_eq!(y.len(), x_in.len(), "xor input must be same length");
        debug_assert_eq!(output.len(), x_in.len(), "output must be same length as input");

        let mut x = load_u32x16(&x_in[x_in.len() - 64..]);
        let y_last = load_u32x16(&y[y.len() - 64..]);
        for (word, y_word) in x.iter_mut().zip(y_last.iter()) {
            *word ^= *y_word;
        }

        mix_chunks(x, x_in.len(), output, |i, state| {
            let x_chunk = load_u32x16(&x_in[i * 64..i * 64 + 64]);
            let y_chunk = load_u32x16(&y[i * 64..i * 64 + 64]);
            for ((word, x_word), y_word) in state.iter_mut().zip(x_chunk.iter()).zip(y_chunk.iter()) {
                *word ^= *x_word ^ *y_word;
            }
        });
    }
}

#[cfg(any(
    test,
    all(
        not(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse2")),
        not(target_arch = "aarch64")
    )
))]
mod salsa_crate {
    use salsa20::{
        cipher::{typenum::U4, StreamCipherCore},
        SalsaCore,
    };

    type Salsa20_8 = SalsaCore<U4>;

    pub(super) fn scrypt_block_mix(input: &[u8], output: &mut [u8]) {
        debug_assert_eq!(input.len() % 128, 0, "input must be a multiple of 128");
        debug_assert_eq!(output.len(), input.len(), "output must be same length as input");

        let mut x = [0u8; 64];
        x.copy_from_slice(&input[input.len() - 64..]);

        let mut t = [0u8; 64];

        for (i, chunk) in input.chunks(64).enumerate() {
            xor(&x, chunk, &mut t);

            let mut t2 = [0u32; 16];
            for (c, b) in t.as_chunks::<4>().0.iter().zip(t2.iter_mut()) {
                *b = u32::from_le_bytes(*c);
            }

            Salsa20_8::from_raw_state(t2).write_keystream_block((&mut x).into());

            let pos = if i % 2 == 0 {
                (i / 2) * 64
            } else {
                (i / 2) * 64 + input.len() / 2
            };

            output[pos..pos + 64].copy_from_slice(&x);
        }
    }

    fn xor(x: &[u8], y: &[u8], output: &mut [u8]) {
        for ((out, &x_i), &y_i) in output.iter_mut().zip(x.iter()).zip(y.iter()) {
            *out = x_i ^ y_i;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_block_mix_matches_salsa_crate() {
        let mut input: [u8; 128] = core::array::from_fn(|i| u8::try_from(i).unwrap());

        for _round in 0..10 {
            let mut expected = [0u8; 128];
            let mut output = [0u8; 128];
            salsa_crate::scrypt_block_mix(&input, &mut expected);
            scalar::scrypt_block_mix(&input, &mut output);
            assert_eq!(output, expected);

            input
                .iter_mut()
                .zip(output.iter())
                .for_each(|(a, b)| *a = a.wrapping_add(*b));
        }
    }

    #[test]
    fn block_mix_xor_matches_xor_then_mix() {
        let x: [u8; 128] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let y: [u8; 128] = core::array::from_fn(|i| u8::try_from(255 - i).unwrap());
        let mut t = [0u8; 128];
        for i in 0..128 {
            t[i] = x[i] ^ y[i];
        }

        let mut expected = [0u8; 128];
        let mut output = [0u8; 128];
        scalar::scrypt_block_mix(&t, &mut expected);
        scalar::scrypt_block_mix_xor(&x, &y, &mut output);
        assert_eq!(output, expected);
    }
}
