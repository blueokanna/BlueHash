//! Runtime selection and implementations of the permutation's vector kernel.

use core::fmt;

pub(crate) type Rail = [u32; 8];
pub(crate) type MixPair = unsafe fn(&mut Rail, &mut Rail, &Rail, &Rail, &Rail, &Rail, bool);

/// Execution backend used by the BlueHash permutation.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Backend {
    Scalar,
    Sse2,
    Sse41,
    Avx,
    Avx2,
    Avx512,
    WasmSimd128,
}

impl Backend {
    /// Returns the fastest backend detected on the current process.
    pub fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx512f") {
                return Self::Avx512;
            }
            if std::is_x86_feature_detected!("avx2") {
                return Self::Avx2;
            }
            if std::is_x86_feature_detected!("avx") {
                return Self::Avx;
            }
            if std::is_x86_feature_detected!("sse4.1") {
                return Self::Sse41;
            }
            return Self::Sse2;
        }

        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        {
            return Self::WasmSimd128;
        }

        #[allow(unreachable_code)]
        Self::Scalar
    }

    /// Reports whether this backend can execute in the current process.
    pub fn is_available(self) -> bool {
        match self {
            Self::Scalar => true,
            #[cfg(target_arch = "x86_64")]
            Self::Sse2 => std::is_x86_feature_detected!("sse2"),
            #[cfg(not(target_arch = "x86_64"))]
            Self::Sse2 => false,
            #[cfg(target_arch = "x86_64")]
            Self::Sse41 => std::is_x86_feature_detected!("sse4.1"),
            #[cfg(not(target_arch = "x86_64"))]
            Self::Sse41 => false,
            #[cfg(target_arch = "x86_64")]
            Self::Avx => std::is_x86_feature_detected!("avx"),
            #[cfg(not(target_arch = "x86_64"))]
            Self::Avx => false,
            #[cfg(target_arch = "x86_64")]
            Self::Avx2 => std::is_x86_feature_detected!("avx2"),
            #[cfg(not(target_arch = "x86_64"))]
            Self::Avx2 => false,
            #[cfg(target_arch = "x86_64")]
            Self::Avx512 => std::is_x86_feature_detected!("avx512f"),
            #[cfg(not(target_arch = "x86_64"))]
            Self::Avx512 => false,
            Self::WasmSimd128 => cfg!(all(target_arch = "wasm32", target_feature = "simd128")),
        }
    }

    pub(crate) fn mix_pair(self) -> MixPair {
        match self {
            Self::Scalar => mix_pair_scalar,
            #[cfg(target_arch = "x86_64")]
            Self::Sse2 => x86::mix_pair_sse2,
            #[cfg(target_arch = "x86_64")]
            Self::Sse41 => x86::mix_pair_sse41,
            #[cfg(target_arch = "x86_64")]
            Self::Avx => x86::mix_pair_avx,
            #[cfg(target_arch = "x86_64")]
            Self::Avx2 => x86::mix_pair_avx2,
            #[cfg(target_arch = "x86_64")]
            Self::Avx512 => x86::mix_pair_avx512,
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            Self::WasmSimd128 => wasm::mix_pair_wasm,
            _ => mix_pair_scalar,
        }
    }
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[inline]
fn mix_word(x: u32, constant: u32, nonlinear_add: bool) -> u32 {
    let mut y = if nonlinear_add {
        x.wrapping_add(x.rotate_left(7))
    } else {
        x ^ x.rotate_left(7)
    };
    y ^= x.rotate_left(19);
    y = if nonlinear_add {
        y.wrapping_add(constant)
    } else {
        y ^ constant
    };
    y ^ y.rotate_left(11)
}

unsafe fn mix_pair_scalar(
    out0: &mut Rail,
    out1: &mut Rail,
    input0: &Rail,
    input1: &Rail,
    constants0: &Rail,
    constants1: &Rail,
    nonlinear_add: bool,
) {
    for lane in 0..8 {
        out0[lane] = mix_word(input0[lane], constants0[lane], nonlinear_add);
        out1[lane] = mix_word(input1[lane], constants1[lane], nonlinear_add);
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::{mix_pair_scalar, Rail};
    use core::arch::x86_64::*;

    #[inline]
    unsafe fn rotl128<const LEFT: i32, const RIGHT: i32>(x: __m128i) -> __m128i {
        _mm_or_si128(_mm_slli_epi32::<LEFT>(x), _mm_srli_epi32::<RIGHT>(x))
    }

    #[target_feature(enable = "sse2")]
    unsafe fn mix_sse2(out: *mut u32, input: *const u32, constants: *const u32) {
        let x = _mm_loadu_si128(input.cast());
        let rc = _mm_loadu_si128(constants.cast());
        let mut y = _mm_add_epi32(x, rotl128::<7, 25>(x));
        y = _mm_xor_si128(y, rotl128::<19, 13>(x));
        y = _mm_add_epi32(y, rc);
        y = _mm_xor_si128(y, rotl128::<11, 21>(y));
        _mm_storeu_si128(out.cast(), y);
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn mix_pair_sse2(
        out0: &mut Rail,
        out1: &mut Rail,
        input0: &Rail,
        input1: &Rail,
        constants0: &Rail,
        constants1: &Rail,
        nonlinear_add: bool,
    ) {
        if !nonlinear_add {
            return mix_pair_scalar(out0, out1, input0, input1, constants0, constants1, false);
        }
        for offset in [0, 4] {
            mix_sse2(
                out0.as_mut_ptr().add(offset),
                input0.as_ptr().add(offset),
                constants0.as_ptr().add(offset),
            );
            mix_sse2(
                out1.as_mut_ptr().add(offset),
                input1.as_ptr().add(offset),
                constants1.as_ptr().add(offset),
            );
        }
    }

    #[target_feature(enable = "sse4.1")]
    pub(super) unsafe fn mix_pair_sse41(
        out0: &mut Rail,
        out1: &mut Rail,
        input0: &Rail,
        input1: &Rail,
        constants0: &Rail,
        constants1: &Rail,
        nonlinear_add: bool,
    ) {
        mix_pair_sse2(
            out0,
            out1,
            input0,
            input1,
            constants0,
            constants1,
            nonlinear_add,
        );
    }

    // AVX has no 256-bit integer addition. This backend intentionally uses the
    // SSE2 integer kernel under an AVX target and clears the upper register state.
    #[target_feature(enable = "avx")]
    pub(super) unsafe fn mix_pair_avx(
        out0: &mut Rail,
        out1: &mut Rail,
        input0: &Rail,
        input1: &Rail,
        constants0: &Rail,
        constants1: &Rail,
        nonlinear_add: bool,
    ) {
        mix_pair_sse2(
            out0,
            out1,
            input0,
            input1,
            constants0,
            constants1,
            nonlinear_add,
        );
        _mm256_zeroupper();
    }

    #[inline]
    unsafe fn rotl256<const LEFT: i32, const RIGHT: i32>(x: __m256i) -> __m256i {
        _mm256_or_si256(_mm256_slli_epi32::<LEFT>(x), _mm256_srli_epi32::<RIGHT>(x))
    }

    #[target_feature(enable = "avx2")]
    unsafe fn mix_avx2(out: *mut u32, input: *const u32, constants: *const u32) {
        let x = _mm256_loadu_si256(input.cast());
        let rc = _mm256_loadu_si256(constants.cast());
        let mut y = _mm256_add_epi32(x, rotl256::<7, 25>(x));
        y = _mm256_xor_si256(y, rotl256::<19, 13>(x));
        y = _mm256_add_epi32(y, rc);
        y = _mm256_xor_si256(y, rotl256::<11, 21>(y));
        _mm256_storeu_si256(out.cast(), y);
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn mix_pair_avx2(
        out0: &mut Rail,
        out1: &mut Rail,
        input0: &Rail,
        input1: &Rail,
        constants0: &Rail,
        constants1: &Rail,
        nonlinear_add: bool,
    ) {
        if !nonlinear_add {
            return mix_pair_scalar(out0, out1, input0, input1, constants0, constants1, false);
        }
        mix_avx2(out0.as_mut_ptr(), input0.as_ptr(), constants0.as_ptr());
        mix_avx2(out1.as_mut_ptr(), input1.as_ptr(), constants1.as_ptr());
    }

    #[inline]
    unsafe fn rotl512<const LEFT: u32, const RIGHT: u32>(x: __m512i) -> __m512i {
        _mm512_or_si512(_mm512_slli_epi32::<LEFT>(x), _mm512_srli_epi32::<RIGHT>(x))
    }

    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn mix_pair_avx512(
        out0: &mut Rail,
        out1: &mut Rail,
        input0: &Rail,
        input1: &Rail,
        constants0: &Rail,
        constants1: &Rail,
        nonlinear_add: bool,
    ) {
        if !nonlinear_add {
            return mix_pair_scalar(out0, out1, input0, input1, constants0, constants1, false);
        }
        let mut input = [0u32; 16];
        let mut constants = [0u32; 16];
        input[..8].copy_from_slice(input0);
        input[8..].copy_from_slice(input1);
        constants[..8].copy_from_slice(constants0);
        constants[8..].copy_from_slice(constants1);

        let x = _mm512_loadu_si512(input.as_ptr().cast());
        let rc = _mm512_loadu_si512(constants.as_ptr().cast());
        let mut y = _mm512_add_epi32(x, rotl512::<7, 25>(x));
        y = _mm512_xor_si512(y, rotl512::<19, 13>(x));
        y = _mm512_add_epi32(y, rc);
        y = _mm512_xor_si512(y, rotl512::<11, 21>(y));

        let mut output = [0u32; 16];
        _mm512_storeu_si512(output.as_mut_ptr().cast(), y);
        out0.copy_from_slice(&output[..8]);
        out1.copy_from_slice(&output[8..]);
    }
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
mod wasm {
    use super::{mix_pair_scalar, Rail};
    use core::arch::wasm32::*;

    #[inline]
    fn rotl(x: v128, amount: u32) -> v128 {
        v128_or(u32x4_shl(x, amount), u32x4_shr(x, 32 - amount))
    }

    #[target_feature(enable = "simd128")]
    pub(super) unsafe fn mix_pair_wasm(
        out0: &mut Rail,
        out1: &mut Rail,
        input0: &Rail,
        input1: &Rail,
        constants0: &Rail,
        constants1: &Rail,
        nonlinear_add: bool,
    ) {
        if !nonlinear_add {
            return mix_pair_scalar(out0, out1, input0, input1, constants0, constants1, false);
        }
        for (out, input, constants) in [(out0, input0, constants0), (out1, input1, constants1)] {
            for offset in [0, 4] {
                let x = v128_load(input.as_ptr().add(offset).cast());
                let rc = v128_load(constants.as_ptr().add(offset).cast());
                let mut y = u32x4_add(x, rotl(x, 7));
                y = v128_xor(y, rotl(x, 19));
                y = u32x4_add(y, rc);
                y = v128_xor(y, rotl(y, 11));
                v128_store(out.as_mut_ptr().add(offset).cast(), y);
            }
        }
    }
}
