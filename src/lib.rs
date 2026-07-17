#![allow(non_snake_case)] // Preserve the published v1 crate import name.

//! BlueHash v2 is an **experimental** SIMD-oriented hash-function candidate.
//!
//! It uses a 1024-bit orthogonal Feistel-braid permutation inside a
//! domain-separated sponge. The construction has not received enough public
//! cryptanalysis for production cryptographic use. Prefer SHA-256, SHA-3, or
//! BLAKE3 when security, interoperability, or long-term compatibility matters.
//!
//! ```rust
//! use BlueHash::{BlueHashCore, Digest, DigestSize};
//!
//! let mut hasher = BlueHashCore::new(DigestSize::Bit256);
//! hasher.update(b"Hello, ");
//! hasher.update(b"world!");
//! let digest = hasher.finalize();
//! assert_eq!(digest.len(), 32);
//! ```

mod backend;
mod constants;
mod permutation;
mod utils;

#[cfg(feature = "analysis")]
pub mod analysis;

#[cfg(feature = "zk")]
pub mod zk;

pub use backend::Backend;

use constants::initial_word;
use permutation::{permute, State, DEFAULT_ROUNDS};
use std::fmt;
use utils::{read_u32_le, write_u32_le};

const RATE: usize = 64;
const STATE_WORDS: usize = 32;
const DOMAIN_IV: u32 = 0x3248_4c42; // `BLH2` in little-endian byte order.
const DOMAIN_ABSORB: u32 = 0x4153_4252;
const DOMAIN_FINAL: u32 = 0x4649_4e4c;

/// Requested output size.
///
/// `Bit128` provides at most 64-bit generic collision resistance and should be
/// used only for non-adversarial fingerprints. The wider variants do not imply
/// that this unaudited construction has achieved their ideal security bounds.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DigestSize {
    Bit128,
    Bit256,
    Bit512,
}

impl DigestSize {
    pub const fn round_count(self) -> usize {
        DEFAULT_ROUNDS
    }

    pub const fn digest_length(self) -> usize {
        match self {
            Self::Bit128 => 16,
            Self::Bit256 => 32,
            Self::Bit512 => 64,
        }
    }

    pub const fn state_size(self) -> usize {
        STATE_WORDS
    }

    const fn domain(self) -> u32 {
        match self {
            Self::Bit128 => 0x0000_0080,
            Self::Bit256 => 0x0000_0100,
            Self::Bit512 => 0x0000_0200,
        }
    }
}

/// Error returned when a forced SIMD backend is unavailable.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct BackendUnavailable(pub Backend);

impl fmt::Display for BackendUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the requested {} backend is unavailable", self.0)
    }
}

impl std::error::Error for BackendUnavailable {}

/// Incremental BlueHash v2 state.
#[derive(Clone)]
pub struct BlueHashCore {
    state: State,
    buffer: [u8; RATE],
    buffer_len: usize,
    total_len: u128,
    digest_size: DigestSize,
    backend: Backend,
}

impl fmt::Debug for BlueHashCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlueHashCore")
            .field("digest_size", &self.digest_size)
            .field("backend", &self.backend)
            .field("buffer_len", &self.buffer_len)
            .field("total_len", &self.total_len)
            .finish_non_exhaustive()
    }
}

impl BlueHashCore {
    /// Creates a hasher using runtime feature detection.
    pub fn new(digest_size: DigestSize) -> Self {
        Self::with_backend(digest_size, Backend::detect())
            .expect("the automatically detected backend must be available")
    }

    /// Creates a hasher pinned to a specific backend.
    ///
    /// This is mainly useful for reproducibility and benchmarking. All
    /// backends are required to produce identical bytes.
    pub fn with_backend(
        digest_size: DigestSize,
        backend: Backend,
    ) -> Result<Self, BackendUnavailable> {
        if !backend.is_available() {
            return Err(BackendUnavailable(backend));
        }

        let mut state: State =
            core::array::from_fn(|rail| core::array::from_fn(|lane| initial_word(rail * 8 + lane)));
        state[3][5] ^= DOMAIN_IV;
        state[3][6] ^= digest_size.domain();
        state[3][7] ^= (RATE as u32) << 16 | DEFAULT_ROUNDS as u32;
        permute(&mut state, backend);

        Ok(Self {
            state,
            buffer: [0; RATE],
            buffer_len: 0,
            total_len: 0,
            digest_size,
            backend,
        })
    }

    /// One-shot hashing convenience method.
    pub fn hash(digest_size: DigestSize, data: &[u8]) -> Vec<u8> {
        let mut hasher = Self::new(digest_size);
        hasher.update(data);
        hasher.finalize()
    }

    pub const fn backend(&self) -> Backend {
        self.backend
    }

    pub const fn digest_size(&self) -> DigestSize {
        self.digest_size
    }

    fn absorb_block(&mut self, block: &[u8; RATE]) {
        for word in 0..(RATE / 4) {
            let rail = word / 8;
            let lane = word % 8;
            self.state[rail][lane] ^= read_u32_le(&block[word * 4..word * 4 + 4]);
        }
        self.state[3][7] ^= DOMAIN_ABSORB;
        permute(&mut self.state, self.backend);
    }

    fn finalized_state(&self) -> State {
        let mut state = self.state;
        let mut block = self.buffer;

        // Sponge-compatible 10*1 padding. The explicit 128-bit byte length and
        // output-size domain make the encoding unambiguous across all APIs.
        block[self.buffer_len] ^= 0x01;
        block[RATE - 1] ^= 0x80;
        for word in 0..(RATE / 4) {
            let rail = word / 8;
            let lane = word % 8;
            state[rail][lane] ^= read_u32_le(&block[word * 4..word * 4 + 4]);
        }

        let length_words = [
            self.total_len as u32,
            (self.total_len >> 32) as u32,
            (self.total_len >> 64) as u32,
            (self.total_len >> 96) as u32,
        ];
        for (lane, word) in length_words.into_iter().enumerate() {
            state[2][lane] ^= word;
        }
        state[3][5] ^= DOMAIN_FINAL;
        state[3][6] ^= self.digest_size.domain();
        state[3][7] ^= DEFAULT_ROUNDS as u32;
        permute(&mut state, self.backend);
        state
    }

    fn extract(&self) -> Vec<u8> {
        let state = self.finalized_state();
        let mut result = vec![0u8; self.digest_size.digest_length()];
        for (word_index, output) in result.chunks_exact_mut(4).enumerate() {
            let rail = word_index / 8;
            let lane = word_index % 8;
            write_u32_le(state[rail][lane], output);
        }
        result
    }
}

/// Minimal digest interface retained from BlueHash v1.
pub trait Digest {
    fn update(&mut self, data: &[u8]);
    fn finalize(&mut self) -> Vec<u8>;
    fn reset(&mut self);
}

impl Digest for BlueHashCore {
    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);

        if self.buffer_len != 0 {
            let take = (RATE - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == RATE {
                let block = self.buffer;
                self.absorb_block(&block);
                self.buffer = [0; RATE];
                self.buffer_len = 0;
            } else {
                return;
            }
        }

        while data.len() >= RATE {
            let mut block = [0u8; RATE];
            block.copy_from_slice(&data[..RATE]);
            self.absorb_block(&block);
            data = &data[RATE..];
        }

        self.buffer[..data.len()].copy_from_slice(data);
        self.buffer_len = data.len();
    }

    fn finalize(&mut self) -> Vec<u8> {
        // Finalization works on a copy so repeated calls are deterministic and
        // callers can continue hashing from the pre-finalized state.
        self.extract()
    }

    fn reset(&mut self) {
        *self = Self::with_backend(self.digest_size, self.backend)
            .expect("an already selected backend remains available");
    }
}

impl fmt::Display for BlueHashCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlueHash-v2({:?}, {})", self.digest_size, self.backend)
    }
}

/// Compares equal-length byte strings without data-dependent early exit.
///
/// Length is public: unequal lengths return immediately.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |difference, (&left, &right)| {
        difference | (left ^ right)
    }) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn digest_with_chunks(data: &[u8], chunks: &[usize]) -> Vec<u8> {
        let mut hasher = BlueHashCore::with_backend(DigestSize::Bit256, Backend::Scalar).unwrap();
        let mut offset = 0;
        for &size in chunks {
            let end = (offset + size).min(data.len());
            hasher.update(&data[offset..end]);
            offset = end;
        }
        hasher.update(&data[offset..]);
        hasher.finalize()
    }

    #[test]
    fn streaming_is_chunk_independent_at_boundaries() {
        let data: Vec<u8> = (0..257).map(|value| value as u8).collect();
        let expected = digest_with_chunks(&data, &[data.len()]);
        for chunks in [
            vec![1; data.len()],
            vec![63, 1, 64, 65],
            vec![0, 7, 57, 128],
        ] {
            assert_eq!(expected, digest_with_chunks(&data, &chunks));
        }
    }

    #[test]
    fn finalize_is_repeatable_and_non_destructive() {
        let mut hasher = BlueHashCore::new(DigestSize::Bit256);
        hasher.update(b"prefix");
        let first = hasher.finalize();
        assert_eq!(first, hasher.finalize());
        hasher.update(b"suffix");
        assert_eq!(
            hasher.finalize(),
            BlueHashCore::hash(DigestSize::Bit256, b"prefixsuffix")
        );
    }

    #[test]
    fn output_sizes_are_domain_separated() {
        let short = BlueHashCore::hash(DigestSize::Bit128, b"same message");
        let medium = BlueHashCore::hash(DigestSize::Bit256, b"same message");
        let long = BlueHashCore::hash(DigestSize::Bit512, b"same message");
        assert_ne!(short, medium[..short.len()]);
        assert_ne!(medium, long[..medium.len()]);
    }

    #[test]
    fn all_available_backends_match_scalar() {
        let data: Vec<u8> = (0..193).map(|value| (value * 37) as u8).collect();
        let mut scalar = BlueHashCore::with_backend(DigestSize::Bit512, Backend::Scalar).unwrap();
        scalar.update(&data);
        let expected = scalar.finalize();

        for backend in [
            Backend::Sse2,
            Backend::Sse41,
            Backend::Avx,
            Backend::Avx2,
            Backend::Avx512,
            Backend::WasmSimd128,
        ] {
            if backend.is_available() {
                let mut hasher = BlueHashCore::with_backend(DigestSize::Bit512, backend).unwrap();
                hasher.update(&data[..17]);
                hasher.update(&data[17..]);
                assert_eq!(expected, hasher.finalize(), "backend {backend}");
            }
        }
    }

    #[test]
    fn reset_restores_initial_state_and_backend() {
        let mut hasher = BlueHashCore::new(DigestSize::Bit256);
        let backend = hasher.backend();
        hasher.update(b"discarded");
        hasher.reset();
        assert_eq!(backend, hasher.backend());
        assert_eq!(
            hasher.finalize(),
            BlueHashCore::hash(DigestSize::Bit256, b"")
        );
    }

    #[test]
    fn comparison_checks_content() {
        assert!(constant_time_eq(b"blue", b"blue"));
        assert!(!constant_time_eq(b"blue", b"blur"));
        assert!(!constant_time_eq(b"blue", b"bluehash"));
    }

    #[test]
    fn known_answer_vectors_are_stable() {
        assert_eq!(
            hex(&BlueHashCore::hash(DigestSize::Bit128, b"abc")),
            "f3ca8cc8940cf3bc9bc8d05c987d513c"
        );
        assert_eq!(
            hex(&BlueHashCore::hash(DigestSize::Bit256, b"abc")),
            "ff06e9df89c4d31cf5f088e055d172ff3fc7eb1e62556ba9a70b59e36ef92cd3"
        );
        assert_eq!(
            hex(&BlueHashCore::hash(DigestSize::Bit512, b"abc")),
            concat!(
                "4bdd6dda2a055d1b21cb1346f59f6eba949aaecba81f232c1e4ddb7642636eb8",
                "1044b0f538982c60f2e324c037769849bbecb65f9014053f69c82ba00e32753b"
            )
        );
    }
}
