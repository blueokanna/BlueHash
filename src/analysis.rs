//! Reproducible statistical and ablation experiments.
//!
//! These measurements can reject obviously weak configurations. They cannot
//! establish collision or preimage resistance and are not cryptanalysis.

use crate::constants::initial_word;
use crate::permutation::{permute_configured, PermutationConfig, State};
use crate::utils::{read_u32_le, write_u32_le};
use crate::{Backend, DigestSize, DOMAIN_ABSORB, DOMAIN_FINAL, DOMAIN_IV, RATE};

/// A single controlled change to the v2 permutation.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Variant {
    Rounds4,
    Rounds8,
    Rounds12,
    Rounds16,
    Rounds24,
    NoLanePermutation,
    NoCrossBraid,
    LinearizedMix,
}

impl Variant {
    pub const ALL: [Self; 8] = [
        Self::Rounds4,
        Self::Rounds8,
        Self::Rounds12,
        Self::Rounds16,
        Self::Rounds24,
        Self::NoLanePermutation,
        Self::NoCrossBraid,
        Self::LinearizedMix,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Rounds4 => "rounds=4",
            Self::Rounds8 => "rounds=8",
            Self::Rounds12 => "rounds=12",
            Self::Rounds16 => "rounds=16",
            Self::Rounds24 => "rounds=24 (baseline)",
            Self::NoLanePermutation => "no lane permutation",
            Self::NoCrossBraid => "no cross braid",
            Self::LinearizedMix => "XOR-only mix",
        }
    }

    fn config(self) -> PermutationConfig {
        let mut config = PermutationConfig::default();
        match self {
            Self::Rounds4 => config.rounds = 4,
            Self::Rounds8 => config.rounds = 8,
            Self::Rounds12 => config.rounds = 12,
            Self::Rounds16 => config.rounds = 16,
            Self::Rounds24 => config.rounds = 24,
            Self::NoLanePermutation => config.lane_permutation = false,
            Self::NoCrossBraid => config.cross_braid = false,
            Self::LinearizedMix => config.nonlinear_add = false,
        }
        config
    }
}

/// Strict-avalanche measurements for one configuration.
#[derive(Debug, Clone)]
pub struct AvalancheReport {
    pub variant: Variant,
    pub samples: usize,
    /// Fraction of output bits changed after one input-bit flip. Ideal: 0.5.
    pub mean_changed_fraction: f64,
    /// Largest absolute per-output-bit deviation from 0.5. Lower is better.
    pub maximum_bit_bias: f64,
    /// Root-mean-square per-output-bit deviation from 0.5. Lower is better.
    pub rms_bit_bias: f64,
}

/// Runs a deterministic one-bit-flip experiment over 256-bit digests.
pub fn avalanche(
    variant: Variant,
    samples: usize,
    message_len: usize,
    seed: u64,
) -> AvalancheReport {
    assert!(samples > 0, "samples must be non-zero");
    assert!(message_len > 0, "message length must be non-zero");
    let mut generator = seed;
    let mut changed_per_output_bit = [0usize; 256];
    let mut changed_total = 0usize;

    for sample in 0..samples {
        let mut message = vec![0u8; message_len];
        for byte in &mut message {
            generator = splitmix64(generator);
            *byte = generator as u8;
        }
        let original = configured_hash(&message, variant.config());
        let input_bit = sample % (message_len * 8);
        message[input_bit / 8] ^= 1 << (input_bit % 8);
        let modified = configured_hash(&message, variant.config());

        for output_bit in 0..256 {
            let changed =
                ((original[output_bit / 8] ^ modified[output_bit / 8]) >> (output_bit % 8)) & 1;
            changed_total += changed as usize;
            changed_per_output_bit[output_bit] += changed as usize;
        }
    }

    let mut maximum_bit_bias = 0.0f64;
    let mut squared_bias = 0.0;
    for count in changed_per_output_bit {
        let bias = (count as f64 / samples as f64 - 0.5).abs();
        maximum_bit_bias = maximum_bit_bias.max(bias);
        squared_bias += bias * bias;
    }

    AvalancheReport {
        variant,
        samples,
        mean_changed_fraction: changed_total as f64 / (samples * 256) as f64,
        maximum_bit_bias,
        rms_bit_bias: (squared_bias / 256.0).sqrt(),
    }
}

fn configured_hash(message: &[u8], config: PermutationConfig) -> [u8; 32] {
    let backend = Backend::Scalar;
    let digest_size = DigestSize::Bit256;
    let mut state: State =
        core::array::from_fn(|rail| core::array::from_fn(|lane| initial_word(rail * 8 + lane)));
    state[3][5] ^= DOMAIN_IV;
    state[3][6] ^= digest_size.domain();
    state[3][7] ^= (RATE as u32) << 16 | config.rounds as u32;
    permute_configured(&mut state, backend, config);

    let mut blocks = message.chunks_exact(RATE);
    for bytes in &mut blocks {
        absorb_bytes(&mut state, bytes);
        state[3][7] ^= DOMAIN_ABSORB;
        permute_configured(&mut state, backend, config);
    }

    let remainder = blocks.remainder();
    let mut final_block = [0u8; RATE];
    final_block[..remainder.len()].copy_from_slice(remainder);
    final_block[remainder.len()] ^= 0x01;
    final_block[RATE - 1] ^= 0x80;
    absorb_bytes(&mut state, &final_block);

    let total_len = message.len() as u128;
    for (lane, word) in state[2][..4].iter_mut().enumerate() {
        *word ^= (total_len >> (lane * 32)) as u32;
    }
    state[3][5] ^= DOMAIN_FINAL;
    state[3][6] ^= digest_size.domain();
    state[3][7] ^= config.rounds as u32;
    permute_configured(&mut state, backend, config);

    let mut output = [0u8; 32];
    for word in 0..8 {
        write_u32_le(state[0][word], &mut output[word * 4..word * 4 + 4]);
    }
    output
}

fn absorb_bytes(state: &mut State, bytes: &[u8]) {
    debug_assert_eq!(bytes.len(), RATE);
    for word in 0..(RATE / 4) {
        state[word / 8][word % 8] ^= read_u32_le(&bytes[word * 4..word * 4 + 4]);
    }
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BlueHashCore;

    #[test]
    fn baseline_experiment_uses_production_permutation() {
        let message = b"analysis and production must agree";
        assert_eq!(
            configured_hash(message, Variant::Rounds24.config()).as_slice(),
            BlueHashCore::hash(DigestSize::Bit256, message)
        );
        assert_eq!(crate::permutation::DEFAULT_ROUNDS, 24);
    }
}
