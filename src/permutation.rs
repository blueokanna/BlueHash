//! The 1024-bit orthogonal Feistel-braid permutation.

use crate::backend::{Backend, Rail};
use crate::constants::ROUND_CONSTANTS;

pub(crate) type State = [Rail; 4];
pub(crate) const DEFAULT_ROUNDS: usize = 24;

const CROSS_D: [usize; 8] = [0, 3, 6, 1, 4, 7, 2, 5];
const CROSS_B: [usize; 8] = [7, 2, 5, 0, 3, 6, 1, 4];
const LANE_PERMUTATIONS: [[usize; 8]; 4] = [
    [1, 2, 3, 4, 5, 6, 7, 0],
    [3, 4, 5, 6, 7, 0, 1, 2],
    [0, 3, 6, 1, 4, 7, 2, 5],
    [2, 7, 4, 1, 6, 3, 0, 5],
];

#[derive(Debug, Copy, Clone)]
pub(crate) struct PermutationConfig {
    pub rounds: usize,
    pub lane_permutation: bool,
    pub cross_braid: bool,
    pub nonlinear_add: bool,
}

impl Default for PermutationConfig {
    fn default() -> Self {
        Self {
            rounds: DEFAULT_ROUNDS,
            lane_permutation: true,
            cross_braid: true,
            nonlinear_add: true,
        }
    }
}

#[inline]
fn permute_rail(input: &Rail, permutation: &[usize; 8]) -> Rail {
    core::array::from_fn(|lane| input[permutation[lane]])
}

#[inline]
fn xor_assign(target: &mut Rail, value: &Rail) {
    for lane in 0..8 {
        target[lane] ^= value[lane];
    }
}

pub(crate) fn permute(state: &mut State, backend: Backend) {
    permute_configured(state, backend, PermutationConfig::default());
}

pub(crate) fn permute_configured(state: &mut State, backend: Backend, config: PermutationConfig) {
    debug_assert!(backend.is_available());
    let mix_pair = backend.mix_pair();

    for round in 0..config.rounds {
        let constants = &ROUND_CONSTANTS[round % ROUND_CONSTANTS.len()];
        let mut mixed0 = [0u32; 8];
        let mut mixed1 = [0u32; 8];

        // First orthogonal step: the even rails drive the odd rails.
        unsafe {
            mix_pair(
                &mut mixed0,
                &mut mixed1,
                &state[0],
                &state[2],
                &constants[0],
                &constants[1],
                config.nonlinear_add,
            );
        }
        xor_assign(&mut state[1], &mixed0);
        xor_assign(&mut state[3], &mixed1);

        // Second step runs in the other direction. Cross-braiding D->A and
        // B->C joins what would otherwise be two independent Feistel networks.
        let source0 = if config.cross_braid {
            permute_rail(&state[3], &CROSS_D)
        } else {
            state[1]
        };
        let source1 = if config.cross_braid {
            permute_rail(&state[1], &CROSS_B)
        } else {
            state[3]
        };
        unsafe {
            mix_pair(
                &mut mixed0,
                &mut mixed1,
                &source0,
                &source1,
                &constants[2],
                &constants[3],
                config.nonlinear_add,
            );
        }
        xor_assign(&mut state[0], &mixed0);
        xor_assign(&mut state[2], &mixed1);

        if config.lane_permutation {
            for rail in 0..4 {
                state[rail] = permute_rail(&state[rail], &LANE_PERMUTATIONS[rail]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_output_word_depends_on_every_input_word() {
        let mut dependencies = [[0u32; 8]; 4];
        for (rail, words) in dependencies.iter_mut().enumerate() {
            for (lane, dependency) in words.iter_mut().enumerate() {
                *dependency = 1 << (rail * 8 + lane);
            }
        }

        for _ in 0..8 {
            let even0 = dependencies[0];
            let even1 = dependencies[2];
            for lane in 0..8 {
                dependencies[1][lane] |= even0[lane];
                dependencies[3][lane] |= even1[lane];
            }
            let d = permute_rail(&dependencies[3], &CROSS_D);
            let b = permute_rail(&dependencies[1], &CROSS_B);
            for lane in 0..8 {
                dependencies[0][lane] |= d[lane];
                dependencies[2][lane] |= b[lane];
            }
            for rail in 0..4 {
                dependencies[rail] = permute_rail(&dependencies[rail], &LANE_PERMUTATIONS[rail]);
            }
        }

        assert!(dependencies.iter().flatten().all(|&mask| mask == u32::MAX));
    }
}
