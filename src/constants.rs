//! Transparent constants for the BlueHash v2 research permutation.

/// ASCII `BLUEHASH`, used as the public seed for all generated constants.
const NOTHING_UP_MY_SLEEVE: u64 = 0x424c_5545_4841_5348;

const fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// Generates a public symmetry-breaking constant.
///
/// SplitMix64 is only an auditable constant generator here. It is not used as
/// a cryptographic primitive and its statistical properties are not a security
/// assumption of the construction.
pub(crate) const fn round_constant(round: usize, branch: usize, lane: usize) -> u32 {
    let index = (round as u64)
        .wrapping_mul(32)
        .wrapping_add((branch as u64).wrapping_mul(8))
        .wrapping_add(lane as u64);
    splitmix64(NOTHING_UP_MY_SLEEVE ^ index.wrapping_mul(0xd1b5_4a32_d192_ed03)) as u32
}

const fn all_round_constants() -> [[[u32; 8]; 4]; 24] {
    let mut constants = [[[0u32; 8]; 4]; 24];
    let mut round = 0;
    while round < 24 {
        let mut branch = 0;
        while branch < 4 {
            let mut lane = 0;
            while lane < 8 {
                constants[round][branch][lane] = round_constant(round, branch, lane);
                lane += 1;
            }
            branch += 1;
        }
        round += 1;
    }
    constants
}

pub(crate) const ROUND_CONSTANTS: [[[u32; 8]; 4]; 24] = all_round_constants();

pub(crate) const fn initial_word(index: usize) -> u32 {
    splitmix64(NOTHING_UP_MY_SLEEVE ^ (index as u64).wrapping_mul(0xa076_1d64_78bd_642f)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_are_stable_and_separated() {
        assert_eq!(round_constant(0, 0, 0), 0x5fb2_9f13);
        assert_ne!(round_constant(0, 0, 0), round_constant(0, 0, 1));
        assert_ne!(round_constant(0, 0, 0), round_constant(1, 0, 0));
    }
}
