//! Reference R1CS realization of the synthesized permutation.

use ark_ff::PrimeField;
use ark_r1cs_std::{fields::fp::FpVar, prelude::FieldVar};
use ark_relations::utils::error::SynthesisError;

use super::{FieldPermutation, LinearSchedule};

/// R1CS adapter tied to an already validated native permutation.
pub struct R1csPermutation<'a, F: PrimeField> {
    native: &'a FieldPermutation<F>,
}

impl<'a, F: PrimeField> R1csPermutation<'a, F> {
    pub fn new(native: &'a FieldPermutation<F>) -> Self {
        Self { native }
    }

    /// Applies the exact native round schedule to R1CS variables.
    pub fn permute(&self, state: &mut [FpVar<F>]) -> Result<(), SynthesisError> {
        if state.len() != self.native.candidate.state_width {
            return Err(SynthesisError::Unsatisfiable);
        }
        let total_rounds = self.native.candidate.full_rounds + self.native.candidate.partial_rounds;
        for round in 0..total_rounds {
            for (lane, word) in state.iter_mut().enumerate() {
                *word += self.native.round_constant(round, lane);
            }
            let active = if self.native.is_full_round(round) {
                state.len()
            } else {
                self.native.candidate.partial_sboxes
            };
            for word in &mut state[..active] {
                *word = power(word, self.native.candidate.sbox_exponent)?;
            }
            self.apply_linear(state, round);
        }
        Ok(())
    }

    fn apply_linear(&self, state: &mut [FpVar<F>], round: usize) {
        if self.native.is_full_round(round)
            || self.native.candidate.linear_schedule == LinearSchedule::DenseEveryRound
        {
            let input = state.to_vec();
            for (row, output) in state.iter_mut().enumerate() {
                *output = self.native.dense[row].iter().zip(&input).fold(
                    FpVar::Constant(F::from(0u64)),
                    |sum, (&coefficient, word)| sum + word * coefficient,
                );
            }
        } else {
            let sum = state
                .iter()
                .fold(FpVar::Constant(F::from(0u64)), |sum, word| sum + word);
            for word in state {
                *word += &sum;
            }
        }
    }
}

fn power<F: PrimeField>(base: &FpVar<F>, exponent: u64) -> Result<FpVar<F>, SynthesisError> {
    match exponent {
        3 => {
            let square = base.square()?;
            Ok(square * base)
        }
        5 => {
            let square = base.square()?;
            let fourth = square.square()?;
            Ok(fourth * base)
        }
        7 => {
            let square = base.square()?;
            let fourth = square.square()?;
            Ok(fourth * square * base)
        }
        _ => {
            let mut result = FpVar::Constant(F::from(1u64));
            let mut power = base.clone();
            let mut bits = exponent;
            while bits != 0 {
                if bits & 1 != 0 {
                    result *= &power;
                }
                bits >>= 1;
                if bits != 0 {
                    power = power.square()?;
                }
            }
            Ok(result)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zk::{synthesize, BackendCostModel, CompressionMode, DesignSpace};
    use ark_bn254::Fr;
    use ark_r1cs_std::{alloc::AllocVar, GR1CSVar};
    use ark_relations::gr1cs::ConstraintSystem;

    #[test]
    fn r1cs_witness_matches_native_and_count_model() {
        let space = DesignSpace {
            state_widths: vec![4],
            sbox_exponents: vec![5],
            full_rounds: vec![8],
            partial_rounds: vec![22],
            partial_sboxes: vec![1],
            compression_modes: vec![CompressionMode::FixedArity],
            merkle_arities: vec![2],
            ..DesignSpace::default()
        };
        let candidate =
            synthesize::<Fr>(&space, &BackendCostModel::r1cs_cpu()).pareto_frontier[0].clone();
        let permutation = FieldPermutation::<Fr>::new(candidate.clone()).unwrap();
        let input: Vec<_> = (0..candidate.state_width)
            .map(|index| Fr::from((index + 11) as u64))
            .collect();
        let mut expected = input.clone();
        permutation.permute(&mut expected).unwrap();

        let constraint_system = ConstraintSystem::<Fr>::new_ref();
        let mut variables: Vec<_> = input
            .iter()
            .map(|&value| FpVar::new_witness(constraint_system.clone(), || Ok(value)).unwrap())
            .collect();
        R1csPermutation::new(&permutation)
            .permute(&mut variables)
            .unwrap();

        assert!(constraint_system.is_satisfied().unwrap());
        let actual: Vec<_> = variables
            .iter()
            .map(|variable| variable.value().unwrap())
            .collect();
        assert_eq!(actual, expected);

        let sboxes = candidate.full_rounds * candidate.state_width
            + candidate.partial_rounds * candidate.partial_sboxes;
        assert_eq!(constraint_system.num_constraints(), sboxes * 3);
    }
}
