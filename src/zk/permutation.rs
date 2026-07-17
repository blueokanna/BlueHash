//! Executable field permutation and domain-separated field sponge.

use ark_ff::{Field, PrimeField};
use core::fmt;

use super::synth::{sbox_is_permutation, CompressionMode, DesignCandidate, LinearSchedule};

const CONSTANT_SEED: u64 = 0x424c_5545_5a4b_4848; // `BLUEZKHH`

/// Invalid algebraic parameters or state shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParameterError {
    InvalidWidth,
    InvalidRateCapacity,
    InvalidRoundSchedule,
    NonBijectiveSbox,
    SingularDenseLayer,
    SingularRankOneLayer,
    StateLength { expected: usize, actual: usize },
    MessageTooLong,
    FixedArityMismatch,
}

impl fmt::Display for ParameterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWidth => write!(f, "state width must be at least three"),
            Self::InvalidRateCapacity => write!(f, "rate and capacity do not partition the state"),
            Self::InvalidRoundSchedule => write!(f, "invalid full/partial round schedule"),
            Self::NonBijectiveSbox => write!(f, "S-box exponent is not coprime to p-1"),
            Self::SingularDenseLayer => write!(f, "dense Cauchy layer is singular"),
            Self::SingularRankOneLayer => write!(f, "I+J is singular in this field and width"),
            Self::StateLength { expected, actual } => {
                write!(f, "state has {actual} elements; expected {expected}")
            }
            Self::MessageTooLong => write!(f, "field-element message length exceeds u64::MAX"),
            Self::FixedArityMismatch => write!(f, "input count does not match fixed Merkle arity"),
        }
    }
}

impl std::error::Error for ParameterError {}

/// Instantiated permutation with checked forward and inverse layers.
#[derive(Debug, Clone)]
pub struct FieldPermutation<F: PrimeField> {
    pub(super) candidate: DesignCandidate,
    pub(super) dense: Vec<Vec<F>>,
    dense_inverse: Vec<Vec<F>>,
    inverse_sbox_exponent: Vec<u64>,
}

impl<F: PrimeField> FieldPermutation<F> {
    pub fn new(candidate: DesignCandidate) -> Result<Self, ParameterError> {
        validate_shape(&candidate)?;
        if !sbox_is_permutation::<F>(candidate.sbox_exponent) {
            return Err(ParameterError::NonBijectiveSbox);
        }
        let dense = cauchy_matrix::<F>(candidate.state_width)?;
        let dense_inverse = invert_matrix(&dense).ok_or(ParameterError::SingularDenseLayer)?;
        if candidate.linear_schedule == LinearSchedule::DenseFullRankOnePartial
            && F::from((candidate.state_width + 1) as u64).is_zero()
        {
            return Err(ParameterError::SingularRankOneLayer);
        }
        let inverse_sbox_exponent = inverse_exponent::<F>(candidate.sbox_exponent)
            .ok_or(ParameterError::NonBijectiveSbox)?;
        Ok(Self {
            candidate,
            dense,
            dense_inverse,
            inverse_sbox_exponent,
        })
    }

    pub fn candidate(&self) -> &DesignCandidate {
        &self.candidate
    }

    pub fn permute(&self, state: &mut [F]) -> Result<(), ParameterError> {
        self.check_state(state)?;
        let total_rounds = self.candidate.full_rounds + self.candidate.partial_rounds;
        self.permute_prefix_unchecked(state, total_rounds);
        Ok(())
    }

    /// Executes a reduced-round prefix for bounded cryptanalysis tooling.
    pub(super) fn permute_prefix(
        &self,
        state: &mut [F],
        rounds: usize,
    ) -> Result<(), ParameterError> {
        self.check_state(state)?;
        let total_rounds = self.candidate.full_rounds + self.candidate.partial_rounds;
        if rounds > total_rounds {
            return Err(ParameterError::InvalidRoundSchedule);
        }
        self.permute_prefix_unchecked(state, rounds);
        Ok(())
    }

    fn permute_prefix_unchecked(&self, state: &mut [F], rounds: usize) {
        for round in 0..rounds {
            self.add_round_constants(state, round);
            self.apply_sbox_layer(state, round, self.candidate.sbox_exponent);
            self.apply_linear_layer(state, round, false);
        }
    }

    /// Exact inverse of [`Self::permute`], used to validate the implementation
    /// and permit formal consumers to check the claimed permutation property.
    pub fn inverse_permute(&self, state: &mut [F]) -> Result<(), ParameterError> {
        self.check_state(state)?;
        let total_rounds = self.candidate.full_rounds + self.candidate.partial_rounds;
        for round in (0..total_rounds).rev() {
            self.apply_linear_layer(state, round, true);
            self.apply_sbox_layer_with_limbs(state, round, &self.inverse_sbox_exponent);
            self.subtract_round_constants(state, round);
        }
        Ok(())
    }

    /// Domain-separated hash of field elements.
    pub fn hash_elements(
        &self,
        elements: &[F],
        output_elements: usize,
        domain: u64,
    ) -> Result<Vec<F>, ParameterError> {
        let mut hasher = FieldHash::new(self.clone(), domain);
        hasher.update(elements)?;
        hasher.finalize(output_elements)
    }

    /// Hashes exactly one configured Merkle parent.
    pub fn compress_merkle(&self, children: &[F]) -> Result<Vec<F>, ParameterError> {
        if children.len() != self.candidate.merkle_arity {
            return Err(ParameterError::FixedArityMismatch);
        }
        let domain = 0x4d45_524b_4c45_0000u64 ^ self.candidate.merkle_arity as u64;
        match self.candidate.compression_mode {
            CompressionMode::Sponge => {
                self.hash_elements(children, self.candidate.digest_elements, domain)
            }
            CompressionMode::FixedArity => {
                if children.len() > self.candidate.rate {
                    return Err(ParameterError::FixedArityMismatch);
                }
                let mut state = vec![F::zero(); self.candidate.state_width];
                state[..children.len()].copy_from_slice(children);
                state[self.candidate.rate] += F::from(domain);
                state[self.candidate.state_width - 1] += F::from(children.len() as u64);
                self.permute(&mut state)?;
                Ok(state[..self.candidate.digest_elements].to_vec())
            }
        }
    }

    fn check_state(&self, state: &[F]) -> Result<(), ParameterError> {
        if state.len() != self.candidate.state_width {
            return Err(ParameterError::StateLength {
                expected: self.candidate.state_width,
                actual: state.len(),
            });
        }
        Ok(())
    }

    pub(super) fn is_full_round(&self, round: usize) -> bool {
        let half = self.candidate.full_rounds / 2;
        round < half || round >= half + self.candidate.partial_rounds
    }

    fn add_round_constants(&self, state: &mut [F], round: usize) {
        for (lane, word) in state.iter_mut().enumerate() {
            *word += self.round_constant(round, lane);
        }
    }

    fn subtract_round_constants(&self, state: &mut [F], round: usize) {
        for (lane, word) in state.iter_mut().enumerate() {
            *word -= self.round_constant(round, lane);
        }
    }

    pub(super) fn round_constant(&self, round: usize, lane: usize) -> F {
        let parameter_tag = self.candidate.permutation_tag();
        let index = (round as u64)
            .wrapping_mul(self.candidate.state_width as u64)
            .wrapping_add(lane as u64);
        F::from(splitmix64(CONSTANT_SEED ^ parameter_tag ^ index))
    }

    fn apply_sbox_layer(&self, state: &mut [F], round: usize, exponent: u64) {
        let active = if self.is_full_round(round) {
            state.len()
        } else {
            self.candidate.partial_sboxes
        };
        for word in &mut state[..active] {
            *word = word.pow([exponent]);
        }
    }

    fn apply_sbox_layer_with_limbs(&self, state: &mut [F], round: usize, exponent: &[u64]) {
        let active = if self.is_full_round(round) {
            state.len()
        } else {
            self.candidate.partial_sboxes
        };
        for word in &mut state[..active] {
            *word = word.pow(exponent);
        }
    }

    fn apply_linear_layer(&self, state: &mut [F], round: usize, inverse: bool) {
        if self.is_full_round(round)
            || self.candidate.linear_schedule == LinearSchedule::DenseEveryRound
        {
            let matrix = if inverse {
                &self.dense_inverse
            } else {
                &self.dense
            };
            let input = state.to_vec();
            for (row, output) in state.iter_mut().enumerate() {
                *output = matrix[row]
                    .iter()
                    .zip(&input)
                    .fold(F::zero(), |sum, (&coefficient, &word)| {
                        sum + coefficient * word
                    });
            }
        } else if inverse {
            let sum = state.iter().copied().sum::<F>();
            let inverse_width = F::from((state.len() + 1) as u64)
                .inverse()
                .expect("I+J invertibility was checked at construction");
            let original_sum = sum * inverse_width;
            for word in state {
                *word -= original_sum;
            }
        } else {
            let sum = state.iter().copied().sum::<F>();
            for word in state {
                *word += sum;
            }
        }
    }
}

/// Incremental field-element sponge. Finalization is non-destructive.
#[derive(Debug, Clone)]
pub struct FieldHash<F: PrimeField> {
    permutation: FieldPermutation<F>,
    state: Vec<F>,
    buffer: Vec<F>,
    total_len: u64,
}

impl<F: PrimeField> FieldHash<F> {
    pub fn new(permutation: FieldPermutation<F>, domain: u64) -> Self {
        let mut state = vec![F::zero(); permutation.candidate.state_width];
        let last = state.len() - 1;
        state[last] += F::from(domain);
        permutation
            .permute(&mut state)
            .expect("a validated permutation accepts its configured state width");
        Self {
            buffer: Vec::with_capacity(permutation.candidate.rate),
            permutation,
            state,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut elements: &[F]) -> Result<(), ParameterError> {
        let added = u64::try_from(elements.len()).map_err(|_| ParameterError::MessageTooLong)?;
        self.total_len = self
            .total_len
            .checked_add(added)
            .ok_or(ParameterError::MessageTooLong)?;
        let rate = self.permutation.candidate.rate;
        if !self.buffer.is_empty() {
            let take = (rate - self.buffer.len()).min(elements.len());
            self.buffer.extend_from_slice(&elements[..take]);
            elements = &elements[take..];
            if self.buffer.len() == rate {
                let block = core::mem::take(&mut self.buffer);
                self.absorb_block(&block)?;
                self.buffer = Vec::with_capacity(rate);
            } else {
                return Ok(());
            }
        }
        while elements.len() >= rate {
            self.absorb_block(&elements[..rate])?;
            elements = &elements[rate..];
        }
        self.buffer.extend_from_slice(elements);
        Ok(())
    }

    pub fn finalize(&self, output_elements: usize) -> Result<Vec<F>, ParameterError> {
        let mut state = self.state.clone();
        for (target, &word) in state.iter_mut().zip(&self.buffer) {
            *target += word;
        }
        state[self.buffer.len()] += F::from(1u64);
        state[self.permutation.candidate.rate] += F::from(self.total_len);
        let last = state.len() - 1;
        state[last] += F::from(0x4649_4e41_4c00_0000u64);
        self.permutation.permute(&mut state)?;

        let mut output = Vec::with_capacity(output_elements);
        while output.len() < output_elements {
            let take = (output_elements - output.len()).min(self.permutation.candidate.rate);
            output.extend_from_slice(&state[..take]);
            if output.len() < output_elements {
                self.permutation.permute(&mut state)?;
            }
        }
        Ok(output)
    }

    fn absorb_block(&mut self, block: &[F]) -> Result<(), ParameterError> {
        debug_assert_eq!(block.len(), self.permutation.candidate.rate);
        for (target, &word) in self.state.iter_mut().zip(block) {
            *target += word;
        }
        self.permutation.permute(&mut self.state)
    }
}

fn validate_shape(candidate: &DesignCandidate) -> Result<(), ParameterError> {
    if candidate.state_width < 3 {
        return Err(ParameterError::InvalidWidth);
    }
    if candidate.rate == 0
        || candidate.capacity == 0
        || candidate.rate + candidate.capacity != candidate.state_width
        || candidate.digest_elements == 0
        || candidate.digest_elements > candidate.rate
    {
        return Err(ParameterError::InvalidRateCapacity);
    }
    if candidate.full_rounds < 4
        || !candidate.full_rounds.is_multiple_of(2)
        || candidate.partial_sboxes == 0
        || candidate.partial_sboxes > candidate.state_width
    {
        return Err(ParameterError::InvalidRoundSchedule);
    }
    Ok(())
}

fn cauchy_matrix<F: PrimeField>(width: usize) -> Result<Vec<Vec<F>>, ParameterError> {
    let x: Vec<F> = (0..width)
        .map(|index| F::from((index + 1) as u64))
        .collect();
    let y: Vec<F> = (0..width)
        .map(|index| F::from((width + index + 1) as u64))
        .collect();
    let mut matrix = vec![vec![F::zero(); width]; width];
    for row in 0..width {
        for column in 0..width {
            matrix[row][column] = (x[row] + y[column])
                .inverse()
                .ok_or(ParameterError::SingularDenseLayer)?;
        }
    }
    Ok(matrix)
}

fn invert_matrix<F: Field>(matrix: &[Vec<F>]) -> Option<Vec<Vec<F>>> {
    let width = matrix.len();
    if width == 0 || matrix.iter().any(|row| row.len() != width) {
        return None;
    }
    let mut augmented = vec![vec![F::zero(); width * 2]; width];
    for row in 0..width {
        augmented[row][..width].copy_from_slice(&matrix[row]);
        augmented[row][width + row] = F::one();
    }
    for pivot in 0..width {
        let pivot_row = (pivot..width).find(|&row| !augmented[row][pivot].is_zero())?;
        augmented.swap(pivot, pivot_row);
        let inverse = augmented[pivot][pivot].inverse()?;
        for value in &mut augmented[pivot] {
            *value *= inverse;
        }
        let normalized = augmented[pivot].clone();
        for (row, values) in augmented.iter_mut().enumerate() {
            if row == pivot {
                continue;
            }
            let factor = values[pivot];
            for column in 0..width * 2 {
                values[column] -= factor * normalized[column];
            }
        }
    }
    Some(
        augmented
            .into_iter()
            .map(|row| row[width..].to_vec())
            .collect(),
    )
}

fn inverse_exponent<F: PrimeField>(alpha: u64) -> Option<Vec<u64>> {
    let mut modulus_minus_one = F::MODULUS.as_ref().to_vec();
    subtract_one(&mut modulus_minus_one);
    let remainder = limbs_mod_small(&modulus_minus_one, alpha);
    let k = (0..alpha).find(|&candidate| {
        (candidate as u128 * remainder as u128 + 1).is_multiple_of(alpha as u128)
    })?;
    let mut numerator = multiply_small(&modulus_minus_one, k);
    add_one(&mut numerator);
    let (quotient, division_remainder) = divide_small(&numerator, alpha);
    (division_remainder == 0).then_some(quotient)
}

fn subtract_one(limbs: &mut [u64]) {
    let mut borrow = 1u64;
    for limb in limbs {
        let (value, underflow) = limb.overflowing_sub(borrow);
        *limb = value;
        borrow = underflow as u64;
    }
}

fn add_one(limbs: &mut Vec<u64>) {
    let mut carry = 1u64;
    for limb in limbs.iter_mut() {
        let (value, overflow) = limb.overflowing_add(carry);
        *limb = value;
        carry = overflow as u64;
        if carry == 0 {
            return;
        }
    }
    if carry != 0 {
        limbs.push(carry);
    }
}

fn multiply_small(limbs: &[u64], multiplier: u64) -> Vec<u64> {
    let mut output = Vec::with_capacity(limbs.len() + 1);
    let mut carry = 0u128;
    for &limb in limbs {
        let value = limb as u128 * multiplier as u128 + carry;
        output.push(value as u64);
        carry = value >> 64;
    }
    if carry != 0 {
        output.push(carry as u64);
    }
    output
}

fn divide_small(limbs: &[u64], divisor: u64) -> (Vec<u64>, u64) {
    let mut output = vec![0u64; limbs.len()];
    let mut remainder = 0u128;
    for index in (0..limbs.len()).rev() {
        let value = (remainder << 64) | limbs[index] as u128;
        output[index] = (value / divisor as u128) as u64;
        remainder = value % divisor as u128;
    }
    while output.last() == Some(&0) && output.len() > 1 {
        output.pop();
    }
    (output, remainder as u64)
}

fn limbs_mod_small(limbs: &[u64], modulus: u64) -> u64 {
    let mut remainder = 0u128;
    for &limb in limbs.iter().rev() {
        remainder = ((remainder << 64) | limb as u128) % modulus as u128;
    }
    remainder as u64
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
    use crate::zk::{synthesize, BackendCostModel, DesignSpace};
    use ark_bls12_381::Fr as BlsFr;
    use ark_bn254::Fr as BnFr;

    fn candidate<F: PrimeField>() -> DesignCandidate {
        let space = DesignSpace {
            state_widths: vec![4, 5],
            sbox_exponents: vec![5],
            full_rounds: vec![8],
            partial_rounds: vec![22],
            partial_sboxes: vec![1],
            compression_modes: vec![CompressionMode::FixedArity],
            merkle_arities: vec![2],
            ..DesignSpace::default()
        };
        synthesize::<F>(&space, &BackendCostModel::plonk_gpu()).pareto_frontier[0].clone()
    }

    fn round_trip<F: PrimeField>() {
        let permutation = FieldPermutation::<F>::new(candidate::<F>()).unwrap();
        let original: Vec<F> = (0..permutation.candidate.state_width)
            .map(|index| F::from((index * index + 17) as u64))
            .collect();
        let mut state = original.clone();
        permutation.permute(&mut state).unwrap();
        assert_ne!(state, original);
        permutation.inverse_permute(&mut state).unwrap();
        assert_eq!(state, original);
    }

    #[test]
    fn permutation_round_trips_on_bn254_and_bls12_381() {
        round_trip::<BnFr>();
        round_trip::<BlsFr>();
    }

    #[test]
    fn field_hash_is_streaming_and_domain_separated() {
        let permutation = FieldPermutation::<BnFr>::new(candidate::<BnFr>()).unwrap();
        let input: Vec<_> = (0..19).map(BnFr::from).collect();
        let expected = permutation.hash_elements(&input, 2, 7).unwrap();
        let mut incremental = FieldHash::new(permutation.clone(), 7);
        incremental.update(&input[..3]).unwrap();
        incremental.update(&input[3..11]).unwrap();
        incremental.update(&input[11..]).unwrap();
        assert_eq!(expected, incremental.finalize(2).unwrap());
        assert_eq!(expected, incremental.finalize(2).unwrap());
        assert_ne!(expected, permutation.hash_elements(&input, 2, 8).unwrap());
    }

    #[test]
    fn fixed_arity_compression_rejects_wrong_shape() {
        let permutation = FieldPermutation::<BnFr>::new(candidate::<BnFr>()).unwrap();
        assert!(permutation
            .compress_merkle(&[BnFr::from(1), BnFr::from(2)])
            .is_ok());
        assert_eq!(
            permutation.compress_merkle(&[BnFr::from(1)]),
            Err(ParameterError::FixedArityMismatch)
        );
    }
}
