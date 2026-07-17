//! Exhaustive co-synthesis over an explicit finite design space.

use ark_ff::PrimeField;

use super::certificate::{Claim, ClaimStatus, SecurityCertificate};
use super::cost::{BackendCostModel, CostVector, OperationCounts};
use super::permutation::FieldPermutation;

/// Linear-layer schedule used by a candidate.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum LinearSchedule {
    /// A Cauchy MDS matrix after every round.
    DenseEveryRound,
    /// Cauchy MDS in full rounds and `I + J` in partial rounds.
    DenseFullRankOnePartial,
}

/// How a Merkle parent is encoded.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum CompressionMode {
    /// Domain-separated field sponge; supports arbitrary arity.
    Sponge,
    /// One permutation with children placed directly in the rate. Valid only
    /// when the selected arity does not exceed the rate.
    FixedArity,
}

/// One fully specified candidate and its auditable evaluation.
#[derive(Debug, Clone, PartialEq)]
pub struct DesignCandidate {
    pub state_width: usize,
    pub rate: usize,
    pub capacity: usize,
    pub sbox_exponent: u64,
    pub full_rounds: usize,
    pub partial_rounds: usize,
    pub partial_sboxes: usize,
    pub linear_schedule: LinearSchedule,
    pub compression_mode: CompressionMode,
    pub merkle_arity: usize,
    pub digest_elements: usize,
    /// Cost-evaluation workload; not part of the permutation transcript.
    pub tree_leaves: usize,
    pub cost: CostVector,
    pub certificate: SecurityCertificate,
}

impl DesignCandidate {
    /// Exact symbolic counts used by the supplied backend model.
    pub fn operation_counts(&self, backend: &BackendCostModel) -> OperationCounts {
        operation_counts(self, backend.native_power_gate)
    }

    /// Canonical protocol-facing parameter transcript. Cost weights and the
    /// workload size are excluded because they do not change hash outputs.
    pub fn canonical_parameter_string(&self) -> String {
        format!(
            "BlueHash-ZK-v1;t={};rate={};capacity={};alpha={};rf={};rp={};partial={};linear={};mode={};arity={};digest={}",
            self.state_width,
            self.rate,
            self.capacity,
            self.sbox_exponent,
            self.full_rounds,
            self.partial_rounds,
            self.partial_sboxes,
            match self.linear_schedule {
                LinearSchedule::DenseEveryRound => "dense",
                LinearSchedule::DenseFullRankOnePartial => "hybrid",
            },
            match self.compression_mode {
                CompressionMode::Sponge => "sponge",
                CompressionMode::FixedArity => "fixed",
            },
            self.merkle_arity,
            self.digest_elements
        )
    }

    /// Stable non-cryptographic identifier for detecting parameter mismatch.
    /// Protocols must still compare the full canonical string.
    pub fn parameter_id(&self) -> u64 {
        self.canonical_parameter_string()
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
                (hash ^ byte as u64).wrapping_mul(0x1000_0000_01b3)
            })
    }

    pub(super) fn permutation_tag(&self) -> u64 {
        let schedule = match self.linear_schedule {
            LinearSchedule::DenseEveryRound => 0x0044_454e_5345,
            LinearSchedule::DenseFullRankOnePartial => 0x4859_4252_4944,
        };
        let values = [
            self.state_width as u64,
            self.rate as u64,
            self.capacity as u64,
            self.sbox_exponent,
            self.full_rounds as u64,
            self.partial_rounds as u64,
            self.partial_sboxes as u64,
            schedule,
            match self.compression_mode {
                CompressionMode::Sponge => 0x5350_4f4e_4745,
                CompressionMode::FixedArity => 0x4649_5845_4400,
            },
            self.merkle_arity as u64,
            self.digest_elements as u64,
        ];
        values
            .into_iter()
            .fold(0x424c_5545_5a4b_5631, |tag, value| {
                tag.rotate_left(13) ^ value.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            })
    }
}

/// Explicit bounded space searched by [`synthesize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesignSpace {
    pub target_bits: u32,
    pub security_margin_bits: u32,
    /// Workload used for end-to-end Merkle cost. The synthesizer counts every
    /// internal node across all levels for each candidate arity.
    pub tree_leaves: usize,
    pub state_widths: Vec<usize>,
    pub sbox_exponents: Vec<u64>,
    pub full_rounds: Vec<usize>,
    pub partial_rounds: Vec<usize>,
    pub partial_sboxes: Vec<usize>,
    pub linear_schedules: Vec<LinearSchedule>,
    pub compression_modes: Vec<CompressionMode>,
    pub merkle_arities: Vec<usize>,
}

impl Default for DesignSpace {
    fn default() -> Self {
        Self {
            target_bits: 128,
            security_margin_bits: 16,
            tree_leaves: 1 << 20,
            state_widths: vec![3, 4, 5, 8, 12],
            sbox_exponents: vec![3, 5, 7],
            full_rounds: vec![8, 10, 12],
            partial_rounds: vec![22, 30, 40, 56],
            partial_sboxes: vec![1, 2],
            linear_schedules: vec![
                LinearSchedule::DenseEveryRound,
                LinearSchedule::DenseFullRankOnePartial,
            ],
            compression_modes: vec![CompressionMode::Sponge, CompressionMode::FixedArity],
            merkle_arities: vec![2, 4, 8, 16],
        }
    }
}

/// Complete result of one bounded exhaustive search.
#[derive(Debug, Clone, PartialEq)]
pub struct SynthesisReport {
    pub explored: usize,
    pub feasible: usize,
    pub rejected: usize,
    /// Non-dominated candidates, sorted by the caller's weighted score.
    pub pareto_frontier: Vec<DesignCandidate>,
}

/// Exhaustively searches the supplied finite space.
///
/// The returned frontier is mathematically complete only with respect to the
/// Cartesian product in `space`; it is not a global optimum over all hashes.
pub fn synthesize<F: PrimeField>(
    space: &DesignSpace,
    backend: &BackendCostModel,
) -> SynthesisReport {
    let field_bits = F::MODULUS_BIT_SIZE;
    let capacity = div_ceil((space.target_bits * 2) as usize, field_bits as usize);
    let digest_elements = div_ceil((space.target_bits * 2) as usize, field_bits as usize);
    let mut explored = 0usize;
    let mut rejected = 0usize;
    let mut feasible = Vec::new();

    for &state_width in &space.state_widths {
        if state_width <= capacity {
            continue;
        }
        let rate = state_width - capacity;
        for &sbox_exponent in &space.sbox_exponents {
            for &full_rounds in &space.full_rounds {
                for &partial_rounds in &space.partial_rounds {
                    for &partial_sboxes in &space.partial_sboxes {
                        for &linear_schedule in &space.linear_schedules {
                            for &compression_mode in &space.compression_modes {
                                for &merkle_arity in &space.merkle_arities {
                                    explored += 1;
                                    if merkle_arity < 2 || space.tree_leaves < 2 {
                                        rejected += 1;
                                        continue;
                                    }
                                    let Some(certificate) = certify::<F>(
                                        space,
                                        state_width,
                                        rate,
                                        capacity,
                                        digest_elements,
                                        sbox_exponent,
                                        full_rounds,
                                        partial_rounds,
                                        partial_sboxes,
                                        linear_schedule,
                                    ) else {
                                        rejected += 1;
                                        continue;
                                    };

                                    if compression_mode == CompressionMode::FixedArity
                                        && merkle_arity > rate
                                    {
                                        rejected += 1;
                                        continue;
                                    }

                                    let mut candidate = DesignCandidate {
                                        state_width,
                                        rate,
                                        capacity,
                                        sbox_exponent,
                                        full_rounds,
                                        partial_rounds,
                                        partial_sboxes,
                                        linear_schedule,
                                        compression_mode,
                                        merkle_arity,
                                        digest_elements,
                                        tree_leaves: space.tree_leaves,
                                        cost: CostVector::default(),
                                        certificate,
                                    };
                                    if FieldPermutation::<F>::new(candidate.clone()).is_err() {
                                        rejected += 1;
                                        continue;
                                    }
                                    candidate.cost = backend.evaluate(operation_counts(
                                        &candidate,
                                        backend.native_power_gate,
                                    ));
                                    feasible.push(candidate);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let feasible_count = feasible.len();
    let mut frontier: Vec<_> = feasible
        .iter()
        .enumerate()
        .filter(|(index, candidate)| {
            !feasible.iter().enumerate().any(|(other_index, other)| {
                other_index != *index && other.cost.dominates(&candidate.cost)
            })
        })
        .map(|(_, candidate)| candidate.clone())
        .collect();
    frontier.sort_by(|left, right| {
        left.cost
            .weighted_score
            .total_cmp(&right.cost.weighted_score)
    });

    SynthesisReport {
        explored,
        feasible: feasible_count,
        rejected,
        pareto_frontier: frontier,
    }
}

#[allow(clippy::too_many_arguments)]
fn certify<F: PrimeField>(
    space: &DesignSpace,
    state_width: usize,
    rate: usize,
    capacity: usize,
    digest_elements: usize,
    alpha: u64,
    full_rounds: usize,
    _partial_rounds: usize,
    partial_sboxes: usize,
    linear_schedule: LinearSchedule,
) -> Option<SecurityCertificate> {
    if state_width < 3
        || rate == 0
        || capacity == 0
        || full_rounds < 4
        || !full_rounds.is_multiple_of(2)
        || partial_sboxes == 0
        || partial_sboxes > state_width
        || !sbox_is_permutation::<F>(alpha)
    {
        return None;
    }

    let field_bits = F::MODULUS_BIT_SIZE;
    let generic_collision_bits =
        ((digest_elements as u32 * field_bits) / 2).min((capacity as u32 * field_bits) / 2);
    let generic_preimage_bits =
        (digest_elements as u32 * field_bits).min((capacity as u32 * field_bits) / 2);
    if generic_collision_bits < space.target_bits || generic_preimage_bits < space.target_bits {
        return None;
    }

    // A Cauchy MDS layer has branch number t+1. We count only adjacent full
    // round pairs and deliberately give no credit to partial rounds.
    let adjacent_full_round_pairs = 2 * (full_rounds / 4);
    let active_sboxes = adjacent_full_round_pairs * (state_width + 1);
    let per_sbox_trail_bits = field_bits.saturating_sub(ceil_log2(alpha.saturating_sub(1)));
    let trail_bits = active_sboxes as u64 * per_sbox_trail_bits as u64;
    if trail_bits < (space.target_bits + space.security_margin_bits) as u64 {
        return None;
    }

    let linear_statement = match linear_schedule {
        LinearSchedule::DenseEveryRound => {
            "Every round uses a checked Cauchy MDS matrix; all denominators and matrix rank are validated in the target field."
        }
        LinearSchedule::DenseFullRankOnePartial => {
            "Full rounds use checked Cauchy MDS; partial rounds use I+J, checked invertible when t+1 is nonzero in the field."
        }
    };

    Some(SecurityCertificate {
        claims: vec![
            Claim {
                name: "power_sbox_bijection",
                status: ClaimStatus::Proven,
                statement: format!(
                    "gcd({alpha}, p-1)=1, so x -> x^{alpha} permutes the prime field"
                ),
            },
            Claim {
                name: "linear_layer_invertibility",
                status: ClaimStatus::Proven,
                statement: linear_statement.to_owned(),
            },
            Claim {
                name: "round_bijection",
                status: ClaimStatus::Proven,
                statement: "Round constants, bijective power maps, and invertible linear layers compose to a permutation.".to_owned(),
            },
            Claim {
                name: "generic_sponge_bound",
                status: ClaimStatus::Conditional,
                statement: "Collision/preimage figures assume the instantiated permutation is ideal.".to_owned(),
            },
            Claim {
                name: "single_differential_trail",
                status: ClaimStatus::Conditional,
                statement: format!(
                    "Wide-trail counting gives at least {active_sboxes} active full-round S-boxes; hull effects and partial rounds are excluded."
                ),
            },
            Claim {
                name: "interpolation_and_grobner",
                status: ClaimStatus::Unresolved,
                statement: "No generic reduction proves resistance to interpolation or Grobner-basis attacks for this parameter set.".to_owned(),
            },
            Claim {
                name: "semi_free_start_collision",
                status: ClaimStatus::Unresolved,
                statement: "No encoded proof excludes rebound or semi-free-start collisions on reduced-round instances.".to_owned(),
            },
            Claim {
                name: "independent_review",
                status: ClaimStatus::Unresolved,
                statement: "The generated construction has not received independent public cryptanalysis.".to_owned(),
            },
        ],
        target_bits: space.target_bits,
        generic_collision_bits,
        generic_preimage_bits,
        full_round_active_sbox_lower_bound: active_sboxes,
        single_trail_log2_probability_upper_bound: -(trail_bits.min(i64::MAX as u64) as i64),
        evidence: Vec::new(),
    })
}

fn operation_counts(
    candidate: &DesignCandidate,
    native_power_gate: Option<u64>,
) -> OperationCounts {
    let width = candidate.state_width as u64;
    let full = candidate.full_rounds as u64;
    let partial = candidate.partial_rounds as u64;
    let sboxes = full * width + partial * candidate.partial_sboxes as u64;
    let mut counts = OperationCounts::default();
    if native_power_gate == Some(candidate.sbox_exponent) {
        counts.custom_gates = sboxes;
    } else {
        counts.multiplications = sboxes * power_multiplications(candidate.sbox_exponent);
    }

    let dense_coefficients = full * width * width;
    let partial_coefficients = match candidate.linear_schedule {
        LinearSchedule::DenseEveryRound => partial * width * width,
        LinearSchedule::DenseFullRankOnePartial => partial * (2 * width + 1),
    };
    counts.linear_combinations = dense_coefficients + partial_coefficients;
    counts.copy_constraints = (full + partial) * width;

    let permutations_per_parent = match candidate.compression_mode {
        CompressionMode::FixedArity => 1,
        CompressionMode::Sponge => candidate.merkle_arity as u64 / candidate.rate as u64 + 2,
    };
    let parent_nodes = merkle_internal_nodes(candidate.tree_leaves, candidate.merkle_arity) as u64;
    let permutations = permutations_per_parent * parent_nodes;
    for value in [
        &mut counts.multiplications,
        &mut counts.linear_combinations,
        &mut counts.custom_gates,
        &mut counts.lookups,
        &mut counts.copy_constraints,
    ] {
        *value *= permutations;
    }
    let rows = counts.multiplications + counts.custom_gates + counts.linear_combinations;
    counts.fft_cells = rows * width.next_power_of_two();
    counts.fri_trace_cells = rows * width;
    counts.gpu_bytes = (counts.linear_combinations + counts.copy_constraints) * 32;
    counts.gpu_transactions = counts.gpu_bytes.div_ceil(128);
    counts
}

fn merkle_internal_nodes(mut leaves: usize, arity: usize) -> usize {
    debug_assert!(arity >= 2);
    let mut nodes = 0usize;
    while leaves > 1 {
        leaves = div_ceil(leaves, arity);
        nodes = nodes.saturating_add(leaves);
    }
    nodes
}

pub(super) fn sbox_is_permutation<F: PrimeField>(alpha: u64) -> bool {
    alpha > 1
        && alpha_less_than_modulus::<F>(alpha)
        && gcd(alpha, modulus_minus_one_mod::<F>(alpha)) == 1
}

fn alpha_less_than_modulus<F: PrimeField>(alpha: u64) -> bool {
    let field_modulus = F::MODULUS;
    let limbs = field_modulus.as_ref();
    limbs.iter().skip(1).any(|&limb| limb != 0) || limbs.first().is_some_and(|&limb| alpha < limb)
}

fn modulus_minus_one_mod<F: PrimeField>(modulus: u64) -> u64 {
    let field_modulus = F::MODULUS;
    let limbs = field_modulus.as_ref();
    let mut remainder = 0u128;
    let mut borrow = 1u64;
    let mut adjusted = Vec::with_capacity(limbs.len());
    for &limb in limbs {
        let (value, underflow) = limb.overflowing_sub(borrow);
        adjusted.push(value);
        borrow = underflow as u64;
    }
    for &limb in adjusted.iter().rev() {
        remainder = ((remainder << 64) + limb as u128) % modulus as u128;
    }
    remainder as u64
}

const fn power_multiplications(alpha: u64) -> u64 {
    match alpha {
        3 => 2,
        5 => 3,
        7 => 4,
        _ => 64 - alpha.leading_zeros() as u64 + alpha.count_ones() as u64 - 2,
    }
}

const fn ceil_log2(value: u64) -> u32 {
    if value <= 1 {
        0
    } else {
        64 - (value - 1).leading_zeros()
    }
}

const fn gcd(mut left: u64, mut right: u64) -> u64 {
    while right != 0 {
        let remainder = left % right;
        left = right;
        right = remainder;
    }
    left
}

const fn div_ceil(value: usize, divisor: usize) -> usize {
    value.div_ceil(divisor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Fr;

    #[test]
    fn bounded_search_returns_only_non_dominated_candidates() {
        let space = DesignSpace {
            state_widths: vec![3, 4, 5],
            full_rounds: vec![8, 10],
            partial_rounds: vec![22, 30],
            merkle_arities: vec![2, 4],
            ..DesignSpace::default()
        };
        let report = synthesize::<Fr>(&space, &BackendCostModel::plonk_gpu());
        assert!(report.explored > 0);
        assert!(report.feasible > 0);
        assert_eq!(report.explored, report.feasible + report.rejected);
        assert!(!report.pareto_frontier.is_empty());
        for (index, candidate) in report.pareto_frontier.iter().enumerate() {
            assert!(!candidate.certificate.production_ready());
            assert!(candidate.certificate.unresolved().count() >= 3);
            assert!(!report
                .pareto_frontier
                .iter()
                .enumerate()
                .any(|(other_index, other)| other_index != index
                    && other.cost.dominates(&candidate.cost)));
        }
    }

    #[test]
    fn cost_profile_changes_the_selected_order() {
        let space = DesignSpace {
            state_widths: vec![4, 5, 8, 12],
            sbox_exponents: vec![5],
            full_rounds: vec![8],
            partial_rounds: vec![22],
            partial_sboxes: vec![1],
            merkle_arities: vec![4, 16],
            ..DesignSpace::default()
        };
        let plonk = synthesize::<Fr>(&space, &BackendCostModel::plonk_gpu());
        let r1cs = synthesize::<Fr>(&space, &BackendCostModel::r1cs_cpu());
        assert_ne!(
            plonk.pareto_frontier[0].state_width,
            r1cs.pareto_frontier[0].state_width
        );
        assert_ne!(
            plonk.pareto_frontier[0].canonical_parameter_string(),
            r1cs.pareto_frontier[0].canonical_parameter_string()
        );
    }
}
