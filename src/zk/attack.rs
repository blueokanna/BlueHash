//! Reproducible bounded cryptanalysis models and evidence attachment.

use ark_ff::PrimeField;
use core::fmt;
use std::collections::BTreeMap;

use super::certificate::{ClaimStatus, EvidenceRecord, SecurityCertificate};
use super::permutation::{FieldPermutation, ParameterError};
use super::synth::{DesignCandidate, LinearSchedule};

const DIFFERENTIAL_MODEL: &str = "bluehash-zk-truncated-branch-v1";
const GROBNER_MODEL: &str = "bluehash-zk-formal-degree-v1";
const SEMI_FREE_MODEL: &str = "bluehash-zk-projected-prefix-v1";

/// Finite domains used by the bundled analysis backends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisConfig {
    /// Refuse exact activity-mask enumeration above this width.
    pub differential_max_width: usize,
    /// Number of leading rounds in the reduced-round collision scan.
    pub semi_free_start_rounds: usize,
    /// Number of deterministically generated starting states.
    pub semi_free_start_samples: usize,
    /// Low bits retained from the first output field element.
    pub semi_free_start_projection_bits: u32,
    /// Public seed defining the finite starting-state set.
    pub semi_free_start_seed: u64,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            differential_max_width: 16,
            semi_free_start_rounds: 8,
            semi_free_start_samples: 1 << 12,
            semi_free_start_projection_bits: 24,
            semi_free_start_seed: 0x424c_5545_4154_4b31,
        }
    }
}

/// Exact optimum and witness for the relaxed truncated-differential model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentialTrailCertificate {
    pub model: &'static str,
    pub parameter_id: u64,
    pub parameter_transcript: String,
    pub state_width: usize,
    pub rounds: usize,
    pub minimum_active_sboxes: usize,
    /// Activity masks before round 0 through after the final linear layer.
    pub witness_masks: Vec<u64>,
    pub branch_numbers: Vec<usize>,
    /// Conditional on multiplying per-S-box transition bounds; the support
    /// model by itself does not prove this probability statement.
    pub conditional_single_trail_log2_probability_upper_bound: i64,
}

impl DifferentialTrailCertificate {
    /// Recomputes the exact model optimum and compares every certificate field.
    pub fn verify<F: PrimeField>(&self, candidate: &DesignCandidate) -> bool {
        differential_certificate::<F>(candidate, self.state_width)
            .is_ok_and(|recomputed| recomputed == *self)
    }

    /// Exports the same binary activity model in standard LP/MILP syntax.
    pub fn to_lp(&self, candidate: &DesignCandidate) -> Result<String, AttackAnalysisError> {
        self.validate_export_parameters(candidate)?;
        Ok(export_differential_lp(candidate, &self.branch_numbers))
    }

    /// Exports an equivalent pseudo-Boolean model for PB/SAT toolchains.
    pub fn to_opb(&self, candidate: &DesignCandidate) -> Result<String, AttackAnalysisError> {
        self.validate_export_parameters(candidate)?;
        Ok(export_differential_opb(candidate, &self.branch_numbers))
    }

    fn validate_export_parameters(
        &self,
        candidate: &DesignCandidate,
    ) -> Result<(), AttackAnalysisError> {
        ensure_parameter(candidate, self.parameter_id, &self.parameter_transcript)?;
        if self.state_width != candidate.state_width
            || self.rounds != total_rounds(candidate)
            || self.branch_numbers.len() != self.rounds
        {
            return Err(AttackAnalysisError::CertificateMismatch(
                "differential dimensions do not match candidate",
            ));
        }
        if self
            .branch_numbers
            .iter()
            .enumerate()
            .any(|(round, &branch)| branch != branch_number(candidate, round))
        {
            return Err(AttackAnalysisError::CertificateMismatch(
                "differential branch numbers differ",
            ));
        }
        Ok(())
    }
}

/// Algebraic-size estimates. These are not attack lower bounds.
#[derive(Debug, Clone, PartialEq)]
pub struct GrobnerEstimateCertificate {
    pub model: &'static str,
    pub parameter_id: u64,
    pub parameter_transcript: String,
    pub rounds: usize,
    pub formal_output_degrees: Vec<u128>,
    pub degree_saturated: bool,
    pub maximum_degree_log2: f64,
    pub bezout_log2: f64,
    pub interpolation_monomials_log2: f64,
    pub semi_regular_degree: u128,
    pub semi_regular_degree_saturated: bool,
}

impl GrobnerEstimateCertificate {
    /// Recomputes the deterministic estimates; it does not validate a security reduction.
    pub fn verify(&self, candidate: &DesignCandidate) -> bool {
        ensure_parameter(candidate, self.parameter_id, &self.parameter_transcript).is_ok()
            && *self == grobner_estimate(candidate)
    }
}

/// One collision in the configured projection, if the bounded scan found one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedCollision {
    pub first_sample: usize,
    pub second_sample: usize,
    pub projected_value: u64,
}

/// Reproducible reduced-round, projected-output collision scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemiFreeStartCertificate {
    pub model: &'static str,
    pub parameter_id: u64,
    pub parameter_transcript: String,
    pub rounds: usize,
    pub samples: usize,
    pub projection_bits: u32,
    pub seed: u64,
    pub collision: Option<ProjectedCollision>,
}

impl SemiFreeStartCertificate {
    /// Reruns the complete configured finite scan.
    pub fn verify<F: PrimeField>(&self, candidate: &DesignCandidate) -> bool {
        ensure_parameter(candidate, self.parameter_id, &self.parameter_transcript).is_ok()
            && semi_free_start_certificate::<F>(
                candidate,
                self.rounds,
                self.samples,
                self.projection_bits,
                self.seed,
            )
            .is_ok_and(|recomputed| recomputed == *self)
    }
}

/// All evidence produced for one candidate.
#[derive(Debug, Clone, PartialEq)]
pub struct AttackAnalysisBundle {
    pub parameter_transcript: String,
    pub differential: DifferentialTrailCertificate,
    pub grobner: GrobnerEstimateCertificate,
    pub semi_free_start: SemiFreeStartCertificate,
}

impl AttackAnalysisBundle {
    pub fn verify<F: PrimeField>(&self, candidate: &DesignCandidate) -> bool {
        self.parameter_transcript == candidate.canonical_parameter_string()
            && self.differential.verify::<F>(candidate)
            && self.grobner.verify(candidate)
            && self.semi_free_start.verify::<F>(candidate)
    }

    /// Stable, line-oriented artifact suitable for committing beside solver output.
    pub fn canonical_text(&self) -> String {
        let masks = self
            .differential
            .witness_masks
            .iter()
            .map(|mask| format!("{mask:x}"))
            .collect::<Vec<_>>()
            .join(",");
        let collision = self
            .semi_free_start
            .collision
            .as_ref()
            .map(|hit| {
                format!(
                    "{}, {}, {:016x}",
                    hit.first_sample, hit.second_sample, hit.projected_value
                )
            })
            .unwrap_or_else(|| "none".to_owned());
        format!(
            "format=BlueHash-ZK-AttackCertificate-v1\nparameters={}\nparameter_id={:016x}\ndifferential_model={}\ndifferential_min_active={}\ndifferential_masks={}\nconditional_differential_log2_probability={}\ngrobner_model={}\nformal_degree_log2={:.6}\nbezout_log2={:.6}\ninterpolation_monomials_log2={:.6}\nsemi_regular_degree={}\nsemi_free_model={}\nsemi_free_rounds={}\nsemi_free_samples={}\nsemi_free_projection_bits={}\nsemi_free_seed={:016x}\nsemi_free_projected_collision={}\n",
            self.parameter_transcript,
            self.differential.parameter_id,
            self.differential.model,
            self.differential.minimum_active_sboxes,
            masks,
            self.differential
                .conditional_single_trail_log2_probability_upper_bound,
            self.grobner.model,
            self.grobner.maximum_degree_log2,
            self.grobner.bezout_log2,
            self.grobner.interpolation_monomials_log2,
            self.grobner.semi_regular_degree,
            self.semi_free_start.model,
            self.semi_free_start.rounds,
            self.semi_free_start.samples,
            self.semi_free_start.projection_bits,
            self.semi_free_start.seed,
            collision,
        )
    }
}

#[derive(Debug)]
pub enum AttackAnalysisError {
    WidthTooLarge { width: usize, maximum: usize },
    InvalidConfiguration(&'static str),
    Parameter(ParameterError),
    CertificateMismatch(&'static str),
}

impl fmt::Display for AttackAnalysisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WidthTooLarge { width, maximum } => write!(
                f,
                "state width {width} exceeds exact differential-search limit {maximum}"
            ),
            Self::InvalidConfiguration(reason) => {
                write!(f, "invalid analysis configuration: {reason}")
            }
            Self::Parameter(error) => write!(f, "invalid permutation parameters: {error}"),
            Self::CertificateMismatch(reason) => write!(f, "certificate mismatch: {reason}"),
        }
    }
}

impl std::error::Error for AttackAnalysisError {}

impl From<ParameterError> for AttackAnalysisError {
    fn from(value: ParameterError) -> Self {
        Self::Parameter(value)
    }
}

/// Runs all bounded analyzers and returns a certificate with evidence attached.
pub fn analyze_candidate<F: PrimeField>(
    candidate: &DesignCandidate,
    config: &AnalysisConfig,
) -> Result<(AttackAnalysisBundle, SecurityCertificate), AttackAnalysisError> {
    validate_config(candidate, config)?;
    let differential = differential_certificate::<F>(candidate, config.differential_max_width)?;
    let grobner = grobner_estimate(candidate);
    let semi_free_start = semi_free_start_certificate::<F>(
        candidate,
        config.semi_free_start_rounds,
        config.semi_free_start_samples,
        config.semi_free_start_projection_bits,
        config.semi_free_start_seed,
    )?;
    let bundle = AttackAnalysisBundle {
        parameter_transcript: candidate.canonical_parameter_string(),
        differential,
        grobner,
        semi_free_start,
    };
    let certificate = attach_evidence(candidate, &bundle)?;
    Ok((bundle, certificate))
}

fn validate_config(
    candidate: &DesignCandidate,
    config: &AnalysisConfig,
) -> Result<(), AttackAnalysisError> {
    if candidate.state_width > config.differential_max_width || candidate.state_width >= 64 {
        return Err(AttackAnalysisError::WidthTooLarge {
            width: candidate.state_width,
            maximum: config.differential_max_width.min(63),
        });
    }
    if config.semi_free_start_rounds == 0 || config.semi_free_start_rounds > total_rounds(candidate)
    {
        return Err(AttackAnalysisError::InvalidConfiguration(
            "semi-free-start rounds must be in 1..=total rounds",
        ));
    }
    if config.semi_free_start_samples < 2 {
        return Err(AttackAnalysisError::InvalidConfiguration(
            "semi-free-start search needs at least two samples",
        ));
    }
    if !(1..=64).contains(&config.semi_free_start_projection_bits) {
        return Err(AttackAnalysisError::InvalidConfiguration(
            "projection width must be in 1..=64",
        ));
    }
    Ok(())
}

fn differential_certificate<F: PrimeField>(
    candidate: &DesignCandidate,
    maximum_width: usize,
) -> Result<DifferentialTrailCertificate, AttackAnalysisError> {
    FieldPermutation::<F>::new(candidate.clone())?;
    let width = candidate.state_width;
    if width > maximum_width || width >= 64 {
        return Err(AttackAnalysisError::WidthTooLarge {
            width,
            maximum: maximum_width.min(63),
        });
    }
    if candidate.linear_schedule == LinearSchedule::DenseFullRankOnePartial
        && !field_characteristic_exceeds_width::<F>(width)
    {
        return Err(AttackAnalysisError::InvalidConfiguration(
            "I+J branch-number proof requires field characteristic greater than state width",
        ));
    }
    let rounds = total_rounds(candidate);
    let branch_numbers: Vec<_> = (0..rounds)
        .map(|round| branch_number(candidate, round))
        .collect();
    let state_count = 1usize << width;
    let infinity = usize::MAX / 4;
    let mut costs = vec![infinity; state_count];
    costs[1..].fill(0);
    let mut backpointers = vec![vec![0u64; state_count]; rounds];

    for round in 0..rounds {
        let mut best_by_weight = vec![(infinity, 0u64); width + 1];
        for (mask, &prior_cost) in costs.iter().enumerate().skip(1) {
            let weight = mask.count_ones() as usize;
            let value = prior_cost.saturating_add(sbox_activity(candidate, round, mask as u64));
            if value < best_by_weight[weight].0
                || (value == best_by_weight[weight].0 && (mask as u64) < best_by_weight[weight].1)
            {
                best_by_weight[weight] = (value, mask as u64);
            }
        }
        for weight in (1..width).rev() {
            let next = best_by_weight[weight + 1];
            if next.0 < best_by_weight[weight].0
                || (next.0 == best_by_weight[weight].0 && next.1 < best_by_weight[weight].1)
            {
                best_by_weight[weight] = next;
            }
        }

        let branch = branch_numbers[round];
        let mut next_costs = vec![infinity; state_count];
        for next_mask in 1..state_count {
            let next_weight = next_mask.count_ones() as usize;
            let required_prior_weight = branch.saturating_sub(next_weight).max(1);
            if required_prior_weight <= width {
                let (cost, prior_mask) = best_by_weight[required_prior_weight];
                next_costs[next_mask] = cost;
                backpointers[round][next_mask] = prior_mask;
            }
        }
        costs = next_costs;
    }

    let (final_mask, &minimum_active_sboxes) = costs
        .iter()
        .enumerate()
        .skip(1)
        .min_by_key(|(mask, cost)| (**cost, *mask))
        .ok_or(AttackAnalysisError::InvalidConfiguration(
            "differential model has no feasible trail",
        ))?;
    let mut witness_masks = vec![0u64; rounds + 1];
    witness_masks[rounds] = final_mask as u64;
    for round in (0..rounds).rev() {
        witness_masks[round] = backpointers[round][witness_masks[round + 1] as usize];
    }
    debug_assert!(validate_differential_witness(
        candidate,
        &witness_masks,
        &branch_numbers,
        minimum_active_sboxes
    ));

    let per_sbox_bits =
        F::MODULUS_BIT_SIZE.saturating_sub(ceil_log2(candidate.sbox_exponent.saturating_sub(1)));
    let probability_bits = (minimum_active_sboxes as u64).saturating_mul(per_sbox_bits as u64);
    Ok(DifferentialTrailCertificate {
        model: DIFFERENTIAL_MODEL,
        parameter_id: candidate.parameter_id(),
        parameter_transcript: candidate.canonical_parameter_string(),
        state_width: width,
        rounds,
        minimum_active_sboxes,
        witness_masks,
        branch_numbers,
        conditional_single_trail_log2_probability_upper_bound: -(probability_bits
            .min(i64::MAX as u64)
            as i64),
    })
}

fn validate_differential_witness(
    candidate: &DesignCandidate,
    masks: &[u64],
    branches: &[usize],
    expected_cost: usize,
) -> bool {
    if masks.len() != total_rounds(candidate) + 1
        || branches.len() != total_rounds(candidate)
        || masks
            .iter()
            .any(|&mask| mask == 0 || mask >= (1u64 << candidate.state_width))
    {
        return false;
    }
    let mut cost = 0usize;
    for round in 0..total_rounds(candidate) {
        if branches[round] != branch_number(candidate, round)
            || masks[round].count_ones() as usize + (masks[round + 1].count_ones() as usize)
                < branches[round]
        {
            return false;
        }
        cost += sbox_activity(candidate, round, masks[round]);
    }
    cost == expected_cost
}

fn export_differential_lp(candidate: &DesignCandidate, branches: &[usize]) -> String {
    let rounds = total_rounds(candidate);
    let mut output =
        String::from("\\ BlueHash-ZK truncated differential activity model v1\nMinimize\n obj:");
    let mut first = true;
    for round in 0..rounds {
        let active_lanes = if is_full_round(candidate, round) {
            candidate.state_width
        } else {
            candidate.partial_sboxes
        };
        for lane in 0..active_lanes {
            output.push_str(if first { " " } else { " + " });
            output.push_str(&format!("a_{round}_{lane}"));
            first = false;
        }
    }
    output.push_str("\nSubject To\n");
    for state in 0..=rounds {
        output.push_str(&format!(" nonzero_{state}:"));
        for lane in 0..candidate.state_width {
            output.push_str(if lane == 0 { " " } else { " + " });
            output.push_str(&format!("a_{state}_{lane}"));
        }
        output.push_str(" >= 1\n");
    }
    for (round, &branch) in branches.iter().enumerate() {
        output.push_str(&format!(" branch_{round}:"));
        for state in [round, round + 1] {
            for lane in 0..candidate.state_width {
                output.push_str(" + ");
                output.push_str(&format!("a_{state}_{lane}"));
            }
        }
        output.push_str(&format!(" >= {branch}\n"));
    }
    output.push_str("Binary\n");
    for state in 0..=rounds {
        for lane in 0..candidate.state_width {
            output.push_str(&format!(" a_{state}_{lane}\n"));
        }
    }
    output.push_str("End\n");
    output
}

fn export_differential_opb(candidate: &DesignCandidate, branches: &[usize]) -> String {
    let rounds = total_rounds(candidate);
    let variables = (rounds + 1) * candidate.state_width;
    let constraints = rounds + 1 + rounds;
    let mut output = format!("* #variable= {variables} #constraint= {constraints}\nmin:");
    for round in 0..rounds {
        let active_lanes = if is_full_round(candidate, round) {
            candidate.state_width
        } else {
            candidate.partial_sboxes
        };
        for lane in 0..active_lanes {
            output.push_str(&format!(" +1 a_{round}_{lane}"));
        }
    }
    output.push_str(";\n");
    for state in 0..=rounds {
        for lane in 0..candidate.state_width {
            output.push_str(&format!("+1 a_{state}_{lane} "));
        }
        output.push_str(">= 1;\n");
    }
    for (round, &branch) in branches.iter().enumerate() {
        for state in [round, round + 1] {
            for lane in 0..candidate.state_width {
                output.push_str(&format!("+1 a_{state}_{lane} "));
            }
        }
        output.push_str(&format!(">= {branch};\n"));
    }
    output
}

fn grobner_estimate(candidate: &DesignCandidate) -> GrobnerEstimateCertificate {
    let mut degrees = vec![1u128; candidate.state_width];
    let mut degree_saturated = false;
    let mut total_sboxes = 0usize;
    for round in 0..total_rounds(candidate) {
        let active = if is_full_round(candidate, round) {
            candidate.state_width
        } else {
            candidate.partial_sboxes
        };
        total_sboxes += active;
        for degree in &mut degrees[..active] {
            let (value, overflow) = degree.overflowing_mul(candidate.sbox_exponent as u128);
            *degree = if overflow { u128::MAX } else { value };
            degree_saturated |= overflow;
        }
        let maximum = degrees.iter().copied().max().unwrap_or(1);
        degrees.fill(maximum);
    }
    let maximum_degree = degrees.iter().copied().max().unwrap_or(1);
    let maximum_degree_log2 = log2_u128(maximum_degree);
    let bezout_log2 = total_sboxes as f64 * (candidate.sbox_exponent as f64).log2();
    let interpolation_monomials_log2 =
        log2_binomial_large_degree(maximum_degree, candidate.state_width);
    let (regularity_increment, regularity_overflow) =
        (total_sboxes as u128).overflowing_mul((candidate.sbox_exponent - 1) as u128);
    let (semi_regular_degree, add_overflow) = regularity_increment.overflowing_add(1);
    GrobnerEstimateCertificate {
        model: GROBNER_MODEL,
        parameter_id: candidate.parameter_id(),
        parameter_transcript: candidate.canonical_parameter_string(),
        rounds: total_rounds(candidate),
        formal_output_degrees: degrees,
        degree_saturated,
        maximum_degree_log2,
        bezout_log2,
        interpolation_monomials_log2,
        semi_regular_degree: if regularity_overflow || add_overflow {
            u128::MAX
        } else {
            semi_regular_degree
        },
        semi_regular_degree_saturated: regularity_overflow || add_overflow,
    }
}

fn log2_binomial_large_degree(degree: u128, variables: usize) -> f64 {
    // C(d+t,t) = product(i=1..t) (d+i)/i. t is small even when d saturates.
    (1..=variables)
        .map(|index| log2_u128(degree.saturating_add(index as u128)) - (index as f64).log2())
        .sum()
}

fn log2_u128(value: u128) -> f64 {
    if value <= u64::MAX as u128 {
        (value as u64 as f64).log2()
    } else {
        let shift = 64;
        ((value >> shift) as u64 as f64).log2() + shift as f64
    }
}

fn semi_free_start_certificate<F: PrimeField>(
    candidate: &DesignCandidate,
    rounds: usize,
    samples: usize,
    projection_bits: u32,
    seed: u64,
) -> Result<SemiFreeStartCertificate, AttackAnalysisError> {
    let permutation = FieldPermutation::<F>::new(candidate.clone())?;
    let mask = if projection_bits == 64 {
        u64::MAX
    } else {
        (1u64 << projection_bits) - 1
    };
    let mut seen = BTreeMap::new();
    let mut collision = None;
    for sample in 0..samples {
        let mut state: Vec<F> = (0..candidate.state_width)
            .map(|lane| {
                if lane < candidate.rate {
                    let counter = (sample as u64)
                        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                        .wrapping_add(lane as u64);
                    F::from(splitmix64(seed ^ counter))
                } else {
                    let capacity_lane = (lane - candidate.rate) as u64;
                    F::from(splitmix64(seed ^ 0x5346_5354_4152_5400 ^ capacity_lane))
                }
            })
            .collect();
        permutation.permute_prefix(&mut state, rounds)?;
        let projected = state[0].into_bigint().as_ref()[0] & mask;
        if let Some(&first_sample) = seen.get(&projected) {
            if collision.is_none() {
                collision = Some(ProjectedCollision {
                    first_sample,
                    second_sample: sample,
                    projected_value: projected,
                });
            }
        } else {
            seen.insert(projected, sample);
        }
    }
    Ok(SemiFreeStartCertificate {
        model: SEMI_FREE_MODEL,
        parameter_id: candidate.parameter_id(),
        parameter_transcript: candidate.canonical_parameter_string(),
        rounds,
        samples,
        projection_bits,
        seed,
        collision,
    })
}

fn attach_evidence(
    candidate: &DesignCandidate,
    bundle: &AttackAnalysisBundle,
) -> Result<SecurityCertificate, AttackAnalysisError> {
    if bundle.parameter_transcript != candidate.canonical_parameter_string() {
        return Err(AttackAnalysisError::CertificateMismatch(
            "parameter transcript differs",
        ));
    }
    let mut certificate = candidate.certificate.clone();
    update_claim(
        &mut certificate,
        "single_differential_trail",
        ClaimStatus::Bounded,
        format!(
            "Exact search of {} proves a minimum of {} active S-boxes in the relaxed branch-number model; this excludes neither infeasible-support artifacts nor differential hulls.",
            bundle.differential.model, bundle.differential.minimum_active_sboxes
        ),
    )?;
    update_claim(
        &mut certificate,
        "interpolation_and_grobner",
        ClaimStatus::Unresolved,
        format!(
            "Formal-degree estimates are attached (degree log2 {:.3}, interpolation monomial log2 {:.3}); they are size estimates, not attack-complexity lower bounds.",
            bundle.grobner.maximum_degree_log2,
            bundle.grobner.interpolation_monomials_log2
        ),
    )?;
    update_claim(
        &mut certificate,
        "semi_free_start_collision",
        ClaimStatus::Bounded,
        format!(
            "Exhausted {} deterministic starts for {} rounds in a {}-bit output projection; result={}. This is not a full-output collision bound.",
            bundle.semi_free_start.samples,
            bundle.semi_free_start.rounds,
            bundle.semi_free_start.projection_bits,
            if bundle.semi_free_start.collision.is_some() { "projected collision found" } else { "none found" }
        ),
    )?;
    certificate.single_trail_log2_probability_upper_bound = bundle
        .differential
        .conditional_single_trail_log2_probability_upper_bound;
    certificate.evidence.extend([
        EvidenceRecord {
            kind: "differential_trail",
            model: bundle.differential.model.to_owned(),
            result: format!(
                "minimum_active_sboxes={}; conditional_log2_single_trail_probability<={}",
                bundle.differential.minimum_active_sboxes,
                bundle
                    .differential
                    .conditional_single_trail_log2_probability_upper_bound
            ),
            verifier: "DifferentialTrailCertificate::verify recomputes the exact DP optimum"
                .to_owned(),
        },
        EvidenceRecord {
            kind: "grobner_interpolation_estimate",
            model: bundle.grobner.model.to_owned(),
            result: format!(
                "degree_log2={:.6}; bezout_log2={:.6}; monomials_log2={:.6}",
                bundle.grobner.maximum_degree_log2,
                bundle.grobner.bezout_log2,
                bundle.grobner.interpolation_monomials_log2
            ),
            verifier: "GrobnerEstimateCertificate::verify recomputes all deterministic estimates"
                .to_owned(),
        },
        EvidenceRecord {
            kind: "semi_free_start_projected_search",
            model: bundle.semi_free_start.model.to_owned(),
            result: format!(
                "rounds={}; samples={}; projection_bits={}; collision={}",
                bundle.semi_free_start.rounds,
                bundle.semi_free_start.samples,
                bundle.semi_free_start.projection_bits,
                bundle.semi_free_start.collision.is_some()
            ),
            verifier: "SemiFreeStartCertificate::verify reruns the complete finite scan".to_owned(),
        },
    ]);
    Ok(certificate)
}

fn update_claim(
    certificate: &mut SecurityCertificate,
    name: &'static str,
    status: ClaimStatus,
    statement: String,
) -> Result<(), AttackAnalysisError> {
    let claim = certificate
        .claims
        .iter_mut()
        .find(|claim| claim.name == name)
        .ok_or(AttackAnalysisError::CertificateMismatch(
            "required security claim is absent",
        ))?;
    claim.status = status;
    claim.statement = statement;
    Ok(())
}

fn ensure_parameter(
    candidate: &DesignCandidate,
    parameter_id: u64,
    parameter_transcript: &str,
) -> Result<(), AttackAnalysisError> {
    if candidate.parameter_id() == parameter_id
        && candidate.canonical_parameter_string() == parameter_transcript
    {
        Ok(())
    } else {
        Err(AttackAnalysisError::CertificateMismatch(
            "parameter identifier differs",
        ))
    }
}

fn branch_number(candidate: &DesignCandidate, round: usize) -> usize {
    if is_full_round(candidate, round)
        || candidate.linear_schedule == LinearSchedule::DenseEveryRound
    {
        candidate.state_width + 1
    } else {
        // For I+J over the supported odd prime fields, a two-coordinate
        // cancellation reaches weight 2+2, and no nonzero vector reaches 3.
        4
    }
}

fn sbox_activity(candidate: &DesignCandidate, round: usize, mask: u64) -> usize {
    let active_mask = if is_full_round(candidate, round) {
        (1u64 << candidate.state_width) - 1
    } else {
        (1u64 << candidate.partial_sboxes) - 1
    };
    (mask & active_mask).count_ones() as usize
}

fn is_full_round(candidate: &DesignCandidate, round: usize) -> bool {
    let half = candidate.full_rounds / 2;
    round < half || round >= half + candidate.partial_rounds
}

fn total_rounds(candidate: &DesignCandidate) -> usize {
    candidate.full_rounds + candidate.partial_rounds
}

fn field_characteristic_exceeds_width<F: PrimeField>(width: usize) -> bool {
    let modulus = F::MODULUS;
    let limbs = modulus.as_ref();
    limbs.iter().skip(1).any(|&limb| limb != 0)
        || limbs.first().is_some_and(|&limb| limb > width as u64)
}

const fn ceil_log2(value: u64) -> u32 {
    if value <= 1 {
        0
    } else {
        64 - (value - 1).leading_zeros()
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
    use crate::zk::{synthesize, BackendCostModel, DesignSpace};
    use ark_bn254::Fr;

    fn candidate() -> DesignCandidate {
        let space = DesignSpace {
            state_widths: vec![4],
            sbox_exponents: vec![5],
            full_rounds: vec![8],
            partial_rounds: vec![6],
            partial_sboxes: vec![1],
            linear_schedules: vec![LinearSchedule::DenseFullRankOnePartial],
            merkle_arities: vec![2],
            ..DesignSpace::default()
        };
        synthesize::<Fr>(&space, &BackendCostModel::plonk_gpu())
            .pareto_frontier
            .into_iter()
            .next()
            .expect("test space has a feasible candidate")
    }

    #[test]
    fn differential_dp_certificate_and_lp_verify() {
        let candidate = candidate();
        let result = differential_certificate::<Fr>(&candidate, 16).unwrap();
        assert!(result.verify::<Fr>(&candidate));
        assert!(validate_differential_witness(
            &candidate,
            &result.witness_masks,
            &result.branch_numbers,
            result.minimum_active_sboxes
        ));
        let lp = result.to_lp(&candidate).unwrap();
        assert!(lp.contains("Minimize"));
        assert!(lp.contains("branch_0:"));
        assert!(lp.ends_with("End\n"));
        let opb = result.to_opb(&candidate).unwrap();
        assert!(opb.starts_with("* #variable="));
        assert!(opb.contains("min:"));
        assert!(opb.ends_with(";\n"));
    }

    #[test]
    fn bundle_recomputes_and_preserves_production_gate() {
        let candidate = candidate();
        let config = AnalysisConfig {
            semi_free_start_rounds: 4,
            semi_free_start_samples: 256,
            semi_free_start_projection_bits: 12,
            ..AnalysisConfig::default()
        };
        let (bundle, certificate) = analyze_candidate::<Fr>(&candidate, &config).unwrap();
        assert!(bundle.verify::<Fr>(&candidate));
        assert_eq!(certificate.unresolved().count(), 2);
        assert_eq!(certificate.evidence.len(), 3);
        assert!(!certificate.production_ready());
        assert!(bundle.canonical_text().contains("AttackCertificate-v1"));
    }

    #[test]
    fn semi_free_start_scan_is_deterministic() {
        let candidate = candidate();
        let first = semi_free_start_certificate::<Fr>(&candidate, 3, 128, 10, 7).unwrap();
        let second = semi_free_start_certificate::<Fr>(&candidate, 3, 128, 10, 7).unwrap();
        assert_eq!(first, second);
        assert!(first.verify::<Fr>(&candidate));
    }
}
