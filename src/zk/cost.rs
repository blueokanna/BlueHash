//! Backend-aware end-to-end prover cost model.

/// Symbolic operation/resource counts for one Merkle parent computation.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct OperationCounts {
    pub multiplications: u64,
    pub linear_combinations: u64,
    pub custom_gates: u64,
    pub lookups: u64,
    pub copy_constraints: u64,
    pub fft_cells: u64,
    pub fri_trace_cells: u64,
    pub gpu_bytes: u64,
    pub gpu_transactions: u64,
}

/// Weighted scalar score plus the underlying multi-objective dimensions.
#[derive(Debug, Copy, Clone, Default, PartialEq)]
pub struct CostVector {
    pub weighted_score: f64,
    pub prover_arithmetic: f64,
    pub proof_system_rows: f64,
    pub memory_traffic: f64,
    pub counts: OperationCounts,
}

impl CostVector {
    /// True if this vector is no worse in every objective and strictly better
    /// in at least one. Weighted score is intentionally not part of dominance.
    pub fn dominates(&self, other: &Self) -> bool {
        let no_worse = self.prover_arithmetic <= other.prover_arithmetic
            && self.proof_system_rows <= other.proof_system_rows
            && self.memory_traffic <= other.memory_traffic;
        let strictly_better = self.prover_arithmetic < other.prover_arithmetic
            || self.proof_system_rows < other.proof_system_rows
            || self.memory_traffic < other.memory_traffic;
        no_worse && strictly_better
    }
}

/// Cost weights supplied by a proving backend and hardware profile.
#[derive(Debug, Copy, Clone, PartialEq)]
pub struct BackendCostModel {
    pub multiplication: f64,
    pub linear_combination: f64,
    pub custom_gate: f64,
    pub lookup: f64,
    pub copy_constraint: f64,
    pub fft_cell: f64,
    pub fri_trace_cell: f64,
    pub gpu_byte: f64,
    pub gpu_transaction: f64,
    /// If present, one custom gate evaluates `x^alpha` for this exponent.
    pub native_power_gate: Option<u64>,
}

impl BackendCostModel {
    pub fn plonk_gpu() -> Self {
        Self {
            multiplication: 1.0,
            linear_combination: 0.12,
            custom_gate: 0.7,
            lookup: 1.8,
            copy_constraint: 0.18,
            fft_cell: 0.04,
            fri_trace_cell: 0.0,
            gpu_byte: 0.002,
            gpu_transaction: 0.4,
            native_power_gate: Some(5),
        }
    }

    pub fn r1cs_cpu() -> Self {
        Self {
            multiplication: 1.0,
            linear_combination: 0.08,
            custom_gate: 1000.0,
            lookup: 1000.0,
            copy_constraint: 0.05,
            fft_cell: 0.02,
            fri_trace_cell: 0.0,
            gpu_byte: 0.0,
            gpu_transaction: 0.0,
            native_power_gate: None,
        }
    }

    pub fn stark_gpu() -> Self {
        Self {
            multiplication: 0.8,
            linear_combination: 0.1,
            custom_gate: 1000.0,
            lookup: 1.2,
            copy_constraint: 0.1,
            fft_cell: 0.0,
            fri_trace_cell: 0.08,
            gpu_byte: 0.003,
            gpu_transaction: 0.5,
            native_power_gate: None,
        }
    }

    pub fn evaluate(&self, counts: OperationCounts) -> CostVector {
        let prover_arithmetic = counts.multiplications as f64 * self.multiplication
            + counts.linear_combinations as f64 * self.linear_combination
            + counts.custom_gates as f64 * self.custom_gate
            + counts.lookups as f64 * self.lookup;
        let proof_system_rows = counts.copy_constraints as f64 * self.copy_constraint
            + counts.fft_cells as f64 * self.fft_cell
            + counts.fri_trace_cells as f64 * self.fri_trace_cell;
        let memory_traffic = counts.gpu_bytes as f64 * self.gpu_byte
            + counts.gpu_transactions as f64 * self.gpu_transaction;
        CostVector {
            weighted_score: prover_arithmetic + proof_system_rows + memory_traffic,
            prover_arithmetic,
            proof_system_rows,
            memory_traffic,
            counts,
        }
    }
}
