//! Machine-readable boundary between proofs, models, and open problems.

/// Status of one security or correctness claim.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ClaimStatus {
    /// Follows from an algebraic check implemented by the validator.
    Proven,
    /// Follows only under an explicitly named model or heuristic.
    Conditional,
    /// Exhaustively established only inside a named finite model or search
    /// domain. This is stronger than sampling but not a full security proof.
    Bounded,
    /// No sound generic proof is currently encoded.
    Unresolved,
}

/// One auditable claim emitted with a synthesized candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub name: &'static str,
    pub status: ClaimStatus,
    pub statement: String,
}

/// Reproducible machine evidence attached by an analysis backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRecord {
    pub kind: &'static str,
    pub model: String,
    pub result: String,
    pub verifier: String,
}

/// Proof obligations and security-model results attached to a candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityCertificate {
    pub claims: Vec<Claim>,
    pub target_bits: u32,
    pub generic_collision_bits: u32,
    pub generic_preimage_bits: u32,
    pub full_round_active_sbox_lower_bound: usize,
    /// Conditional estimate for one fixed differential trail. This multiplies
    /// per-S-box bounds and is not a differential-hull or collision proof.
    pub single_trail_log2_probability_upper_bound: i64,
    pub evidence: Vec<EvidenceRecord>,
}

impl SecurityCertificate {
    /// A new design cannot become production-ready through local checks alone.
    /// This returns true only if every obligation is proven; current synthesis
    /// deliberately includes unresolved cryptanalytic obligations.
    pub fn production_ready(&self) -> bool {
        self.claims
            .iter()
            .all(|claim| claim.status == ClaimStatus::Proven)
    }

    pub fn unresolved(&self) -> impl Iterator<Item = &Claim> {
        self.claims
            .iter()
            .filter(|claim| claim.status == ClaimStatus::Unresolved)
    }
}
