//! Proof-carrying co-synthesis for field-native hash candidates.
//!
//! This module separates mechanically checkable correctness properties from
//! cryptographic assumptions. A generated instance is a research candidate,
//! not a production security endorsement.

mod attack;
mod certificate;
mod cost;
mod permutation;
mod r1cs;
mod synth;

pub use attack::{
    analyze_candidate, AnalysisConfig, AttackAnalysisBundle, AttackAnalysisError,
    DifferentialTrailCertificate, GrobnerEstimateCertificate, ProjectedCollision,
    SemiFreeStartCertificate,
};
pub use certificate::{Claim, ClaimStatus, EvidenceRecord, SecurityCertificate};
pub use cost::{BackendCostModel, CostVector, OperationCounts};
pub use permutation::{FieldHash, FieldPermutation, ParameterError};
pub use r1cs::R1csPermutation;
pub use synth::{
    synthesize, CompressionMode, DesignCandidate, DesignSpace, LinearSchedule, SynthesisReport,
};
