use ark_bn254::Fr;
use BlueHash::zk::{synthesize, BackendCostModel, DesignSpace};

fn main() {
    let profile = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "plonk".to_owned());
    let backend = match profile.as_str() {
        "r1cs" => BackendCostModel::r1cs_cpu(),
        "stark" => BackendCostModel::stark_gpu(),
        _ => BackendCostModel::plonk_gpu(),
    };
    let report = synthesize::<Fr>(&DesignSpace::default(), &backend);
    println!(
        "profile={profile} explored={} feasible={} rejected={} pareto={}",
        report.explored,
        report.feasible,
        report.rejected,
        report.pareto_frontier.len()
    );
    for (rank, candidate) in report.pareto_frontier.iter().take(10).enumerate() {
        println!(
            "#{rank} score={:.2} t={} rate={} cap={} alpha={} R_F={} R_P={} partial_sboxes={} linear={:?} mode={:?} arity={} unresolved={}",
            candidate.cost.weighted_score,
            candidate.state_width,
            candidate.rate,
            candidate.capacity,
            candidate.sbox_exponent,
            candidate.full_rounds,
            candidate.partial_rounds,
            candidate.partial_sboxes,
            candidate.linear_schedule,
            candidate.compression_mode,
            candidate.merkle_arity,
            candidate.certificate.unresolved().count()
        );
        println!(
            "   id={:016x} {}",
            candidate.parameter_id(),
            candidate.canonical_parameter_string()
        );
    }
}
