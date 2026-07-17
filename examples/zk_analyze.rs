use ark_bn254::Fr;
use std::error::Error;
use std::path::PathBuf;
use BlueHash::zk::{analyze_candidate, synthesize, AnalysisConfig, BackendCostModel, DesignSpace};

fn main() -> Result<(), Box<dyn Error>> {
    let output_directory = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/bluehash-zk-analysis"));
    let report = synthesize::<Fr>(&DesignSpace::default(), &BackendCostModel::plonk_gpu());
    let candidate = report
        .pareto_frontier
        .first()
        .ok_or("default synthesis produced no Pareto candidate")?;
    let (bundle, security) = analyze_candidate::<Fr>(candidate, &AnalysisConfig::default())?;
    if !bundle.verify::<Fr>(candidate) {
        return Err("fresh attack certificate did not verify".into());
    }

    std::fs::create_dir_all(&output_directory)?;
    let certificate_path = output_directory.join("attack-certificate.txt");
    let milp_path = output_directory.join("differential-model.lp");
    let sat_path = output_directory.join("differential-model.opb");
    std::fs::write(&certificate_path, bundle.canonical_text())?;
    std::fs::write(&milp_path, bundle.differential.to_lp(candidate)?)?;
    std::fs::write(&sat_path, bundle.differential.to_opb(candidate)?)?;

    println!("parameters={}", candidate.canonical_parameter_string());
    println!(
        "differential_min_active={} unresolved={} production_ready={}",
        bundle.differential.minimum_active_sboxes,
        security.unresolved().count(),
        security.production_ready()
    );
    println!("certificate={}", certificate_path.display());
    println!("milp={}", milp_path.display());
    println!("pb_sat={}", sat_path.display());
    Ok(())
}
