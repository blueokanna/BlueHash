use BlueHash::analysis::{avalanche, Variant};

fn main() {
    let samples = std::env::args()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(10_000);
    let repetitions = std::env::args()
        .nth(2)
        .and_then(|value| value.parse().ok())
        .unwrap_or(3);

    println!("BlueHash v2 one-bit avalanche ablation");
    println!("samples/config/repetition={samples}, repetitions={repetitions}, message_bytes=64");
    println!("variant,mean_changed,max_bit_bias,rms_bit_bias");
    for variant in Variant::ALL {
        for repetition in 0..repetitions {
            let report = avalanche(
                variant,
                samples,
                64,
                0x424c_5545_4841_5348 ^ repetition as u64,
            );
            println!(
                "{},{:.6},{:.6},{:.6}",
                report.variant.name(),
                report.mean_changed_fraction,
                report.maximum_bit_bias,
                report.rms_bit_bias
            );
        }
    }
}
