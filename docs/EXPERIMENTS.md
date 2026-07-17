# Reproducible experiments

These experiments are regression and falsification tools. They cannot establish collision resistance, preimage resistance, or safe round count.

## Environment recorded for the sample

- Date: 2026-07-17
- OS: Microsoft Windows NT 10.0.26200.0
- CPU identifier: Intel64 Family 6 Model 141 Stepping 1
- Rust: 1.97.0, MSVC x86-64
- Criterion: 0.8.2, `--quick` sampling
- Build: release, thin LTO, one codegen unit

Quick sampling has wide confidence intervals and is suitable only for a local orientation. Run the full Criterion command, pin CPU frequency, stop background work, and preserve `target/criterion` when publishing performance claims.

## Digest comparison

Command:

```console
cargo bench --bench bluebench -- 1048576 --quick
```

Median estimates for a 1 MiB input:

| Implementation | Output | Time | Throughput |
|---|---:|---:|---:|
| BlueHash v2 | 256 bit | 15.714 ms | 63.638 MiB/s |
| SHA-256 (`sha2`) | 256 bit | 1.456 ms | 686.97 MiB/s |
| SHA3-256 (`sha3`) | 256 bit | 6.304 ms | 158.64 MiB/s |
| BLAKE3 | 256 bit | 225.85 us | 4.324 GiB/s |
| Tiger2 | 192 bit | 2.684 ms | 372.58 MiB/s |

Tiger2 is included because it was explicitly requested, but its 192-bit output and older security profile make it an engineering comparison, not an equal security target. BLAKE3 uses tree hashing and optimized parallel/SIMD implementations; BlueHash v2 is currently a sequential sponge.

The first v2 implementation generated every round constant at runtime and measured roughly 26.6 MiB/s. Compile-time constant generation raised it to about 63.6 MiB/s. The current candidate is still 2.5x slower than SHA3-256 and about 70x slower than BLAKE3 on this sample. It therefore does not support a performance-superiority claim.

## Backend comparison

Command:

```console
cargo bench --bench bluebench -- "bluehash-backends" --quick
```

Quick median estimates at 4 KiB:

| Backend | Throughput |
|---|---:|
| Scalar | 33.63 MiB/s |
| SSE2 | 65.40 MiB/s |
| SSE4.1 | 62.41 MiB/s |
| AVX | 54.36 MiB/s |
| AVX2 | 60.73 MiB/s |
| AVX-512F | 62.22 MiB/s |

AVX1 lacks 256-bit integer addition and intentionally uses the SSE2 ARX kernel. AVX-512 evaluates two rails together but pays packing costs. Scalar lane permutations and cross-rail movement limit all wide backends. This result motivates changing the physical state layout or adding multi-message parallelism; it does not justify selecting fewer rounds.

## Avalanche and ablation

Command used for the sample:

```console
cargo run --release --example analysis --features analysis -- 2000 3
```

For each configuration and repetition, 2,000 deterministic 64-byte messages were generated. One input bit was flipped and all 256 output-bit changes were counted. The table averages three independent deterministic seeds.

| Configuration | Mean changed fraction | Max per-bit bias | RMS per-bit bias |
|---|---:|---:|---:|
| 4 rounds | 0.50030 | 0.03750 | 0.01117 |
| 8 rounds | 0.50041 | 0.03167 | 0.01087 |
| 12 rounds | 0.49961 | 0.03383 | 0.01146 |
| 16 rounds | 0.50048 | 0.03367 | 0.01135 |
| 24 rounds | 0.49988 | 0.03167 | 0.01080 |
| no lane permutation | 0.50054 | 0.03283 | 0.01117 |
| no cross braid | 0.25034 | 0.27117 | 0.24978 |
| XOR-only mix | 0.30000 | 0.20600 | 0.20005 |

Interpretation:

- Cross-braiding is necessary in this test. Removing it leaves two isolated halves, and a one-bit input difference changes only about one quarter of the full digest.
- Modular addition is necessary for nonlinear avalanche. The XOR-only variant is linear and visibly biased.
- Removing the final per-rail lane permutation does not fail this particular test because the two cross permutations still move lanes. This means the experiment does not establish that all four final lane permutations are necessary; reduced-round trail analysis is required.
- Four configured rounds already look close to 50% here because initialization, absorption, and finalization each invoke that reduced permutation. A good avalanche number at reduced rounds is not evidence that four rounds are secure.

## Required next experiments

1. Automated differential and linear trail search for reduced rounds, with published bounds and solver inputs.
2. Rotational-XOR, invariant-subspace, fixed-point, slide, meet-in-the-middle, rebound, and algebraic-degree analysis.
3. Much larger strict-avalanche and bit-independence campaigns with confidence intervals and multiple message lengths.
4. Differential fuzzing of every backend against Scalar, including boundary lengths and big test corpora.
5. WASM SIMD128 execution in at least two engines, not only cross-compilation.
6. Full, isolated Criterion runs on multiple CPU families with assembly inspection and hardware counters.
7. Independent third-party cryptanalysis before freezing parameters or test vectors.
