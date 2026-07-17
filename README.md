# BlueHash v2

[中文说明](README-zh.md)

BlueHash v2 is an experimental, SIMD-oriented hash-function research candidate. It replaces the v1 design rather than preserving its digest values.

> **Do not use BlueHash to protect production data.** The construction is new, unaudited, and has no public cryptanalytic track record. Use SHA-256, SHA-3, or BLAKE3 for real systems. The repository now makes measurable research claims only; avalanche tests and benchmarks are not security proofs.

## Why established hashes are trusted

SHA-3 and BLAKE3 are recommended because their structures, specifications, test vectors, security margins, implementations, and cryptanalysis are public. SHA-3 was selected through a multi-year public competition. BLAKE3 descends from publicly analyzed BLAKE/BLAKE2 and has a precise tree construction and heavily tested implementations. Their reputation does not come from looking random or having many operations.

BlueHash v1 did not meet that standard:

- `update(a); update(b)` differed from `update(a || b)`.
- `finalize()` changed the live state, so a second call returned another digest.
- the function named `generate_lwe_noise` was not an LWE problem or reduction; it could not justify a post-quantum claim;
- an input-derived PRNG, floating-point rejection sampling, an AES lookup table, per-round allocation, and Rayon made the construction slow without adding a defensible security argument;
- table lookup contradicted the constant-time claim;
- the old “attack tests” sampled far below the birthday bound and therefore proved essentially nothing.

v2 removes those claims and mechanisms.

## BlueHash-ZK co-synthesis

The optional `zk` feature adds a separate field-native research track. It does not take one fixed permutation and translate it into every circuit. Instead, it exhaustively searches an explicit finite design space over state/rate/capacity, power S-box exponent and placement, full/partial rounds, dense or hybrid linear layers, sponge/fixed compression, and Merkle arity. The objective is an end-to-end Merkle workload containing multiplication, linear-combination, custom-gate, lookup, copy, FFT, FRI-trace, and GPU-memory costs.

Every fresh synthesis output carries a `SecurityCertificate` that distinguishes algebraically proven claims, ideal-model conditional claims, and unresolved cryptanalysis. Before bounded analysis, candidates report interpolation/Gröbner, semi-free-start collision, and independent-review obligations as unresolved, so `production_ready()` returns `false` by construction.

```console
cargo run --release --example zk_synthesize --features zk -- plonk
cargo run --release --example zk_synthesize --features zk -- r1cs
cargo run --release --example zk_synthesize --features zk -- stark
cargo run --release --example zk_analyze --features zk -- target/bluehash-zk-analysis
```

The analysis command emits a canonical attack certificate plus equivalent LP/MILP and OPB/PB-SAT activity models. An exact dynamic program proves the minimum active-S-box count inside that finite branch-number model and stores a replayable witness. It also records formal-degree, Bézout, interpolation-basis, and bounded reduced-round projected-collision results. These artifacts change the differential and finite-search obligations to `Bounded`; they do not prove full differential-hull, Gröbner, collision, or preimage security. The formulas, DP optimality proof, and precise search domain are in [docs/ZK_CO_DESIGN.md](docs/ZK_CO_DESIGN.md#6-reproducible-attack-certificates).

The default BN254 search evaluates 5,760 combinations. On the included profiles, the best weighted candidates differ (`t=4` for PLONK/GPU, `t=8` for R1CS/CPU, and `t=5` for STARK/GPU), while all retain three unresolved obligations. BN254 and BLS12-381 forward/inverse permutation tests and an arkworks generalized-R1CS witness/native equivalence test are included. See [docs/ZK_CO_DESIGN.md](docs/ZK_CO_DESIGN.md) for the proofs, exact cost equations, and scope limits.

## Structure

| Parameter | v2 value |
|---|---:|
| State | 1024 bits: four rails of eight `u32` words |
| Sponge rate | 512 bits / 64 bytes |
| Capacity | 512 bits |
| Permutation | 24-round orthogonal Feistel braid |
| Mixing | addition, XOR, fixed rotations, public constants |
| Padding | `10*1` plus an explicit 128-bit byte length |
| Outputs | 128, 256, or 512 bits, each domain-separated |

Let `A`, `B`, `C`, and `D` be the four 256-bit rails and let `F_r` be the lane-wise ARX map for round `r`. One round is:

```text
B <- B xor F_r,0(A)
D <- D xor F_r,1(C)
A <- A xor F_r,2(pi_D(D))
C <- C xor F_r,3(pi_B(B))
(A, B, C, D) <- independent lane permutations
```

This is a structural proposal called an **orthogonal Feistel braid**: the first half-step updates the odd rails from the even rails, while the second crosses the updated odd rails back into the even rails. It is a permutation because the lane permutations can be undone, then the second pair of XOR updates can be undone, then the first pair. That proves invertibility only, not cryptographic strength or worldwide novelty.

The ARX map for one word is:

```text
u = x + rotl(x, 7) mod 2^32
v = u xor rotl(x, 19)
F(x, c) = (v + c) xor rotl(v + c, 11)
```

Constants are generated at compile time from the public ASCII seed `BLUEHASH` through SplitMix64. They only break symmetry; SplitMix64 is not a security assumption. A symbolic word-dependency test shows that every output word depends on every input word after eight rounds. This is a diffusion sanity check, not a differential or linear bound.

The full mathematical description and reverse-round argument are in [docs/DESIGN.md](docs/DESIGN.md).

## Conditional security target

Under the ideal-permutation heuristic, a 512-bit-capacity sponge has a generic bound of at most `2^256` work. The output length imposes lower bounds:

| Output | Generic collision target | Generic preimage target |
|---|---:|---:|
| 128 bit | `2^64` | `2^128` |
| 256 bit | `2^128` | `2^256` |
| 512 bit | `2^256` | `2^256` (capacity-capped) |

These are design targets conditional on an ideal permutation, not achieved-security claims. In particular, the 128-bit output is unsuitable where adversarial collisions matter. BlueHash no longer claims “quantum resistance”; generic quantum search and future structural attacks must be analyzed separately.

## SIMD backends

All backends produce identical bytes and avoid message-dependent lookup tables or branches in the permutation.

| Backend | Selection | Notes |
|---|---|---|
| Scalar | all targets | reference path |
| SSE2 | x86-64 runtime | 4 x `u32` lanes |
| SSE4.1 | x86-64 runtime | dedicated target, same ARX instruction subset |
| AVX | x86-64 runtime | uses SSE2 integer arithmetic because AVX1 has no 256-bit integer add |
| AVX2 | x86-64 runtime | 8 x `u32` lanes |
| AVX-512F | x86-64 runtime | evaluates two rails in one 16-lane kernel |
| WASM SIMD128 | compile time | enabled with `target-feature=+simd128` |

Runtime detection never executes an unsupported x86 instruction. A forced backend returns `BackendUnavailable` when absent. The current cross-rail permutations remain a performance bottleneck, so wider SIMD is not automatically faster.

## Usage

```rust
use BlueHash::{Backend, BlueHashCore, Digest, DigestSize};

let mut hasher = BlueHashCore::new(DigestSize::Bit256);
hasher.update(b"Hello, ");
hasher.update(b"world!");
let digest = hasher.finalize();

// Reproducible backend-specific execution:
if Backend::Avx2.is_available() {
    let mut avx2 = BlueHashCore::with_backend(DigestSize::Bit256, Backend::Avx2)?;
    avx2.update(b"message");
    assert_eq!(avx2.finalize(), BlueHashCore::hash(DigestSize::Bit256, b"message"));
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

`finalize()` is repeatable and non-destructive. Streaming is invariant under chunk boundaries. Output sizes are domain-separated, so a 128-bit digest is not the prefix of the 256-bit digest.

Published vectors can be regenerated with:

```console
cargo run --release --example vectors
```

For example, BlueHash-v2-256(`"abc"`) is:

```text
ff06e9df89c4d31cf5f088e055d172ff3fc7eb1e62556ba9a70b59e36ef92cd3
```

## Verification and experiments

```console
cargo test --all-targets --features analysis
cargo run --release --example analysis --features analysis -- 10000 3
cargo bench --bench bluebench
```

The analysis command performs deterministic one-bit strict-avalanche experiments for 4/8/12/16/24 rounds and ablates lane permutation, cross-braiding, and modular-addition nonlinearity. The benchmark compares BlueHash-v2-256 with SHA-256, SHA3-256, BLAKE3-256, and Tiger2-192 at 0 B, 32 B, 1 KiB, and 1 MiB, then measures every available backend at 4 KiB.

The committed experiment code is more important than a screenshot. Methodology, the July 17, 2026 local sample, and interpretation are in [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md).

## Current result, not a marketing claim

On the recorded Windows/x86-64 machine, a quick 1 MiB run measured BlueHash-v2-256 at about **63.6 MiB/s**, versus SHA3-256 at **158.6 MiB/s** and BLAKE3 at **4.32 GiB/s**. Therefore v2 currently does **not** meet the requested performance-leadership goal. Precomputed round constants improved the initial v2 implementation from roughly 26.6 MiB/s, but the sequential sponge and scalar lane shuffles still dominate.

Before any security recommendation, the project still needs independent differential, rotational, linear, algebraic-degree, fixed-point, and reduced-round cryptanalysis; stable specification review; fuzzing across streaming boundaries; cross-platform WASM execution tests; and external review. A benchmark win would not remove those requirements.
