# BlueHash-ZK: proof-carrying hash co-synthesis

Status: implementation and research framework, not a production hash standard. The reusable part is the bounded optimizer, parameter transcript, algebraic validator, native permutation, field sponge, and reference constraint adapter. A newly synthesized hash still requires independent cryptanalysis.

## 1. Contribution boundary

BlueHash-ZK does not claim that combining a power S-box, an MDS matrix, and a sponge is itself novel. Those are established components. The structural research contribution attempted here is a **proof-carrying co-synthesis pipeline**:

```text
finite field + security target + workload + backend/hardware costs
                              |
                              v
bounded joint parameter enumeration
                              |
                algebraic/security filters
                              |
                    multi-objective costs
                              |
                              v
Pareto candidates + canonical transcript + proof obligations
```

The optimizer works on the hash parameters and the proof workload together. It does not claim global optimality: it proves completeness only over the Cartesian product explicitly supplied in `DesignSpace`.

Post-quantum and semantic hashing are deliberately not mixed into this construction. For an unkeyed digest, wider output/capacity can state generic classical and quantum search targets, but adding lattice-like “noise” does not create an LWE reduction. A deep-learning semantic hash intentionally maps similar inputs close together and therefore does not satisfy the exact collision/preimage contract of a cryptographic digest. It belongs in a separately authenticated application layer.

## 2. Search variables

For prime field `F_p`, the current space includes:

- state width `t`;
- capacity element count `c = ceil(2s / log2(p))` for target `s` bits;
- rate `r = t-c`;
- power S-box exponent `alpha`;
- full rounds `R_F` and partial rounds `R_P`;
- number `k` of S-boxes in each partial round;
- dense-every-round or dense-full/rank-one-partial linear schedule;
- domain-separated sponge or fixed-arity compression;
- Merkle arity `a` and reference leaf count `N`.

The default space is intentionally small enough to exhaust. Adding a value changes the theorem's finite domain; it does not require changing optimizer code.

Every candidate has a canonical ASCII transcript such as:

```text
BlueHash-ZK-v1;t=4;rate=2;capacity=2;alpha=5;rf=8;rp=22;partial=1;linear=hybrid;mode=sponge;arity=16;digest=2
```

All output-affecting parameters enter both this transcript and the round-constant parameter tag. Cost weights and reference tree size do not affect hash outputs and are excluded. `parameter_id()` is an FNV-1a convenience checksum, not a cryptographic commitment; protocols must compare or commit to the full transcript.

## 3. Algebraic correctness proofs

### 3.1 Power S-box

The nonlinear map is:

```text
S_alpha(x) = x^alpha in F_p.
```

`F_p*` is cyclic of order `p-1`. Exponentiation by `alpha` is a group automorphism exactly when:

```text
gcd(alpha, p-1) = 1.
```

The validator computes `(p-1) mod alpha` directly from the field modulus limbs, checks the gcd and verifies `1 < alpha < p`. The inverse exponent `beta` satisfies:

```text
alpha * beta = 1 mod (p-1).
```

Because `alpha` is a machine-size search parameter but `p` is not, `beta` is constructed with limb multiplication and exact long division; it is never truncated to `u64`. `inverse_permute` executes `x -> x^beta` and is tested on BN254 and BLS12-381.

### 3.2 Dense Cauchy layer

For distinct public elements `x_i`, `y_j`, with `x_i + y_j != 0`, the dense matrix is:

```text
M[i,j] = 1 / (x_i + y_j).
```

The Cauchy determinant is nonzero:

```text
det(M) = product(i<j)(x_j-x_i)(y_j-y_i)
         / product(i,j)(x_i+y_j),
```

up to the conventional sign. The implementation additionally performs Gaussian elimination in the target field and stores the exact inverse matrix. Construction fails on any zero denominator or zero pivot.

### 3.3 Partial-round rank-one layer

The hybrid schedule uses `M_I = I + J` in partial rounds, where `J` is the all-ones matrix:

```text
y_i = x_i + sum_j x_j.
```

`J` has eigenvalue `t` on the all-ones vector and `0` on its orthogonal subspace. Therefore `I+J` has determinant `t+1` and is invertible iff `t+1 != 0` in `F_p`. Its explicit inverse is:

```text
sum_x = sum_i y_i / (t+1)
x_i   = y_i - sum_x.
```

The validator checks the denominator in the instantiated field.

### 3.4 Round and permutation

One round adds public constants, applies bijective S-boxes to all or selected coordinates, and applies an invertible linear layer. Each component is bijective, so their composition is bijective. The round schedule is a composition of rounds and is therefore a permutation. The executable `inverse_permute` reverses the linear layer, S-box, and constants in reverse round order.

This is a correctness proof, not a pseudorandomness proof.

## 4. Hash and compression encoding

`FieldHash` injects the domain into capacity and performs an initialization permutation before absorbing data. It then absorbs `r` field elements per block using field addition. The final block includes a `1` terminator at the first unused rate coordinate, the exact `u64` element length in capacity, and a fixed finalization tag. Finalization works on a state copy and is repeatable.

`FixedArity` compression accepts exactly `a <= r` children, injects the arity-specific Merkle domain and child count into capacity, performs one permutation, and returns the configured digest elements. `Sponge` mode supports arbitrary arity and performs:

```text
P_parent = floor(a/r) + 2
```

permutations, including domain initialization and the mandatory final block.

The encoding is unambiguous before the permutation. Collision resistance of the resulting hash still depends on the permutation behaving ideally and is therefore marked conditional.

## 5. Security certificate

Every feasible candidate contains three classes of claim.

### Proven by the validator

- `gcd(alpha,p-1)=1` and `alpha<p`;
- dense and rank-one linear-layer invertibility;
- round/permutation bijection;
- rate/capacity/output shape;
- exact finite-search and Pareto comparisons.

### Conditional bounds

For output `n` bits and capacity `C` bits, the ideal-permutation sponge targets are:

```text
collision <= min(n/2, C/2)
preimage  <= min(n,   C/2).
```

For `x^alpha`, a nonzero-input differential equation has degree at most `alpha-1`, giving a per-S-box single-transition bound of at most `(alpha-1)/p` under the stated field conditions. A Cauchy MDS layer has branch number `t+1`. Only adjacent full-round pairs are counted; because full rounds are split around the partial section, the conservative active S-box bound is:

```text
A_full >= 2 * floor(R_F / 4) * (t+1).
```

No security credit is assigned to partial rounds. The corresponding single-trail estimate is conditional and does not bound differential hulls.

### Explicitly unresolved

- interpolation and Gröbner-basis attacks;
- algebraic-degree growth through mixed full/partial schedules;
- rebound and semi-free-start collision attacks;
- invariant-subspace and higher-order differential attacks;
- independent public cryptanalysis.

Because unresolved claims remain, `SecurityCertificate::production_ready()` returns `false`. This is deliberate and cannot be changed by lowering backend cost weights.

## 6. Reproducible attack certificates

`analyze_candidate` binds every artifact to both the complete canonical parameter transcript and its convenience ID. The ID is not accepted as a substitute for the transcript. Three deterministic analyzers are currently connected to `SecurityCertificate`.

### 6.1 Truncated differential MILP

Let `z[r,i]` be a binary variable indicating whether coordinate `i` carries a nonzero difference immediately before round `r`; `z[R,*]` is the support after the last linear layer. Every support is nonzero:

```text
sum_i z[r,i] >= 1                       for 0 <= r <= R.
```

The power S-box is a permutation, so a nonzero input difference cannot become zero across that coordinate's S-box. A Cauchy MDS layer has branch number `B=t+1`. For the partial-round layer `I+J`, assume the odd field characteristic is greater than `t`. If the input has weight one, the output has weight `t`; if it has weight at least three, invertibility gives total weight at least four; for weight two, either the input sum is zero and the output still has weight two, or at least two output coordinates are nonzero. A two-coordinate cancellation attains total weight four. Thus its branch number is exactly four. Each round therefore obeys:

```text
sum_i z[r,i] + sum_i z[r+1,i] >= B[r],
B[r] = t+1 for a dense round, and 4 for an I+J round.
```

If `Q[r]` is every lane in a full round and the first `k` lanes in a partial round, the objective is:

```text
minimize A = sum_r sum_(i in Q[r]) z[r,i].
```

This is exported both as MILP file `differential-model.lp` and pseudo-Boolean/SAT file `differential-model.opb`. The in-process verifier solves the same binary model exactly without trusting an external solver. For every possible nonzero mask `m`, let `D_r(m)` be the least objective cost before round `r`. Initially `D_0(m)=0`. The recurrence is:

```text
D_(r+1)(n) = min {
    D_r(m) + wt(m intersect Q[r]) :
    m != 0 and wt(m)+wt(n) >= B[r]
}.
```

The transition constraint depends on `m` only through its weight. A suffix minimum over weights `1..t` therefore evaluates one round in `O(2^t t)` time. Induction on `r` proves that `D_r(m)` is optimal for every ending mask: the base case enumerates all allowed starts, and the recurrence considers exactly every allowed predecessor while adding exactly the current-round objective. Minimizing `D_R` proves the global optimum of this finite MILP model. Stored back-pointers provide a witness, and `DifferentialTrailCertificate::verify` recomputes both optimum and witness.

This proof is deliberately narrow. Branch-number inequalities are necessary support constraints, not sufficient conditions for an actual field-valued trail. The model does not sum differential hulls. The estimate

```text
Pr[one S-box transition] <= (alpha-1)/p
```

comes from the nonzero polynomial `(x+a)^alpha-x^alpha-b`, whose degree is at most `alpha-1`. Multiplying these transition bounds across a fixed-key hash permutation requires an additional independent-transition/Markov-style assumption. Consequently the certificate calls the resulting log-probability conditional; the only unconditional result here is the exact minimum inside the declared support model.

### 6.2 Groebner and interpolation estimates

The algebraic estimator starts every input coordinate at formal degree one. An S-boxed coordinate changes `d_i` to `alpha*d_i`. A dense Cauchy layer, and `I+J` under the same field assumption, gives every output coordinate the maximum incoming formal degree. Saturating integer arithmetic records overflow explicitly.

For the round-equation system, the emitted reference quantities are:

```text
D_formal        = maximum final formal degree,
log2(B_bezout)  = N_sbox * log2(alpha),
log2(M_interp)  = log2 binomial(D_formal+t, t),
D_reg,heuristic = 1 + N_sbox*(alpha-1).
```

`B_bezout` is the classical Bezout product for the nonlinear round equations, `M_interp` is the size of a dense total-degree interpolation basis, and `D_reg,heuristic` is a semi-regular/Macaulay-style reference value. None is a lower bound on Groebner runtime: field equations, sparsity, degree falls, symmetries, elimination order, and hybrid guessing can make an attack much cheaper. Therefore `interpolation_and_grobner` remains `Unresolved` even when its deterministic estimate verifies.

### 6.3 Bounded semi-free-start harness

The current harness fixes one seed-derived capacity/chaining part for every sample and varies only the rate/message part. It defines sample `j`, rate lane `i`, and capacity lane `h` as:

```text
rate[j,i] = F_p(SplitMix64(seed xor (j*C + i))),
capacity[h] = F_p(SplitMix64(seed xor 0x5346535441525400 xor h)),
C = 0x9e3779b97f4a7c15.
```

It runs exactly the configured prefix rounds and compares the configured low-bit projection of output lane zero. A `BTreeMap` makes the first reported projected collision deterministic, and the verifier reruns all configured samples. This is useful for regression testing reduced-round attack code, but a collision in `b` projected bits is not a collision in a field element, digest, or full state. Conversely, finding no projected collision in `q` chosen samples proves only the absence of a collision in that finite set. The corresponding claim becomes `Bounded`, never `Proven`.

### 6.4 Reproduction and default result

```console
cargo run --release --example zk_analyze --features zk -- target/bluehash-zk-analysis
```

The command writes `attack-certificate.txt`, `differential-model.lp`, and `differential-model.opb`. For the default BN254 PLONK/GPU candidate it reports `minimum_active_sboxes=20`; the algebraic and projected-search records are attached, two claims remain unresolved, and `production_ready()` remains false. External MILP or PB/SAT solvers may check the exported models independently, but solver agreement does not expand the theorem beyond this model.

## 7. End-to-end cost model

For one permutation:

```text
N_sbox = R_F*t + R_P*k
```

Power costs use explicit addition-chain counts (`x^3`: 2, `x^5`: 3, `x^7`: 4 multiplications), unless the backend exposes a matching custom power gate. Linear coefficient work is:

```text
L_dense  = (R_F + R_P) * t^2
L_hybrid = R_F*t^2 + R_P*(2t+1).
```

For a tree with `N` leaves and arity `a`:

```text
level_0 = N
level_(i+1) = ceil(level_i/a)
N_internal = sum(i>=1) level_i.
```

Per-parent permutation count is one for valid fixed compression and `floor(a/r)+2` for sponge mode. All permutation counts are multiplied by `N_internal`. The emitted `OperationCounts` includes:

- multiplication constraints;
- linear-combination coefficient operations;
- custom gates;
- lookups;
- copy constraints;
- FFT cells;
- FRI trace cells;
- GPU bytes and 128-byte transaction estimates.

`BackendCostModel` maps those counts into three objectives: prover arithmetic, proof-system rows, and memory traffic. Candidate `A` dominates `B` only if it is no worse in all three and strictly better in at least one. The returned Pareto set is therefore independent of the optional weighted ranking inside that set.

The current power-S-box candidates do not use lookup tables, so their lookup count is zero. The dimension remains explicit for future backend-specific candidate families; a zero count must not be interpreted as lookup support having been benchmarked.

This is an inspectable model, not a claim that the default weights predict every prover. Real backends should replace them with calibrated measurements.

## 8. Reproducible default result

Commands:

```console
cargo run --release --example zk_synthesize --features zk -- plonk
cargo run --release --example zk_synthesize --features zk -- r1cs
cargo run --release --example zk_synthesize --features zk -- stark
```

For BN254, 128-bit target, 16-bit modeled trail margin, and `2^20` Merkle leaves, 5,760 combinations are examined and 2,208 pass the encoded filters. The weighted first candidates are:

| Profile | `t/r/c` | `alpha` | `R_F/R_P/k` | Linear | Mode/arity | Unresolved |
|---|---|---:|---|---|---|---:|
| PLONK/GPU | `4/2/2` | 5 | `8/22/1` | hybrid | sponge/16 | 3 |
| R1CS/CPU | `8/6/2` | 5 | `8/22/1` | hybrid | sponge/16 | 3 |
| STARK/GPU | `5/3/2` | 5 | `8/22/1` | hybrid | sponge/16 | 3 |

This demonstrates backend-sensitive co-optimization. It does not validate the provisional round counts.

## 9. Native and circuit agreement

`R1csPermutation` applies the exact same constants, S-box positions, round schedule, and matrices to arkworks field variables. The test allocates BN254 witnesses, evaluates both native and generalized-R1CS paths, checks constraint satisfaction, compares every output element, and verifies the expected multiplication-constraint count.

PLONK custom gates and STARK AIR generation are not implemented. Their profiles are cost interfaces, not fake circuit backends.

## 10. Production gate

The following components are suitable for engineering reuse after ordinary code review: finite-space enumeration, cost accounting, canonical parameter transcript, matrix/S-box validation, inverse implementation, and native/R1CS differential tests.

The synthesized hash instances are **not production-ready**. Freezing one requires at minimum:

1. a published stable specification and canonical field-element encoding;
2. solver-backed reduced-round differential/linear/algebraic searches with artifacts;
3. dedicated interpolation, Gröbner, invariant, rebound, and semi-free-start analysis;
4. independent review and a public response period;
5. concrete PLONK/AIR backends benchmarked on the claimed hardware;
6. fixed test vectors and protocol domain assignments;
7. no parameter change after review begins without restarting analysis.
