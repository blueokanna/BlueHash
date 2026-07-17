# BlueHash v2 design note

Status: research draft, version 2, July 2026. This document specifies the code in `src/`; it is not a claim of standardization or security.

## 1. State and notation

The permutation state is `S = (A, B, C, D)`, where every rail is an element of `(Z / 2^32 Z)^8`. Words and message bytes use little-endian encoding. `ROTL_k` denotes a 32-bit rotation and all additions are modulo `2^32`.

For round `r`, branch `j`, and lane `i`, the public constant is:

```text
index = 32*r + 8*j + i
c[r,j,i] = low32(SplitMix64(0x424c554548415348
                            xor index*0xd1b54a32d192ed03))
```

The seed is ASCII `BLUEHASH`. Constants are compiled into the binary. They are not secret and are not intended to behave as a PRF.

## 2. Word map

For word `x` and constant `c`:

```text
u = x + ROTL_7(x)
v = u xor ROTL_19(x)
w = v + c
F(x, c) = w xor ROTL_11(w)
```

Addition supplies carry-based algebraic nonlinearity. The rotations were selected to be distinct, odd, and to cross byte/half-word boundaries; this is an engineering rationale, not an optimized differential proof. `F` itself does not need to be invertible because it is used inside Feistel XOR updates.

## 3. Orthogonal Feistel-braid round

`F_r,j(X)` applies `F` independently to the eight lanes of `X` using constants `c[r,j,*]`. Let `pi_B`, `pi_D`, and `rho_A..rho_D` be the fixed lane permutations in `src/permutation.rs`.

```text
B1 = B0 xor F_r,0(A0)
D1 = D0 xor F_r,1(C0)
A1 = A0 xor F_r,2(pi_D(D1))
C1 = C0 xor F_r,3(pi_B(B1))
A2 = rho_A(A1)
B2 = rho_B(B1)
C2 = rho_C(C1)
D2 = rho_D(D1)
```

The structure is “orthogonal” because the first pair of updates runs even-to-odd and the second runs odd-to-even. It is “braided” because the second pair crosses `D -> A` and `B -> C`, preventing two independent two-rail Feistel networks.

### Invertibility

Given `(A2,B2,C2,D2)`:

1. apply `rho_A^-1..rho_D^-1` to recover `(A1,B1,C1,D1)`;
2. compute `A0 = A1 xor F_r,2(pi_D(D1))` and `C0 = C1 xor F_r,3(pi_B(B1))`;
3. compute `B0 = B1 xor F_r,0(A0)` and `D0 = D1 xor F_r,1(C0)`.

Every operation is uniquely reversed, so the round and its 24-round composition are permutations. No assumption about `F` is required for this proof.

### Diffusion

A conservative word-dependency model treats each `F` output as depending on its input word. The executable unit test propagates 32 symbolic dependency masks through the exact braid and lane permutations. All 32 output words cover all 32 input masks after eight rounds. The production permutation uses 24 rounds, a factor-three margin over this word-level threshold.

This model does not measure bit-level avalanche, differential probability, linear correlation, rotational trails, algebraic degree, or rebound attacks. Those remain open research tasks.

## 4. Hash mode

The hash uses a sponge-like mode with a 1024-bit state, 512-bit rate (`A || B`), and 512-bit capacity (`C || D`). Initialization starts from 32 public words derived from the same transparent seed, injects the `BLH2` IV tag, output-size domain, rate, and round count, then permutes.

Each complete 64-byte message block is XORed into `A || B`; an absorption frame is injected into the capacity before a permutation. Finalization always absorbs one final block:

```text
final[remainder_length] xor= 0x01
final[63]               xor= 0x80
```

The 128-bit little-endian byte length is injected into capacity rail `C`. The finalization tag, output-size domain, and round count are injected into `D`, followed by a permutation. Up to 64 output bytes are read from `A || B`; no second squeeze is needed.

Initialization, absorption, and finalization tags prevent the same state transition from being interpreted in different protocol roles. Output-size domains prevent prefix relationships between digest variants.

## 5. Idealized bounds and limitations

If the permutation behaved ideally, capacity 512 would support at most 256-bit generic sponge security. The intended classical targets are collision/preimage: 64/128 for the 128-bit output, 128/256 for 256-bit, and 256/256 for 512-bit. These are ceilings under a heuristic model.

There is currently no proof that the proposed permutation is indistinguishable from random, no wide-trail bound, no published reduced-round cryptanalysis, and no independent review. The 24-round choice is provisional. The design must not be described as post-quantum secure merely because its output is wide.

## 6. Implementation contract

- Scalar is the reference output.
- SSE2, SSE4.1, AVX, AVX2, AVX-512F, and WASM SIMD128 must match it bit-for-bit.
- Dispatch checks CPU/OS feature availability before entering a target-feature function.
- Permutation control flow and memory access do not depend on message contents.
- Streaming chunk boundaries do not affect the digest.
- Finalization is repeatable and non-destructive.

The implementation has not undergone a formal constant-time audit. Length, selected digest size, and backend are treated as public.
