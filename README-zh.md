# BlueHash v2

[English](README.md)

BlueHash v2 是一个面向 SIMD 的实验性哈希函数候选方案。它替换 v1 结构，因此不会保留 v1 摘要值。

> **不要把 BlueHash 用于生产环境的安全数据。** 这是一个未经充分公开密码分析、未经独立审计的新结构。真实系统应使用 SHA-256、SHA-3 或 BLAKE3。本项目现在只陈述可以复现的研究结果；雪崩测试和 Benchmark 都不是安全证明。

## 为什么 SHA-3、BLAKE3 会被推崇

它们的结构、规范、测试向量、安全余量、实现和公开分析都可以检查。SHA-3 经历了多年公开竞赛；BLAKE3 延续了经过公开分析的 BLAKE/BLAKE2 系列，并给出了精确的树结构和大量跨平台测试。可信度来自长期公开审查，而不是“操作很多”“输出看起来随机”。

BlueHash v1 存在根本问题：

- `update(a); update(b)` 与 `update(a || b)` 的结果不同；
- `finalize()` 会继续修改状态，第二次调用得到另一个摘要；
- `generate_lwe_noise` 并不是 LWE 问题或安全归约，不能支持所谓抗量子结论；
- 输入派生 PRNG、浮点拒绝采样、AES 查表、每轮分配和 Rayon 带来高成本，却没有可辩护的安全收益；
- 查表行为与“恒定时间”声明相矛盾；
- 原有“攻击测试”远未达到生日界，只能说明小样本中没有偶然重复。

v2 已删除这些机制和不成立的声明。

## BlueHash-ZK 协同综合器

可选 `zk` feature 提供独立的有限域原生研究路线。它不是先固定一个置换，再强行翻译到所有电路；综合器会在明确且有限的搜索空间中联合枚举状态/rate/capacity、幂 S-box 指数与位置、full/partial rounds、Dense/Hybrid 线性层、Sponge/固定压缩模式和 Merkle 分叉度。目标函数计算完整 Merkle 工作负载，包含乘法、线性组合、自定义门、lookup、copy constraint、FFT、FRI trace 和 GPU 访存。

每个新综合结果都携带 `SecurityCertificate`，严格区分代数上已证明、依赖理想模型的条件结论和未解决密码分析。在运行有界分析前，插值/Gröbner、半自由起点碰撞和独立公开审查都标为 `Unresolved`，因此 `production_ready()` 必然返回 `false`。

```console
cargo run --release --example zk_synthesize --features zk -- plonk
cargo run --release --example zk_synthesize --features zk -- r1cs
cargo run --release --example zk_synthesize --features zk -- stark
cargo run --release --example zk_analyze --features zk -- target/bluehash-zk-analysis
```

默认 BN254 搜索检查 5,760 个组合。在内置成本配置下，加权最优结果分别为 PLONK/GPU 的 `t=4`、R1CS/CPU 的 `t=8` 和 STARK/GPU 的 `t=5`，但三者均保留 3 项未解决义务。项目包含 BN254/BLS12-381 正逆置换测试，以及 arkworks 广义 R1CS witness 与原生输出一致性测试。严格推导、成本公式与适用边界见 [docs/ZK_CO_DESIGN.md](docs/ZK_CO_DESIGN.md)。

### 可复现攻击证书与数学边界

`zk_analyze` 会输出规范化攻击证书，以及等价的 LP/MILP 与 OPB/PB-SAT 差分活跃模型。对第 `r` 轮输入支持集使用二进制变量 `z[r,i]`。Cauchy MDS 层满足分支数 `t+1`；在奇素数特征大于 `t` 时，`I+J` 层的分支数为 4。因此模型约束为 `wt(z[r])+wt(z[r+1]) >= B[r]`，目标是最小化 full round 全部 S-box 与 partial round 前 `k` 个 S-box 的活跃次数。程序对全部非零掩码执行精确动态规划并保存反向指针；递推枚举每个允许前驱，故归纳法证明结果是该有限截断模型内的全局最优值。

这个结论不是完整哈希安全证明：分支数约束只是实际差分轨迹的必要条件，不处理 differential hull；把单个 `x^alpha` 的 `(alpha-1)/p` 上界跨轮相乘还需要独立转移假设。Gröbner/插值模块只计算形式次数、Bézout 数、稠密插值单项式数和半正则度启发值，这些不是攻击复杂度下界，因此该项继续保持 `Unresolved`。半自由起点工具只穷举规范给定的有限起始状态，并比较减轮输出的低位投影；它只能得到 `Bounded`，不能证明完整摘要无碰撞。

默认 BN254/PLONK 候选的模型最小活跃 S-box 数为 20。附加证据后仍有 Gröbner/插值安全与独立公开审查两项 `Unresolved`，所以 `production_ready()` 仍为 `false`。完整公式、`I+J` 分支数证明、DP 最优性证明和搜索域定义见 [docs/ZK_CO_DESIGN.md](docs/ZK_CO_DESIGN.md#6-reproducible-attack-certificates)。

## v2 结构

| 参数 | 数值 |
|---|---:|
| 状态 | 1024 位：4 条轨道，每条 8 个 `u32` |
| Sponge rate | 512 位 / 64 字节 |
| Capacity | 512 位 |
| 置换 | 24 轮正交 Feistel 编织结构 |
| 混合操作 | 模加、异或、固定旋转、公开常量 |
| 填充 | `10*1`，另注入 128 位字节长度 |
| 输出 | 128/256/512 位，分别进行域分离 |

设四条 256 位轨道为 `A、B、C、D`，`F_r` 是第 `r` 轮逐 lane ARX 映射：

```text
B <- B xor F_r,0(A)
D <- D xor F_r,1(C)
A <- A xor F_r,2(pi_D(D))
C <- C xor F_r,3(pi_B(B))
(A, B, C, D) <- 各轨道独立 lane 置换
```

这一候选结构称为**正交 Feistel 编织**：前半步由偶数轨驱动奇数轨，后半步把已经更新的奇数轨交叉反馈到偶数轨。逆变换可以先撤销 lane 置换，再撤销第二组 XOR 更新，最后撤销第一组，因此每一轮都是双射。这个论证只证明“它是置换”，不证明密码强度，也不能保证全球范围内不存在相似先前设计。

单字 ARX 映射为：

```text
u = x + rotl(x, 7) mod 2^32
v = u xor rotl(x, 19)
F(x, c) = (v + c) xor rotl(v + c, 11)
```

轮常量由公开 ASCII 种子 `BLUEHASH` 经 SplitMix64 在编译期生成，只用于破坏对称性，不把 SplitMix64 当作安全假设。符号字依赖测试显示 8 轮后每个输出字都依赖全部 32 个输入字；这只是扩散检查，不是差分界或线性界。

完整数学描述见 [docs/DESIGN.md](docs/DESIGN.md)。

## 条件安全目标

在理想置换启发式假设下，512 位 capacity 把通用攻击上限限制在 `2^256` 量级；输出长度还会给出更低的界：

| 输出 | 通用碰撞目标 | 通用原像目标 |
|---|---:|---:|
| 128 位 | `2^64` | `2^128` |
| 256 位 | `2^128` | `2^256` |
| 512 位 | `2^256` | `2^256`（受 capacity 限制） |

这些只是建立在理想置换假设上的设计目标，并非已经达到的安全结论。128 位输出不适合存在恶意碰撞的场景。v2 不再宣称“抗量子”；通用量子搜索和结构性量子攻击需要单独分析。

## SIMD 支持

所有后端必须输出完全相同的字节，置换内部没有依赖消息内容的查表和分支。

| 后端 | 选择方式 | 实现说明 |
|---|---|---|
| Scalar | 所有平台 | 参考实现 |
| SSE2 | x86-64 运行时 | 4 个 `u32` lane |
| SSE4.1 | x86-64 运行时 | 独立 target，ARX 使用相同指令子集 |
| AVX | x86-64 运行时 | AVX1 没有 256 位整数加法，因此整数核使用 SSE2 |
| AVX2 | x86-64 运行时 | 8 个 `u32` lane |
| AVX-512F | x86-64 运行时 | 一个 16-lane 内核同时处理两条轨道 |
| WASM SIMD128 | 编译时 | 使用 `target-feature=+simd128` |

x86 运行时检测不会执行 CPU 不支持的指令。强制指定不可用后端会返回 `BackendUnavailable`。当前跨轨 lane 重排仍是瓶颈，因此寄存器更宽并不必然更快。

## 使用

```rust
use BlueHash::{Backend, BlueHashCore, Digest, DigestSize};

let mut hasher = BlueHashCore::new(DigestSize::Bit256);
hasher.update(b"Hello, ");
hasher.update(b"world!");
let digest = hasher.finalize();

if Backend::Avx2.is_available() {
    let mut avx2 = BlueHashCore::with_backend(DigestSize::Bit256, Backend::Avx2)?;
    avx2.update(b"message");
    assert_eq!(avx2.finalize(), BlueHashCore::hash(DigestSize::Bit256, b"message"));
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

`finalize()` 可重复调用且不会破坏状态；任意输入分片方式得到相同结果；不同输出长度使用不同域，因此 128 位摘要不是 256 位摘要的前缀。

生成公开测试向量：

```console
cargo run --release --example vectors
```

BlueHash-v2-256(`"abc"`)：

```text
ff06e9df89c4d31cf5f088e055d172ff3fc7eb1e62556ba9a70b59e36ef92cd3
```

## 测试、消融和对比实验

```console
cargo test --all-targets --features analysis
cargo run --release --example analysis --features analysis -- 10000 3
cargo bench --bench bluebench
```

消融程序以确定性数据做单输入位翻转，比较 4/8/12/16/24 轮，并分别移除 lane 置换、跨轨编织和模加非线性。Benchmark 在 0 B、32 B、1 KiB、1 MiB 下比较 BlueHash-v2-256、SHA-256、SHA3-256、BLAKE3-256、Tiger2-192，并单独测量当前机器可用的各 SIMD 后端。

实验方法、2026-07-17 本机样本和解释见 [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md)。代码和复现命令比截图更重要。

## 当前结果，不是宣传结论

本次 Windows/x86-64 快速实验中，1 MiB 输入的 BlueHash-v2-256 约为 **63.6 MiB/s**，SHA3-256 约 **158.6 MiB/s**，BLAKE3 约 **4.32 GiB/s**。所以 v2 **尚未达到**“性能领先”的目标。把轮常量改成编译期预计算后，v2 从最初约 26.6 MiB/s 提升到约 63.6 MiB/s，但顺序 sponge 和标量 lane 重排仍占主要成本。

在给出任何安全推荐之前，仍然必须完成独立的差分、旋转、线性、代数次数、不动点和减轮分析，稳定规范审查，流式边界 fuzz，WASM 实机测试以及外部评审。即使未来 Benchmark 领先，也不能替代这些工作。
