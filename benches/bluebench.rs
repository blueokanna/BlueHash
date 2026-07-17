use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use sha2::{Digest as RustCryptoDigest, Sha256};
use sha3::Sha3_256;
use tiger::Tiger2;
use BlueHash::{Backend, BlueHashCore, Digest as BlueDigest, DigestSize};

fn bluehash256(data: &[u8]) -> Vec<u8> {
    let mut hasher = BlueHashCore::new(DigestSize::Bit256);
    hasher.update(data);
    hasher.finalize()
}

fn comparison(c: &mut Criterion) {
    let mut group = c.benchmark_group("digest-throughput");
    for size in [0usize, 32, 1024, 1024 * 1024] {
        let input: Vec<u8> = (0..size)
            .map(|index| (index.wrapping_mul(131)) as u8)
            .collect();
        group.throughput(Throughput::Bytes(size as u64));

        group.bench_with_input(
            BenchmarkId::new("BlueHash-v2-256", size),
            &input,
            |b, data| {
                b.iter(|| black_box(bluehash256(black_box(data))));
            },
        );
        group.bench_with_input(BenchmarkId::new("SHA-256", size), &input, |b, data| {
            b.iter(|| black_box(Sha256::digest(black_box(data))));
        });
        group.bench_with_input(BenchmarkId::new("SHA3-256", size), &input, |b, data| {
            b.iter(|| black_box(Sha3_256::digest(black_box(data))));
        });
        group.bench_with_input(BenchmarkId::new("BLAKE3-256", size), &input, |b, data| {
            b.iter(|| black_box(blake3::hash(black_box(data))));
        });
        group.bench_with_input(BenchmarkId::new("Tiger2-192", size), &input, |b, data| {
            b.iter(|| black_box(Tiger2::digest(black_box(data))));
        });
    }
    group.finish();
}

fn backend_comparison(c: &mut Criterion) {
    let input = vec![0x5au8; 4096];
    let mut group = c.benchmark_group("bluehash-backends-4KiB");
    group.throughput(Throughput::Bytes(input.len() as u64));

    for backend in [
        Backend::Scalar,
        Backend::Sse2,
        Backend::Sse41,
        Backend::Avx,
        Backend::Avx2,
        Backend::Avx512,
        Backend::WasmSimd128,
    ] {
        if !backend.is_available() {
            continue;
        }
        group.bench_function(backend.to_string(), |b| {
            b.iter(|| {
                let mut hasher = BlueHashCore::with_backend(DigestSize::Bit256, backend).unwrap();
                hasher.update(black_box(&input));
                black_box(hasher.finalize())
            });
        });
    }
    group.finish();
}

criterion_group!(benches, comparison, backend_comparison);
criterion_main!(benches);
