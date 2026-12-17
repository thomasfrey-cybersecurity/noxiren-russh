#[cfg(all(
    feature = "_bench",
    any(feature = "cipher-aes-ctr", feature = "cipher-aes-cbc")
))]
criterion::criterion_group!(
    benches,
    russh::cipher::benchmark::bench,
    russh::cipher::benchmark::bench_macs
);
#[cfg(all(
    feature = "_bench",
    not(any(feature = "cipher-aes-ctr", feature = "cipher-aes-cbc"))
))]
criterion::criterion_group!(benches, russh::cipher::benchmark::bench);
#[cfg(feature = "_bench")]
criterion::criterion_main!(benches);

#[cfg(not(feature = "_bench"))]
fn main() {}
