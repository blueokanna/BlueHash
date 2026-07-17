use BlueHash::{BlueHashCore, DigestSize};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn main() {
    for message in [b"".as_slice(), b"abc", b"BlueHash v2"] {
        println!("message={:?}", String::from_utf8_lossy(message));
        for size in [DigestSize::Bit128, DigestSize::Bit256, DigestSize::Bit512] {
            println!("  {size:?}: {}", hex(&BlueHashCore::hash(size, message)));
        }
    }
}
