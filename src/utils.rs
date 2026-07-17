//! Byte conversion helpers shared by the absorption and squeeze paths.

#[inline]
pub(crate) fn read_u32_le(bytes: &[u8]) -> u32 {
    let mut word = [0u8; 4];
    word.copy_from_slice(bytes);
    u32::from_le_bytes(word)
}

#[inline]
pub(crate) fn write_u32_le(word: u32, output: &mut [u8]) {
    output.copy_from_slice(&word.to_le_bytes());
}
