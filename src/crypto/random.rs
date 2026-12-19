//! Random-byte helpers for syscalls, execve and boot identifiers.

use kernel_core::rand as csprng;

/// Fill `buffer` from the kernel CSPRNG, returning `false` before the DRBG
/// has accumulated enough entropy for normal requests.
pub fn fill_random(buffer: &mut [u8]) -> bool {
    csprng::fill_bytes(buffer)
}

/// Fill `buffer` even before full entropy credit is available.
pub fn fill_random_insecure(buffer: &mut [u8]) {
    csprng::fill_bytes_insecure(buffer);
}

/// Mix boot-time entropy into the CSPRNG.
pub fn mix_entropy(bytes: &[u8], credit_bits: u32) {
    csprng::add_entropy(bytes, credit_bits);
}

/// Attempt to mix fresh hardware entropy (RDRAND/RDSEED) into the CSPRNG.
pub fn seed_from_hardware() -> bool {
    csprng::seed_from_hardware()
}

/// 16 bytes for the ELF `AT_RANDOM` auxiliary vector entry.
///
/// Falls back to the uncredited DRBG stream only when no entropy credit is
/// available yet; in normal boot the hardware/virtio/boot seeding happens
/// before the first `execve`.
pub fn at_random() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    if !fill_random(&mut bytes) {
        fill_random_insecure(&mut bytes);
    }
    bytes
}

/// Generate a random version-4 UUID in network byte order.
pub fn random_uuid_v4() -> [u8; 16] {
    let mut bytes = at_random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

/// Format 16 bytes as a lowercase hyphenated UUID.
pub fn format_uuid(bytes: &[u8; 16]) -> alloc::string::String {
    use alloc::string::String;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_random_bytes_are_not_all_zero_or_equal() {
        let first = at_random();
        let second = at_random();
        assert_ne!(first, second);
        assert_ne!(first, [0u8; 16]);
    }

    #[test]
    fn uuid_has_v4_version_and_variant_bits() {
        let uuid = random_uuid_v4();
        assert_eq!(uuid[6] & 0xf0, 0x40);
        assert_eq!(uuid[8] & 0xc0, 0x80);
        let text = format_uuid(&uuid);
        assert_eq!(text.len(), 36);
        assert_eq!(text.as_bytes()[8], b'-');
        assert_eq!(text.as_bytes()[13], b'-');
    }
}
