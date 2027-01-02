//! CRC-32C.

const TABLE: [u32; 256] = {
    let mut t = [0; 256];
    let mut i = 0;
    while i < 256 {
        let (mut c, mut k) = (i as u32, 0);
        while k < 8 {
            c = if c & 1 != 0 { c >> 1 ^ 0x82f6_3b78 } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};
fn crc_soft(mut c: u32, b: &[u8]) -> u32 {
    for &x in b {
        c = c >> 8 ^ TABLE[(c as u8 ^ x) as usize];
    }
    c
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc_hard(c: u32, b: &[u8]) -> u32 {
    use std::arch::x86_64::*;
    let (chunks, remainder) = b.as_chunks::<8>();
    let c = chunks.iter().fold(c as u64, |c, w| _mm_crc32_u64(c, u64::from_le_bytes(*w)));
    remainder.iter().fold(c as u32, |c, &x| _mm_crc32_u8(c, x))
}
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn crc_hard(c: u32, b: &[u8]) -> u32 {
    use std::arch::aarch64::*;
    let (chunks, remainder) = b.as_chunks::<8>();
    let c = chunks.iter().fold(c, |c, w| __crc32cd(c, u64::from_le_bytes(*w)));
    remainder.iter().fold(c, |c, &x| __crc32cb(c, x))
}
/// CRC-32C. `crc32c(crc32c(0, a), b)` is the checksum of `a` followed by `b`.
pub fn crc32c(crc: u32, b: &[u8]) -> u32 {
    // The control PK_CRCBLIND, as in shared.rs.
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("sse4.2") || crate::shared::blind() {
        // SAFETY: the feature was just detected.
        return !unsafe { crc_hard(!crc, b) };
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("crc") {
        // SAFETY: the feature was just detected.
        return !unsafe { crc_hard(!crc, b) };
    }
    !crc_soft(!crc, b)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crc_vectors_and_agreement() {
        assert_eq!(crc32c(0, b"123456789"), 0xe306_9283);
        assert_eq!(crc32c(crc32c(0, b"1234"), b"56789"), 0xe306_9283);
        let d: Vec<u8> = (0..5000u32).map(|i| (i * 7 + i / 13) as u8).collect();
        for n in [0, 1, 7, 8, 9, 4096, 5000] {
            assert_eq!(crc32c(0, &d[..n]), !crc_soft(!0, &d[..n]));
        }
    }
}
