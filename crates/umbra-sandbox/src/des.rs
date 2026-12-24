//! DES and triple DES (EDE), decryption only in use: older Firefox profiles keep their keys and
//! saved logins encrypted with triple DES. No maintained crate is available offline here, so the
//! cipher is written out from FIPS 46-3 and checked against its published test vectors.

// Blocks are read with chunks_exact, which works on every supported Rust version.
#![allow(clippy::chunks_exact_to_as_chunks)]

const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3,
    60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
    29, 21, 13, 5, 28, 20, 12, 4,
];
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41,
    52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const S: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1,
        7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14,
        12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8,
        7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12,
        1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13,
        8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2,
        13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15,
        10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

/// Picks bits of `input` (`width` bits wide, numbered from 1 at the most significant end) in the
/// order `table` gives.
fn permute(input: u64, width: u32, table: &[u8]) -> u64 {
    table
        .iter()
        .fold(0, |out, &pos| (out << 1) | ((input >> (width - pos as u32)) & 1))
}

/// One DES key: its 16 round keys.
pub struct Des {
    round_keys: [u64; 16],
}

impl Des {
    pub fn new(key: [u8; 8]) -> Self {
        let permuted = permute(u64::from_be_bytes(key), 64, &PC1);
        let mask = (1u64 << 28) - 1;
        let (mut c, mut d) = (permuted >> 28, permuted & mask);
        let mut round_keys = [0u64; 16];
        for (round, shift) in SHIFTS.iter().enumerate() {
            c = ((c << shift) | (c >> (28 - shift))) & mask;
            d = ((d << shift) | (d >> (28 - shift))) & mask;
            round_keys[round] = permute((c << 28) | d, 56, &PC2);
        }
        Self { round_keys }
    }

    fn feistel(half: u64, key: u64) -> u64 {
        let mixed = permute(half, 32, &E) ^ key;
        let mut out = 0u64;
        for (index, sbox) in S.iter().enumerate() {
            let six = (mixed >> (42 - 6 * index)) & 0x3F;
            let row = ((six & 0x20) >> 4) | (six & 1);
            let column = (six >> 1) & 0xF;
            out = (out << 4) | u64::from(sbox[(row * 16 + column) as usize]);
        }
        permute(out, 32, &P)
    }

    fn crypt(&self, block: u64, decrypt: bool) -> u64 {
        let permuted = permute(block, 64, &IP);
        let (mut left, mut right) = (permuted >> 32, permuted & 0xFFFF_FFFF);
        for round in 0..16 {
            let key = self.round_keys[if decrypt { 15 - round } else { round }];
            let next = left ^ Self::feistel(right, key);
            left = right;
            right = next;
        }
        permute((right << 32) | left, 64, &FP)
    }

    pub fn encrypt_block(&self, block: u64) -> u64 {
        self.crypt(block, false)
    }

    pub fn decrypt_block(&self, block: u64) -> u64 {
        self.crypt(block, true)
    }
}

/// Triple DES in the EDE form, with a 24-byte key.
pub struct TripleDes([Des; 3]);

impl TripleDes {
    pub fn new(key: &[u8; 24]) -> Self {
        let part = |i: usize| {
            let mut k = [0u8; 8];
            k.copy_from_slice(&key[i * 8..i * 8 + 8]);
            Des::new(k)
        };
        Self([part(0), part(1), part(2)])
    }

    #[cfg(test)]
    pub fn encrypt_block(&self, block: u64) -> u64 {
        let [a, b, c] = &self.0;
        c.encrypt_block(b.decrypt_block(a.encrypt_block(block)))
    }

    pub fn decrypt_block(&self, block: u64) -> u64 {
        let [a, b, c] = &self.0;
        a.decrypt_block(b.encrypt_block(c.decrypt_block(block)))
    }

    /// CBC decryption; `data` must be whole 8-byte blocks. Padding is left in place.
    pub fn decrypt_cbc(&self, iv: [u8; 8], data: &[u8]) -> Result<Vec<u8>, String> {
        if data.is_empty() || !data.len().is_multiple_of(8) {
            return Err(t!("date 3DES de lungime greșită").into());
        }
        let mut previous = u64::from_be_bytes(iv);
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.chunks_exact(8) {
            let block = u64::from_be_bytes(chunk.try_into().unwrap_or_default());
            out.extend_from_slice(&(self.decrypt_block(block) ^ previous).to_be_bytes());
            previous = block;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn des_matches_the_classic_example() {
        let des = Des::new(0x1334_5779_9BBC_DFF1u64.to_be_bytes());
        assert_eq!(des.encrypt_block(0x0123_4567_89AB_CDEF), 0x85E8_1354_0F0A_B405);
        assert_eq!(des.decrypt_block(0x85E8_1354_0F0A_B405), 0x0123_4567_89AB_CDEF);
    }

    #[test]
    fn triple_des_matches_nist_sp_800_67() {
        let mut key = [0u8; 24];
        key[..8].copy_from_slice(&0x0123_4567_89AB_CDEFu64.to_be_bytes());
        key[8..16].copy_from_slice(&0x2345_6789_ABCD_EF01u64.to_be_bytes());
        key[16..].copy_from_slice(&0x4567_89AB_CDEF_0123u64.to_be_bytes());
        let tdes = TripleDes::new(&key);
        let plain = b"The qufck brown fox jump";
        let cipher: [u64; 3] = [0xA826_FD8C_E53B_855F, 0xCCE2_1C81_1225_6FE6, 0x68D5_C05D_D9B6_B900];
        for (chunk, expected) in plain.chunks_exact(8).zip(cipher) {
            let block = u64::from_be_bytes(chunk.try_into().unwrap());
            assert_eq!(tdes.encrypt_block(block), expected);
            assert_eq!(tdes.decrypt_block(expected), block);
        }
    }

    #[test]
    fn cbc_undoes_chaining() {
        let key = [7u8; 24];
        let tdes = TripleDes::new(&key);
        let iv = [1u8; 8];
        let plain = *b"sixteen byte msg";
        // Encrypt by hand in CBC.
        let mut previous = u64::from_be_bytes(iv);
        let mut data = Vec::new();
        for chunk in plain.chunks_exact(8) {
            let block = u64::from_be_bytes(chunk.try_into().unwrap()) ^ previous;
            previous = tdes.encrypt_block(block);
            data.extend_from_slice(&previous.to_be_bytes());
        }
        assert_eq!(tdes.decrypt_cbc(iv, &data).unwrap(), plain);
    }
}
