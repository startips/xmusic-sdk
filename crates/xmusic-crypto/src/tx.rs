use crate::{b64_encode, from_hex, sha1_hex, zlib_inflate};

pub struct TxCrypto;

impl TxCrypto {
    const PART_1_INDEXES: [usize; 8] = [23, 14, 6, 36, 16, 40, 7, 19];
    const PART_2_INDEXES: [usize; 8] = [16, 1, 32, 12, 19, 27, 8, 5];
    const SCRAMBLE_VALUES: [u8; 20] = [
        89, 39, 179, 150, 218, 82, 58, 252, 177, 52, 186, 123, 120, 64, 242, 133, 143, 161, 121,
        179,
    ];

    pub fn zzc_sign(text: &str) -> String {
        let hash = sha1_hex(text.as_bytes());
        let h_bytes = hash.as_bytes();
        let mut part1 = String::with_capacity(8);
        for idx in Self::PART_1_INDEXES {
            if idx < h_bytes.len() {
                part1.push(h_bytes[idx] as char);
            }
        }
        let mut part2 = String::with_capacity(8);
        for idx in Self::PART_2_INDEXES {
            if idx < h_bytes.len() {
                part2.push(h_bytes[idx] as char);
            }
        }
        let mut part3 = [0u8; 20];
        for i in 0..20 {
            let byte_val = u8::from_str_radix(&hash[i * 2..i * 2 + 2], 16).unwrap_or(0);
            part3[i] = Self::SCRAMBLE_VALUES[i] ^ byte_val;
        }
        let b64_part: String = b64_encode(&part3)
            .chars()
            .filter(|&c| c != '\\' && c != '/' && c != '+' && c != '=')
            .collect();
        format!("zzc{part1}{b64_part}{part2}").to_ascii_lowercase()
    }
}

/// 1:1 port of QQ Music's non-standard DES S-box (`S2[23]=15`, `S4[53]=10`).
pub struct QrcDecoder;

impl QrcDecoder {
    const DES_ENCRYPT: u8 = 1;
    const DES_DECRYPT: u8 = 0;

    const SBOX: [[u32; 64]; 8] = [
        [
            14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6,
            12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2,
            4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
        ],
        [
            15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 15, 12, 0,
            1, 10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1,
            3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
        ],
        [
            10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8,
            5, 14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13,
            0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
        ],
        [
            7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7,
            2, 12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6,
            10, 10, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
        ],
        [
            2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0,
            15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7,
            1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
        ],
        [
            12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1,
            13, 14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12,
            9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
        ],
        [
            4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3,
            5, 12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8,
            1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
        ],
        [
            13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5,
            6, 11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7,
            4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
        ],
    ];

    const KEY_RND_SHIFT: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
    const KEY_PERM_C: [usize; 28] = [
        56, 48, 40, 32, 24, 16, 8, 0, 57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2,
        59, 51, 43, 35,
    ];
    const KEY_PERM_D: [usize; 28] = [
        62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 60, 52, 44, 36, 28, 20, 12,
        4, 27, 19, 11, 3,
    ];
    const KEY_COMPRESSION: [u32; 48] = [
        13, 16, 10, 23, 0, 4, 2, 27, 14, 5, 20, 9, 22, 18, 11, 3, 25, 7, 15, 6, 26, 19, 12, 1, 40,
        51, 30, 36, 46, 54, 29, 39, 50, 44, 32, 47, 43, 48, 38, 55, 33, 52, 45, 41, 49, 35, 28, 31,
    ];
    const QRC_KEY: [u8; 24] = [
        0x21, 0x40, 0x23, 0x29, 0x28, 0x2a, 0x24, 0x25, 0x31, 0x32, 0x33, 0x5a, 0x58, 0x43, 0x21,
        0x40, 0x21, 0x40, 0x23, 0x29, 0x28, 0x4e, 0x48, 0x4c,
    ];

    #[inline]
    fn bitnum(a: &[u8], off: usize, b: usize, c: u32) -> u32 {
        let byte_idx = off + (b / 32) * 4 + 3 - ((b % 32) / 8);
        let bit = ((a[byte_idx] as u32) >> (7 - (b % 8))) & 1;
        bit << c
    }

    #[inline]
    fn bitnum_int_r(a: u32, b: u32, c: u32) -> u32 {
        ((a >> (31 - b)) & 1) << c
    }

    #[inline]
    fn bitnum_int_l(a: u32, b: u32, c: u32) -> u32 {
        ((a.wrapping_shl(b)) & 0x8000_0000) >> c
    }

    #[inline]
    fn sbox_bit(a: u32) -> usize {
        ((a & 32) | ((a & 31) >> 1) | ((a & 1) << 4)) as usize
    }

    fn initial_permutation(input: &[u8], off: usize) -> (u32, u32) {
        let s0 = Self::bitnum(input, off, 57, 31)
            | Self::bitnum(input, off, 49, 30)
            | Self::bitnum(input, off, 41, 29)
            | Self::bitnum(input, off, 33, 28)
            | Self::bitnum(input, off, 25, 27)
            | Self::bitnum(input, off, 17, 26)
            | Self::bitnum(input, off, 9, 25)
            | Self::bitnum(input, off, 1, 24)
            | Self::bitnum(input, off, 59, 23)
            | Self::bitnum(input, off, 51, 22)
            | Self::bitnum(input, off, 43, 21)
            | Self::bitnum(input, off, 35, 20)
            | Self::bitnum(input, off, 27, 19)
            | Self::bitnum(input, off, 19, 18)
            | Self::bitnum(input, off, 11, 17)
            | Self::bitnum(input, off, 3, 16)
            | Self::bitnum(input, off, 61, 15)
            | Self::bitnum(input, off, 53, 14)
            | Self::bitnum(input, off, 45, 13)
            | Self::bitnum(input, off, 37, 12)
            | Self::bitnum(input, off, 29, 11)
            | Self::bitnum(input, off, 21, 10)
            | Self::bitnum(input, off, 13, 9)
            | Self::bitnum(input, off, 5, 8)
            | Self::bitnum(input, off, 63, 7)
            | Self::bitnum(input, off, 55, 6)
            | Self::bitnum(input, off, 47, 5)
            | Self::bitnum(input, off, 39, 4)
            | Self::bitnum(input, off, 31, 3)
            | Self::bitnum(input, off, 23, 2)
            | Self::bitnum(input, off, 15, 1)
            | Self::bitnum(input, off, 7, 0);

        let s1 = Self::bitnum(input, off, 56, 31)
            | Self::bitnum(input, off, 48, 30)
            | Self::bitnum(input, off, 40, 29)
            | Self::bitnum(input, off, 32, 28)
            | Self::bitnum(input, off, 24, 27)
            | Self::bitnum(input, off, 16, 26)
            | Self::bitnum(input, off, 8, 25)
            | Self::bitnum(input, off, 0, 24)
            | Self::bitnum(input, off, 58, 23)
            | Self::bitnum(input, off, 50, 22)
            | Self::bitnum(input, off, 42, 21)
            | Self::bitnum(input, off, 34, 20)
            | Self::bitnum(input, off, 26, 19)
            | Self::bitnum(input, off, 18, 18)
            | Self::bitnum(input, off, 10, 17)
            | Self::bitnum(input, off, 2, 16)
            | Self::bitnum(input, off, 60, 15)
            | Self::bitnum(input, off, 52, 14)
            | Self::bitnum(input, off, 44, 13)
            | Self::bitnum(input, off, 36, 12)
            | Self::bitnum(input, off, 28, 11)
            | Self::bitnum(input, off, 20, 10)
            | Self::bitnum(input, off, 12, 9)
            | Self::bitnum(input, off, 4, 8)
            | Self::bitnum(input, off, 62, 7)
            | Self::bitnum(input, off, 54, 6)
            | Self::bitnum(input, off, 46, 5)
            | Self::bitnum(input, off, 38, 4)
            | Self::bitnum(input, off, 30, 3)
            | Self::bitnum(input, off, 22, 2)
            | Self::bitnum(input, off, 14, 1)
            | Self::bitnum(input, off, 6, 0);

        (s0, s1)
    }

    fn inverse_permutation(s0: u32, s1: u32, output: &mut [u8], out_off: usize) {
        output[out_off + 3] = (Self::bitnum_int_r(s1, 7, 7)
            | Self::bitnum_int_r(s0, 7, 6)
            | Self::bitnum_int_r(s1, 15, 5)
            | Self::bitnum_int_r(s0, 15, 4)
            | Self::bitnum_int_r(s1, 23, 3)
            | Self::bitnum_int_r(s0, 23, 2)
            | Self::bitnum_int_r(s1, 31, 1)
            | Self::bitnum_int_r(s0, 31, 0)) as u8;
        output[out_off + 2] = (Self::bitnum_int_r(s1, 6, 7)
            | Self::bitnum_int_r(s0, 6, 6)
            | Self::bitnum_int_r(s1, 14, 5)
            | Self::bitnum_int_r(s0, 14, 4)
            | Self::bitnum_int_r(s1, 22, 3)
            | Self::bitnum_int_r(s0, 22, 2)
            | Self::bitnum_int_r(s1, 30, 1)
            | Self::bitnum_int_r(s0, 30, 0)) as u8;
        output[out_off + 1] = (Self::bitnum_int_r(s1, 5, 7)
            | Self::bitnum_int_r(s0, 5, 6)
            | Self::bitnum_int_r(s1, 13, 5)
            | Self::bitnum_int_r(s0, 13, 4)
            | Self::bitnum_int_r(s1, 21, 3)
            | Self::bitnum_int_r(s0, 21, 2)
            | Self::bitnum_int_r(s1, 29, 1)
            | Self::bitnum_int_r(s0, 29, 0)) as u8;
        output[out_off] = (Self::bitnum_int_r(s1, 4, 7)
            | Self::bitnum_int_r(s0, 4, 6)
            | Self::bitnum_int_r(s1, 12, 5)
            | Self::bitnum_int_r(s0, 12, 4)
            | Self::bitnum_int_r(s1, 20, 3)
            | Self::bitnum_int_r(s0, 20, 2)
            | Self::bitnum_int_r(s1, 28, 1)
            | Self::bitnum_int_r(s0, 28, 0)) as u8;
        output[out_off + 7] = (Self::bitnum_int_r(s1, 3, 7)
            | Self::bitnum_int_r(s0, 3, 6)
            | Self::bitnum_int_r(s1, 11, 5)
            | Self::bitnum_int_r(s0, 11, 4)
            | Self::bitnum_int_r(s1, 19, 3)
            | Self::bitnum_int_r(s0, 19, 2)
            | Self::bitnum_int_r(s1, 27, 1)
            | Self::bitnum_int_r(s0, 27, 0)) as u8;
        output[out_off + 6] = (Self::bitnum_int_r(s1, 2, 7)
            | Self::bitnum_int_r(s0, 2, 6)
            | Self::bitnum_int_r(s1, 10, 5)
            | Self::bitnum_int_r(s0, 10, 4)
            | Self::bitnum_int_r(s1, 18, 3)
            | Self::bitnum_int_r(s0, 18, 2)
            | Self::bitnum_int_r(s1, 26, 1)
            | Self::bitnum_int_r(s0, 26, 0)) as u8;
        output[out_off + 5] = (Self::bitnum_int_r(s1, 1, 7)
            | Self::bitnum_int_r(s0, 1, 6)
            | Self::bitnum_int_r(s1, 9, 5)
            | Self::bitnum_int_r(s0, 9, 4)
            | Self::bitnum_int_r(s1, 17, 3)
            | Self::bitnum_int_r(s0, 17, 2)
            | Self::bitnum_int_r(s1, 25, 1)
            | Self::bitnum_int_r(s0, 25, 0)) as u8;
        output[out_off + 4] = (Self::bitnum_int_r(s1, 0, 7)
            | Self::bitnum_int_r(s0, 0, 6)
            | Self::bitnum_int_r(s1, 8, 5)
            | Self::bitnum_int_r(s0, 8, 4)
            | Self::bitnum_int_r(s1, 16, 3)
            | Self::bitnum_int_r(s0, 16, 2)
            | Self::bitnum_int_r(s1, 24, 1)
            | Self::bitnum_int_r(s0, 24, 0)) as u8;
    }

    fn des_f(state: u32, key: &[u32; 6]) -> u32 {
        let t1 = Self::bitnum_int_l(state, 31, 0)
            | ((state & 0xF000_0000) >> 1)
            | Self::bitnum_int_l(state, 4, 5)
            | Self::bitnum_int_l(state, 3, 6)
            | ((state & 0x0F00_0000) >> 3)
            | Self::bitnum_int_l(state, 8, 11)
            | Self::bitnum_int_l(state, 7, 12)
            | ((state & 0x00F0_0000) >> 5)
            | Self::bitnum_int_l(state, 12, 17)
            | Self::bitnum_int_l(state, 11, 18)
            | ((state & 0x000F_0000) >> 7)
            | Self::bitnum_int_l(state, 16, 23);

        let t2 = Self::bitnum_int_l(state, 15, 0)
            | ((state & 0x0000_F000) << 15)
            | Self::bitnum_int_l(state, 20, 5)
            | Self::bitnum_int_l(state, 19, 6)
            | ((state & 0x0000_0F00) << 13)
            | Self::bitnum_int_l(state, 24, 11)
            | Self::bitnum_int_l(state, 23, 12)
            | ((state & 0x0000_00F0) << 11)
            | Self::bitnum_int_l(state, 28, 17)
            | Self::bitnum_int_l(state, 27, 18)
            | ((state & 0x0000_000F) << 9)
            | Self::bitnum_int_l(state, 0, 23);

        let lrg0 = ((t1 >> 24) & 0xFF) ^ key[0];
        let lrg1 = ((t1 >> 16) & 0xFF) ^ key[1];
        let lrg2 = ((t1 >> 8) & 0xFF) ^ key[2];
        let lrg3 = ((t2 >> 24) & 0xFF) ^ key[3];
        let lrg4 = ((t2 >> 16) & 0xFF) ^ key[4];
        let lrg5 = ((t2 >> 8) & 0xFF) ^ key[5];

        let s = (Self::SBOX[0][Self::sbox_bit(lrg0 >> 2)] << 28)
            | (Self::SBOX[1][Self::sbox_bit(((lrg0 & 0x03) << 4) | (lrg1 >> 4))] << 24)
            | (Self::SBOX[2][Self::sbox_bit(((lrg1 & 0x0F) << 2) | (lrg2 >> 6))] << 20)
            | (Self::SBOX[3][Self::sbox_bit(lrg2 & 0x3F)] << 16)
            | (Self::SBOX[4][Self::sbox_bit(lrg3 >> 2)] << 12)
            | (Self::SBOX[5][Self::sbox_bit(((lrg3 & 0x03) << 4) | (lrg4 >> 4))] << 8)
            | (Self::SBOX[6][Self::sbox_bit(((lrg4 & 0x0F) << 2) | (lrg5 >> 6))] << 4)
            | Self::SBOX[7][Self::sbox_bit(lrg5 & 0x3F)];

        Self::bitnum_int_l(s, 15, 0)
            | Self::bitnum_int_l(s, 6, 1)
            | Self::bitnum_int_l(s, 19, 2)
            | Self::bitnum_int_l(s, 20, 3)
            | Self::bitnum_int_l(s, 28, 4)
            | Self::bitnum_int_l(s, 11, 5)
            | Self::bitnum_int_l(s, 27, 6)
            | Self::bitnum_int_l(s, 16, 7)
            | Self::bitnum_int_l(s, 0, 8)
            | Self::bitnum_int_l(s, 14, 9)
            | Self::bitnum_int_l(s, 22, 10)
            | Self::bitnum_int_l(s, 25, 11)
            | Self::bitnum_int_l(s, 4, 12)
            | Self::bitnum_int_l(s, 17, 13)
            | Self::bitnum_int_l(s, 30, 14)
            | Self::bitnum_int_l(s, 9, 15)
            | Self::bitnum_int_l(s, 1, 16)
            | Self::bitnum_int_l(s, 7, 17)
            | Self::bitnum_int_l(s, 23, 18)
            | Self::bitnum_int_l(s, 13, 19)
            | Self::bitnum_int_l(s, 31, 20)
            | Self::bitnum_int_l(s, 26, 21)
            | Self::bitnum_int_l(s, 2, 22)
            | Self::bitnum_int_l(s, 8, 23)
            | Self::bitnum_int_l(s, 18, 24)
            | Self::bitnum_int_l(s, 12, 25)
            | Self::bitnum_int_l(s, 29, 26)
            | Self::bitnum_int_l(s, 5, 27)
            | Self::bitnum_int_l(s, 21, 28)
            | Self::bitnum_int_l(s, 10, 29)
            | Self::bitnum_int_l(s, 3, 30)
            | Self::bitnum_int_l(s, 24, 31)
    }

    fn key_schedule(key: &[u8], key_off: usize, mode: u8) -> [[u32; 6]; 16] {
        let mut schedule = [[0u32; 6]; 16];
        let mut c = 0u32;
        let mut d = 0u32;
        for i in 0..28 {
            c |= Self::bitnum(key, key_off, Self::KEY_PERM_C[i], 31 - i as u32);
            d |= Self::bitnum(key, key_off, Self::KEY_PERM_D[i], 31 - i as u32);
        }
        for i in 0..16 {
            let s = Self::KEY_RND_SHIFT[i];
            c = ((c << s) | (c >> (28 - s))) & 0xFFFF_FFF0;
            d = ((d << s) | (d >> (28 - s))) & 0xFFFF_FFF0;
            let idx = if mode == Self::DES_DECRYPT { 15 - i } else { i };
            for j in 0..24 {
                schedule[idx][j / 8] |=
                    Self::bitnum_int_r(c, Self::KEY_COMPRESSION[j], 7 - (j % 8) as u32);
            }
            for j in 24..48 {
                schedule[idx][j / 8] |=
                    Self::bitnum_int_r(d, Self::KEY_COMPRESSION[j] - 27, 7 - (j % 8) as u32);
            }
        }
        schedule
    }

    fn des_crypt(
        input: &[u8],
        in_off: usize,
        output: &mut [u8],
        out_off: usize,
        schedule: &[[u32; 6]; 16],
    ) {
        let (mut s0, mut s1) = Self::initial_permutation(input, in_off);
        for item in schedule.iter().take(15) {
            let prev = s1;
            s1 = Self::des_f(s1, item) ^ s0;
            s0 = prev;
        }
        s0 = Self::des_f(s1, &schedule[15]) ^ s0;
        Self::inverse_permutation(s0, s1, output, out_off);
    }

    fn des3_key_setup(key: &[u8], mode: u8) -> [[[u32; 6]; 16]; 3] {
        if mode == Self::DES_ENCRYPT {
            [
                Self::key_schedule(key, 0, Self::DES_ENCRYPT),
                Self::key_schedule(key, 8, Self::DES_DECRYPT),
                Self::key_schedule(key, 16, Self::DES_ENCRYPT),
            ]
        } else {
            [
                Self::key_schedule(key, 16, Self::DES_DECRYPT),
                Self::key_schedule(key, 8, Self::DES_ENCRYPT),
                Self::key_schedule(key, 0, Self::DES_DECRYPT),
            ]
        }
    }

    pub fn decrypt_des3_blocks(hex_str: &str) -> Vec<u8> {
        let clean = hex_str.trim();
        if clean.len() < 2 {
            return Vec::new();
        }
        let Ok(mut encrypted) = from_hex(clean) else {
            return Vec::new();
        };
        let schedules = Self::des3_key_setup(&Self::QRC_KEY, Self::DES_DECRYPT);
        let mut block = [0u8; 8];
        let mut i = 0;
        while i + 8 <= encrypted.len() {
            Self::des_crypt(&encrypted, i, &mut block, 0, &schedules[0]);
            let tmp1 = block;
            Self::des_crypt(&tmp1, 0, &mut block, 0, &schedules[1]);
            let tmp2 = block;
            Self::des_crypt(&tmp2, 0, &mut block, 0, &schedules[2]);
            encrypted[i..i + 8].copy_from_slice(&block);
            i += 8;
        }
        encrypted
    }

    pub fn decrypt(hex_str: &str) -> String {
        let compressed = Self::decrypt_des3_blocks(hex_str);
        if compressed.is_empty() {
            return String::new();
        }
        match zlib_inflate(&compressed) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(_) => String::new(),
        }
    }
}
