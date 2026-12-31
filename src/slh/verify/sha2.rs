//! FIPS 180-4 §§5, 6.2 and 6.4, only for non-sensitive verification inputs.

// Round constants, FIPS 180-4 §4.2.2 and §4.2.3.
const K256: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];
const K512: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

// Keep only one block between updates. The only instantiations are
// (block size, length bytes) = (64,8), (128,16).
struct Blocks<const N: usize> {
    block: [u8; N],
    used: usize,
}

impl<const N: usize> Blocks<N> {
    fn update(&mut self, mut input: &[u8], mut compress: impl FnMut(&[u8; N])) {
        while !input.is_empty() {
            let room = self.block.split_at_mut(self.used).1;
            let take = room.len().min(input.len());
            let (chunk, rest) = input.split_at(take);
            room.split_at_mut(take).0.copy_from_slice(chunk);
            self.used += take;
            input = rest;
            if self.used == N {
                compress(&self.block);
                self.used = 0;
            }
        }
    }

    fn finish(mut self, length: &[u8], mut compress: impl FnMut(&[u8; N])) {
        // used < N. The padding and length may need separate blocks.
        let tail = self.block.split_at_mut(self.used).1;
        tail.fill(0);
        tail.split_at_mut(1).0.copy_from_slice(&[0x80]);
        if tail.len() <= length.len() {
            compress(&self.block);
            self.block.fill(0);
        }
        self.block
            .split_at_mut(N - length.len())
            .1
            .copy_from_slice(length);
        compress(&self.block);
    }
}

// The two variants use identical control flow, different word widths,
// rotation counts, initial values and round constants. Arithmetic on the
// state and schedule words is modulo 2^32 or 2^64 as required by §3.2.
macro_rules! sha2 {
    ($name:ident, $stream:ident, $word:ty, $len:ty, $block:literal, $size:literal, $constants:ident,
     $initial:expr, [$s0a:literal, $s0b:literal, $s0c:literal],
     [$s1a:literal, $s1b:literal, $s1c:literal],
     [$a0:literal, $a1:literal, $a2:literal], [$e0:literal, $e1:literal, $e2:literal]) => {
        pub(super) fn $name(parts: &[&[u8]]) -> Option<[u8; $size]> {
            let mut hash = $stream::new();
            for part in parts {
                hash.update(part)?;
            }
            hash.finish()
        }

        pub(super) struct $stream {
            state: [$word; 8],
            blocks: Blocks<$block>,
            bits: Option<$len>,
        }

        impl $stream {
            pub(super) fn new() -> Self {
                Self {
                    state: $initial,
                    blocks: Blocks {
                        block: [0; $block],
                        used: 0,
                    },
                    bits: Some(0),
                }
            }

            pub(super) fn update(&mut self, input: &[u8]) -> Option<()> {
                // Count the entire fragment before processing it. Once the bit
                // length overflows, even an empty update or finish must fail.
                self.bits = self.bits.and_then(|bits| {
                    bits.checked_add(<$len>::try_from(input.len()).ok()?.checked_mul(8)?)
                });
                self.bits?;
                self.blocks
                    .update(input, |block| Self::compress(&mut self.state, block));
                Some(())
            }

            pub(super) fn finish(mut self) -> Option<[u8; $size]> {
                let length = self.bits?.to_be_bytes();
                self.blocks
                    .finish(&length, |block| Self::compress(&mut self.state, block));
                let mut out = [0; $size];
                for (bytes, word) in out.chunks_exact_mut(size_of::<$word>()).zip(self.state) {
                    bytes.copy_from_slice(&word.to_be_bytes());
                }
                Some(out)
            }

            fn compress(state: &mut [$word; 8], block: &[u8; $block]) {
                let mut schedule = [0; 16];
                let words = block.as_chunks::<{ size_of::<$word>() }>().0;
                for (dst, &word) in schedule.iter_mut().zip(words) {
                    *dst = <$word>::from_be_bytes(word);
                }
                let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
                for (i, &k) in $constants.iter().enumerate() {
                    // Keep the last 16 words. For t >= 16 the required
                    // offsets t-16, t-15, t-7 and t-2 are 0, 1, 9 and 14.
                    let w = if let Some(&initial) = schedule.get(i) {
                        initial
                    } else {
                        let x = schedule[1];
                        let y = schedule[14];
                        let s0 = x.rotate_right($s0a) ^ x.rotate_right($s0b) ^ (x >> $s0c);
                        let s1 = y.rotate_right($s1a) ^ y.rotate_right($s1b) ^ (y >> $s1c);
                        let next = schedule[0]
                            .wrapping_add(s0)
                            .wrapping_add(schedule[9])
                            .wrapping_add(s1);
                        schedule.rotate_left(1);
                        schedule[15] = next;
                        next
                    };
                    let sigma_e = e.rotate_right($e0) ^ e.rotate_right($e1) ^ e.rotate_right($e2);
                    let sigma_a = a.rotate_right($a0) ^ a.rotate_right($a1) ^ a.rotate_right($a2);
                    let choice = (e & f) ^ (!e & g);
                    let majority = (a & b) ^ (a & c) ^ (b & c);
                    let t1 = h
                        .wrapping_add(sigma_e)
                        .wrapping_add(choice)
                        .wrapping_add(k)
                        .wrapping_add(w);
                    let t2 = sigma_a.wrapping_add(majority);
                    [a, b, c, d, e, f, g, h] =
                        [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
                }
                for (dst, word) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                    *dst = dst.wrapping_add(word);
                }
            }
        }
    };
}

sha2!(
    sha256,
    Sha256,
    u32,
    u64,
    64,
    32,
    K256,
    [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19
    ],
    [7, 18, 3],
    [17, 19, 10],
    [2, 13, 22],
    [6, 11, 25]
);

sha2!(
    sha512,
    Sha512,
    u64,
    u128,
    128,
    64,
    K512,
    [
        0x6a09_e667_f3bc_c908,
        0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b,
        0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1,
        0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b,
        0x5be0_cd19_137e_2179
    ],
    [1, 8, 7],
    [19, 61, 6],
    [28, 34, 39],
    [14, 18, 41]
);

#[cfg(test)]
#[path = "../../../tests/internal/streaming_sha2.rs"]
mod streaming;
