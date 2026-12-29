// Copyright (c) 2026 The Ribocoin developers. MIT License - see LICENSE.
// Argon2id (RFC 9106), an independent implementation.
// Self-contained: its own BLAKE2b, no external crates. Verified against the RFC 9106 vector.
#![allow(dead_code, clippy::all)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Argon2Variant {
    D,
    I,
    Id,
}

impl Argon2Variant {
    fn tag(self) -> u32 {
        match self {
            Argon2Variant::D => 0,
            Argon2Variant::I => 1,
            Argon2Variant::Id => 2,
        }
    }

    fn phc(self) -> &'static str {
        match self {
            Argon2Variant::D => "argon2d",
            Argon2Variant::I => "argon2i",
            Argon2Variant::Id => "argon2id",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Argon2Params {
    pub variant: Argon2Variant,
    /// 0x13 (version 1.3, RFC 9106) or 0x10 (version 1.0, the older reference `test.c` vectors).
    pub version: u32,
    /// Memory cost in KiB.
    pub m: u32,
    /// Passes.
    pub t: u32,
    /// Lanes (parallelism).
    pub p: u32,
}

pub fn blake2b(out_len: usize, msg: &[u8]) -> Vec<u8> {
    const IV: [u64; 8] = [
        0x6a09_e667_f3bc_c908,
        0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b,
        0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1,
        0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b,
        0x5be0_cd19_137e_2179,
    ];
    const SIGMA: [[usize; 16]; 12] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ];
    fn mix(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }
    let compress = |h: &mut [u64; 8], block: &[u8], t: u64, last: bool| {
        let mut m = [0u64; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u64::from_le_bytes(block[8 * i..8 * i + 8].try_into().expect("8 bytes"));
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= t;
        if last {
            v[14] = !v[14];
        }
        for s in &SIGMA {
            mix(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            mix(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            mix(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            mix(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            mix(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            mix(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            mix(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            mix(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    };
    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ out_len as u64;
    let n = msg.len();
    let mut off = 0;
    while n - off > 128 {
        compress(&mut h, &msg[off..off + 128], (off + 128) as u64, false);
        off += 128;
    }
    let mut last = [0u8; 128];
    last[..n - off].copy_from_slice(&msg[off..]);
    compress(&mut h, &last, n as u64, true);
    let mut out: Vec<u8> = h.iter().flat_map(|w| w.to_le_bytes()).collect();
    out.truncate(out_len);
    out
}

fn argon2_hprime(tau: usize, input: &[u8]) -> Vec<u8> {
    let mut msg = (tau as u32).to_le_bytes().to_vec();
    msg.extend_from_slice(input);
    if tau <= 64 {
        return blake2b(tau, &msg);
    }
    let r = tau.div_ceil(32) - 2;
    let mut out = Vec::with_capacity(tau);
    let mut v = blake2b(64, &msg);
    out.extend_from_slice(&v[..32]);
    for _ in 1..r {
        v = blake2b(64, &v);
        out.extend_from_slice(&v[..32]);
    }
    let last = blake2b(tau - 32 * r, &v);
    out.extend_from_slice(&last);
    out
}

type Block = [u64; 128];

fn block_from_bytes(b: &[u8]) -> Block {
    let mut out = [0u64; 128];
    for (i, w) in out.iter_mut().enumerate() {
        *w = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    }
    out
}

fn block_to_bytes(b: &Block) -> Vec<u8> {
    b.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn bla_mix(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
    const M: u64 = 0xffff_ffff;
    let f = |x: u64, y: u64| x.wrapping_add(y).wrapping_add(2u64.wrapping_mul(x & M).wrapping_mul(y & M));
    v[a] = f(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = f(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = f(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = f(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn permute16(v: &mut [u64; 16]) {
    bla_mix(v, 0, 4, 8, 12);
    bla_mix(v, 1, 5, 9, 13);
    bla_mix(v, 2, 6, 10, 14);
    bla_mix(v, 3, 7, 11, 15);
    bla_mix(v, 0, 5, 10, 15);
    bla_mix(v, 1, 6, 11, 12);
    bla_mix(v, 2, 7, 8, 13);
    bla_mix(v, 3, 4, 9, 14);
}

fn argon2_g(x: &Block, y: &Block) -> Block {
    let mut r = [0u64; 128];
    for k in 0..128 {
        r[k] = x[k] ^ y[k];
    }
    let mut z = r;
    for row in 0..8 {
        let mut v = [0u64; 16];
        v.copy_from_slice(&z[16 * row..16 * row + 16]);
        permute16(&mut v);
        z[16 * row..16 * row + 16].copy_from_slice(&v);
    }
    for col in 0..8 {
        let mut v = [0u64; 16];
        for k in 0..8 {
            v[2 * k] = z[2 * col + 16 * k];
            v[2 * k + 1] = z[2 * col + 16 * k + 1];
        }
        permute16(&mut v);
        for k in 0..8 {
            z[2 * col + 16 * k] = v[2 * k];
            z[2 * col + 16 * k + 1] = v[2 * k + 1];
        }
    }
    for k in 0..128 {
        z[k] ^= r[k];
    }
    z
}

pub fn argon2_raw(prm: &Argon2Params, password: &[u8], salt: &[u8], secret: &[u8], ad: &[u8], tag_len: usize) -> Option<Vec<u8>> {
    let (p, t, m) = (prm.p as usize, prm.t as usize, prm.m as usize);
    if p == 0 || t == 0 || m < 8 * p || tag_len < 4 || (tag_len as u64) > u32::MAX as u64 {
        return None;
    }
    let le = |v: usize| (v as u32).to_le_bytes();
    let mut h0_in = Vec::new();
    for v in [prm.p as usize, tag_len, m, t, prm.version as usize, prm.variant.tag() as usize] {
        h0_in.extend_from_slice(&le(v));
    }
    for part in [password, salt, secret, ad] {
        h0_in.extend_from_slice(&le(part.len()));
        h0_in.extend_from_slice(part);
    }
    let h0 = blake2b(64, &h0_in);

    let mp = 4 * p * (m / (4 * p));
    let q = mp / p;
    let seg = q / 4;
    let mut b: Vec<Block> = vec![[0u64; 128]; mp];
    for lane in 0..p {
        for col in 0..2 {
            let mut inp = h0.clone();
            inp.extend_from_slice(&le(col));
            inp.extend_from_slice(&le(lane));
            b[lane * q + col] = block_from_bytes(&argon2_hprime(1024, &inp));
        }
    }
    for pass in 0..t as u32 {
        for slice in 0..4u32 {
            for lane in 0..p {
                fill_segment(&mut b, prm, [mp, q, seg, p, t], pass, slice, lane);
            }
        }
    }
    let mut c = [0u64; 128];
    for lane in 0..p {
        let last = &b[lane * q + q - 1];
        for k in 0..128 {
            c[k] ^= last[k];
        }
    }
    Some(argon2_hprime(tag_len, &block_to_bytes(&c)))
}

fn fill_segment(b: &mut [Block], prm: &Argon2Params, dims: [usize; 5], pass: u32, slice: u32, lane: usize) {
    let [mp, q, seg, p, t] = dims;
    let (pass_u, slice_u) = (pass as usize, slice as usize);
    let data_independent = match prm.variant {
        Argon2Variant::I => true,
        Argon2Variant::Id => pass == 0 && slice < 2,
        Argon2Variant::D => false,
    };
    let start = if pass == 0 && slice == 0 { 2 } else { 0 };
    let mut addr_in: Block = [0; 128];
    addr_in[..6].copy_from_slice(&[pass as u64, lane as u64, slice as u64, mp as u64, t as u64, prm.variant.tag() as u64]);
    let zero: Block = [0; 128];
    let mut addr: Block = [0; 128];
    for i in start..seg {
        let col = slice_u * seg + i;
        let cur = lane * q + col;
        let prev = lane * q + (col + q - 1) % q;
        let rand = if data_independent {
            if i % 128 == 0 || i == start {
                addr_in[6] += 1;
                addr = argon2_g(&zero, &argon2_g(&zero, &addr_in));
            }
            addr[i % 128]
        } else {
            b[prev][0]
        };
        let j1 = rand & 0xffff_ffff;
        let j2 = rand >> 32;
        let ref_lane = if pass == 0 && slice == 0 { lane } else { (j2 % p as u64) as usize };
        let same = ref_lane == lane;
        let (i_, seg_i, q_) = (i as i64, seg as i64, q as i64);
        let area: i64 = if pass == 0 {
            if slice == 0 {
                i_ - 1
            } else if same {
                slice_u as i64 * seg_i + i_ - 1
            } else {
                slice_u as i64 * seg_i + if i == 0 { -1 } else { 0 }
            }
        } else if same {
            q_ - seg_i + i_ - 1
        } else {
            q_ - seg_i + if i == 0 { -1 } else { 0 }
        };
        let area = area as u64;
        let x = (j1 * j1) >> 32;
        let rel = area - 1 - ((area as u128 * x as u128) >> 32) as u64;
        let start_pos = if pass_u != 0 && slice_u != 3 { (slice_u + 1) * seg } else { 0 };
        let abs = (start_pos as u64 + rel) % q as u64;
        let rb = ref_lane * q + abs as usize;
        let new = argon2_g(&b[prev], &b[rb]);
        if pass == 0 || prm.version == 0x10 {
            b[cur] = new;
        } else {
            for k in 0..128 {
                b[cur][k] ^= new[k];
            }
        }
    }
}

// ---- Ribocoin proof-of-work wrapper ----
// Consensus parameters: changing any of them is a hard fork.
pub const POW_M_KIB: u32 = 262144; // 256 MiB per hash. Every node checks every block, so this also sets the cost of verification.
pub const POW_T: u32 = 2;         // passes
pub const POW_P: u32 = 1;         // lanes
pub const POW_SALT: &[u8] = b"RiboCoinPoW";

/// The PoW hash of a block header: Argon2id(header) -> 32 bytes. Compared big-endian to the target.
pub fn pow_hash(header: &[u8]) -> [u8; 32] {
    let prm = Argon2Params { variant: Argon2Variant::Id, version: 0x13, m: POW_M_KIB, t: POW_T, p: POW_P };
    let out = argon2_raw(&prm, header, POW_SALT, &[], &[], 32).expect("argon2 params valid");
    let mut h = [0u8; 32]; h.copy_from_slice(&out); h
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc9106_argon2id_vector() {
        // RFC 9106 Section 5.3: Argon2id, v=0x13, m=32, t=3, p=4, pwd=32x01 salt=16x02 secret=8x03 ad=12x04.
        let prm = Argon2Params { variant: Argon2Variant::Id, version: 0x13, m: 32, t: 3, p: 4 };
        let tag = argon2_raw(&prm, &[0x01u8;32], &[0x02u8;16], &[0x03u8;8], &[0x04u8;12], 32).unwrap();
        let want: [u8;32] = [0x0d,0x64,0x0d,0xf5,0x8d,0x78,0x76,0x6c,0x08,0xc0,0x37,0xa3,0x4a,0x8b,0x53,0xc9,0xd0,0x1e,0xf0,0x45,0x2d,0x75,0xb6,0x5e,0xb5,0x25,0x20,0xe9,0x6b,0x01,0xe6,0x59];
        assert_eq!(tag.as_slice(), want.as_slice());
    }
    #[test]
    fn pow_hash_runs() {
        // 256-byte zero header (real header shape); digest cross-checked against system libargon2.
        let h = pow_hash(&[0u8; 256]);
        assert_eq!(h.iter().map(|x| format!("{:02x}", x)).collect::<String>(),
                   "5130349d7cefeb5264b02fde6dbe59ea56ab5496d25e4b191f330c53eccd51f1");
    }
    #[test]
    fn kat_consensus_params() {
        // Pinned Argon2id digest at the consensus parameters (m=256 MiB, t=2, p=1), computed with libargon2.
        // Guards against any refactor silently changing the PoW output / splitting the chain.
        let h = pow_hash(b"Ribocoin/Argon2id/KAT/v1");
        assert_eq!(h.iter().map(|x| format!("{:02x}", x)).collect::<String>(),
                   "1f364e4101b84294c07221b14606a1eea6b47af450f08a57df9e46be91e868d3");
    }
}
