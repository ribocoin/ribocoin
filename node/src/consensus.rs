use sha2::{Digest, Sha512};
use sha3::Sha3_512;
use fips205::traits::{SerDes, Verifier};
#[allow(unused_imports)] use fips205::traits::KeyGen as _KG;

pub const COIN: u64 = 100_000_000;
pub const REWARD0: u64 = 50 * COIN;
pub const TAIL: u64 = COIN;
pub const HALF_LIFE_BLOCKS: u64 = 1_401_600;
pub const SPACING: i64 = 90;
pub const ASERT_HALF_LIFE: i64 = 7200;
pub const MATURITY: u64 = 100;
pub const SIZE_FLOOR: usize = 4_000_000;
pub const SIZE_CAP: usize = 32_000_000;
pub const CB_PAYLOAD_MAX: usize = 256;
pub const MAX_FUTURE: u64 = 1800;
pub const START_BITS: u32 = 0x2001_0000;
const _: () = assert!(ribocoin_hash::argon2::POW_M_KIB == 262144 && ribocoin_hash::argon2::POW_T == 2 && ribocoin_hash::argon2::POW_P == 1, "ribocoin-hash Argon2id params differ from locked consensus values (m=256MiB, t=2, p=1)");
pub const START_TIME: u64 = 1798261200;
pub const TX_MAX: usize = 1_000_000;
pub const SIG_TAG: &[u8] = b"RiboCoinSigHash";
pub const HEADER_LEN: usize = 256;
pub const MAGIC: [u8; 4] = [0xc9, 0xb7, 0xa3, 0xe8];
pub const MAGIC_TEST: [u8; 4] = [0xc9, 0xb7, 0xa3, 0xe9];

pub type Hash = [u8; 64];

pub fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

pub fn h512(data: &[u8]) -> Hash {
    let a = Sha512::digest(data); let b = Sha3_512::digest(data);
    let mut o = [0u8; 64]; for i in 0..64 { o[i] = a[i] ^ b[i]; } o
}
pub struct H512Stream(Sha512, Sha3_512);
impl H512Stream {
    pub fn new() -> Self { H512Stream(Sha512::new(), Sha3_512::new()) }
    pub fn update(&mut self, d: &[u8]) { Digest::update(&mut self.0, d); Digest::update(&mut self.1, d); }
    pub fn finalize(self) -> Hash { let a = self.0.finalize(); let b = self.1.finalize(); let mut o = [0u8; 64]; for i in 0..64 { o[i] = a[i] ^ b[i]; } o }
}
pub fn pow_a(header: &[u8]) -> [u8; 32] { ribocoin_hash::pow_hash(header) }

pub fn target_from_bits(bits: u32, width: usize) -> Vec<u8> {
    let exp = (bits >> 24) as usize; let mant = bits & 0x00ff_ffff;
    let mut t = vec![0u8; width];
    if exp < 3 { let m = mant >> (8 * (3 - exp)); let mb = m.to_be_bytes(); for i in 0..4 { if mb[i] != 0 || i == 3 { } } let v = m as u64; let b = v.to_be_bytes(); t[width - 8..].copy_from_slice(&b); return t; }
    let shift = exp - 3;
    let m = [(mant >> 16) as u8, (mant >> 8) as u8, mant as u8];
    for (i, b) in m.iter().enumerate() {
        let pos_from_right = shift + (2 - i);
        if pos_from_right < width { t[width - 1 - pos_from_right] = *b; } else if *b != 0 { return vec![0xff; width]; }
    }
    t
}
pub fn bits_from_target(t: &[u8]) -> u32 {
    let width = t.len();
    let first = t.iter().position(|&b| b != 0);
    let Some(first) = first else { return 0 };
    let size = width - first;
    let mut mant: u32 = 0;
    for i in 0..3 { mant = (mant << 8) | (*t.get(first + i).unwrap_or(&0) as u32); }
    let mut exp = size as u32;
        if mant & 0x0080_0000 != 0 { mant >>= 8; exp += 1; }
    (exp << 24) | mant
}
fn big_cmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering { a.cmp(b) }
pub fn meets(digest: &[u8], target: &[u8]) -> bool { debug_assert_eq!(digest.len(), target.len()); big_cmp(digest, target) != std::cmp::Ordering::Greater }
fn big_mul_shr(t: &[u8], m: u64, s: u32) -> Vec<u8> {
    let w = t.len(); let mut acc = vec![0u8; w + 8];
    let mut carry: u128 = 0;
    for i in (0..w).rev() { let v = t[i] as u128 * m as u128 + carry; acc[i + 8] = v as u8; carry = v >> 8; }
    for i in (0..8).rev() { acc[i] = carry as u8; carry >>= 8; }
    let bytes = (s / 8) as usize; let bits = s % 8;
    let mut out = vec![0u8; acc.len()];
    for i in 0..acc.len() { let src = i as isize - bytes as isize; if src >= 0 { out[i] = acc[src as usize]; } }
    if bits > 0 { let mut prev = 0u8; for i in 0..out.len() { let cur = out[i]; out[i] = (cur >> bits) | (prev << (8 - bits)); prev = cur; } }
    if out[..8].iter().any(|&b| b != 0) { return vec![0xff; w]; }
    out[8..].to_vec()
}
fn exp2_frac(x: u64) -> u64 { 65536 + ((195_766_423_245_049u128 * x as u128 + 971_821_376u128 * (x as u128).pow(2) + 5127u128 * (x as u128).pow(3) + (1u128 << 47)) >> 48) as u64 }
pub fn target_scale_pow2(t: &[u8], num: i64, den: i64) -> Vec<u8> {
    let w = t.len();
    let mut e = num * 65536 / den;
    let max = vec![0xff; w];
    if e >= (8 * w as i64) * 65536 { return max; }
    if e <= -(8 * w as i64) * 65536 { let mut z = vec![0u8; w]; z[w - 1] = 1; return z; }
    let shift = e.div_euclid(65536); let frac = e.rem_euclid(65536) as u64; e = 0; let _ = e;
    let f = exp2_frac(frac);
    let total_shift: i64 = 16 - shift;
    let r = if total_shift >= 0 { big_mul_shr(t, f, total_shift as u32) } else {
        let k = (-total_shift) as u32; let mut tt = t.to_vec();
        let whole = k / 8; let rem = k % 8;
        if whole > 0 { if tt[..whole as usize].iter().any(|&b| b != 0) { return max; } tt.rotate_left(whole as usize); for i in 0..whole as usize { tt[w - 1 - i] = 0; } }
        big_mul_shr(&tt, f << rem, 0)
    };
    let mut r = r; if r.iter().all(|&b| b == 0) { r[w - 1] = 1; }
    r
}
pub fn asert_target(anchor_target: &[u8], t_anchor: u64, t_prev: u64, n: u64, spacing: u64, prev_expected: Option<&[u8]>) -> Vec<u8> {
    let num: i128 = t_prev as i128 - t_anchor as i128 - (spacing as i128) * (n as i128);
    let num = num.clamp(-(1i128 << 40), 1i128 << 40) as i64;
    let mut t = target_scale_pow2(anchor_target, num, ASERT_HALF_LIFE);
    if let Some(p) = prev_expected { let cap = target_scale_pow2(p, 2, 1); if big_cmp(&t, &cap) == std::cmp::Ordering::Greater { t = cap; } }
    t
}
pub fn next_bits(anchor_bits: u32, prev_bits: u32, t_anchor: u64, t_prev: u64, n: u64) -> u32 {
    let prev = target_from_bits(prev_bits, 32);
    let t = asert_target(&target_from_bits(anchor_bits, 32), t_anchor, t_prev, n, SPACING as u64, Some(&prev));
    bits_from_target(&t.min(target_from_bits(START_BITS, 32)))
}
pub fn work(target: &[u8], width_bits: u32) -> u128 {
    let first = match target.iter().position(|&b| b != 0) { Some(i) => i, None => return u128::MAX };
    let lz = target[first].leading_zeros();
    let bl = (target.len() - first) as u32 * 8 - lz;
    let mut m: u128 = 0; for i in 0..9 { m = (m << 8) | *target.get(first + i).unwrap_or(&0) as u128; }
    let m = m >> (8 - lz);
    let q = (1u128 << 126) / m.max(1);
    let shift: i64 = width_bits as i64 - bl as i64 - 62;
    let w = if shift >= 0 { if shift > 64 { u128::MAX } else { q.checked_shl(shift as u32).unwrap_or(u128::MAX) } } else { q >> (-shift).min(127) };
    w.max(1)
}
pub fn reward(height: u64) -> u64 {
    let whole = height / HALF_LIFE_BLOCKS; let rem = height % HALF_LIFE_BLOCKS;
    if whole >= 40 { return TAIL; }
    let base = REWARD0 >> whole;
    let frac = exp2_frac(((HALF_LIFE_BLOCKS - rem) * 65536 / HALF_LIFE_BLOCKS) as u64);
    let r = ((base as u128 * frac as u128) >> 17) as u64;
    r.max(TAIL)
}

pub fn varint(n: u64, out: &mut Vec<u8>) {
    if n < 0xfd { out.push(n as u8) } else if n <= 0xffff { out.push(0xfd); out.extend_from_slice(&(n as u16).to_le_bytes()) }
    else if n <= 0xffff_ffff { out.push(0xfe); out.extend_from_slice(&(n as u32).to_le_bytes()) } else { out.push(0xff); out.extend_from_slice(&n.to_le_bytes()) }
}
pub struct Cur<'a> { pub d: &'a [u8], pub p: usize }
impl<'a> Cur<'a> {
    pub fn new(d: &'a [u8]) -> Self { Cur { d, p: 0 } }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> { if self.p + n > self.d.len() { return None } let s = &self.d[self.p..self.p + n]; self.p += n; Some(s) }
    pub fn u8(&mut self) -> Option<u8> { Some(self.take(1)?[0]) }
    pub fn u32(&mut self) -> Option<u32> { Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?)) }
    pub fn u64(&mut self) -> Option<u64> { Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?)) }
    pub fn varint(&mut self) -> Option<u64> { let b = self.u8()?; let v = match b { 0xfd => { let v = u16::from_le_bytes(self.take(2)?.try_into().ok()?) as u64; if v < 0xfd { return None } v } 0xfe => { let v = self.u32()? as u64; if v <= 0xffff { return None } v } 0xff => { let v = self.u64()?; if v <= 0xffff_ffff { return None } v } x => x as u64 }; Some(v) }
    pub fn bytes(&mut self) -> Option<Vec<u8>> { let n = self.varint()?; if n > 64_000_000 { return None } Some(self.take(n as usize)?.to_vec()) }
    pub fn done(&self) -> bool { self.p == self.d.len() }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TxIn { pub prev: Hash, pub idx: u32, pub script_sig: Vec<u8>, pub seq: u32 }
#[derive(Clone, Debug, PartialEq)]
pub struct TxOut { pub value: u64, pub spk: Vec<u8> }
#[derive(Clone, Debug, PartialEq)]
pub struct Tx { pub version: u32, pub ins: Vec<TxIn>, pub outs: Vec<TxOut>, pub locktime: u64 }
impl Tx {
    pub fn ser_into(&self, o: &mut Vec<u8>, strip_sigs: bool) {
        o.extend_from_slice(&self.version.to_le_bytes()); varint(self.ins.len() as u64, o);
        for i in &self.ins { o.extend_from_slice(&i.prev); o.extend_from_slice(&i.idx.to_le_bytes()); if strip_sigs { varint(0, o) } else { varint(i.script_sig.len() as u64, o); o.extend_from_slice(&i.script_sig) } o.extend_from_slice(&i.seq.to_le_bytes()); }
        varint(self.outs.len() as u64, o);
        for t in &self.outs { o.extend_from_slice(&t.value.to_le_bytes()); varint(t.spk.len() as u64, o); o.extend_from_slice(&t.spk); }
        o.extend_from_slice(&self.locktime.to_le_bytes());
    }
    pub fn ser(&self) -> Vec<u8> { let mut o = Vec::new(); self.ser_into(&mut o, false); o }
    pub fn txid(&self) -> Hash { h512(&self.ser()) }
    pub fn parse(c: &mut Cur) -> Option<Tx> {
        let version = c.u32()?; let n = c.varint()?; if n > 100_000 { return None }
        let mut ins = Vec::with_capacity(n as usize);
        for _ in 0..n { let prev: Hash = c.take(64)?.try_into().ok()?; let idx = c.u32()?; let script_sig = c.bytes()?; let seq = c.u32()?; ins.push(TxIn { prev, idx, script_sig, seq }); }
        let m = c.varint()?; if m > 100_000 { return None }
        let mut outs = Vec::with_capacity(m as usize);
        for _ in 0..m { let value = c.u64()?; let spk = c.bytes()?; outs.push(TxOut { value, spk }); }
        let locktime = c.u64()?; Some(Tx { version, ins, outs, locktime })
    }
    pub fn check_standalone(&self, allow_coinbase: bool, ext: bool) -> Result<u64, &'static str> {
        if self.ser().len() > TX_MAX { return Err("tx too large") }
        if self.version != if ext { 2 } else { 1 } { return Err("tx version") } if self.outs.is_empty() { return Err("tx without outputs") } if self.ins.is_empty() { return Err("tx without inputs") }
        if self.is_coinbase() && !allow_coinbase { return Err("coinbase not allowed") }
        if !self.is_coinbase() && self.ins.iter().any(|i| i.prev == [0u8; 64]) { return Err("null prevout") }
        let mut sum = 0u64; for o in &self.outs { if !spk_valid(&o.spk) && !(ext && crate::rules::entry_out_ok(o)) { return Err("bad output type") } if o.value > 210_000_000 * COIN { return Err("value too large") } sum = sum.checked_add(o.value).ok_or("value overflow")?; }
        if sum > 210_000_000 * COIN { return Err("value overflow") }
        let mut seen = std::collections::HashSet::new(); for i in &self.ins { if !seen.insert((i.prev, i.idx)) { return Err("duplicate input") } }
        Ok(sum)
    }
    pub fn is_coinbase(&self) -> bool { self.ins.len() == 1 && self.ins[0].prev == [0u8; 64] && self.ins[0].idx == 0xffff_ffff }
    pub fn sighash(&self, genesis: &Hash, i: u32, prev_value: u64, prev_spk: &[u8]) -> Hash {
        let mut o = SIG_TAG.to_vec(); o.extend_from_slice(genesis); self.ser_into(&mut o, true); o.extend_from_slice(&i.to_le_bytes()); o.extend_from_slice(&prev_value.to_le_bytes()); varint(prev_spk.len() as u64, &mut o); o.extend_from_slice(prev_spk); h512(&o)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Header { pub version: u32, pub prev: Hash, pub merkle: Hash, pub time: u64, pub bits_a: u32, pub bits_b: u32, pub nonce: u64, pub extra: [u8; 64] }
impl Header {
    pub fn ser(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..4].copy_from_slice(&self.version.to_le_bytes()); h[4..68].copy_from_slice(&self.prev); h[68..132].copy_from_slice(&self.merkle);
        h[132..140].copy_from_slice(&self.time.to_le_bytes()); h[140..144].copy_from_slice(&self.bits_a.to_le_bytes()); h[144..148].copy_from_slice(&self.bits_b.to_le_bytes());
        h[148..156].copy_from_slice(&self.nonce.to_le_bytes()); h[156..220].copy_from_slice(&self.extra); h
    }
    pub fn parse(b: &[u8]) -> Option<Header> {
        if b.len() < HEADER_LEN { return None }
        if b[220..256].iter().any(|&x| x != 0) { return None }
        Some(Header { version: u32::from_le_bytes(b[0..4].try_into().ok()?), prev: b[4..68].try_into().ok()?, merkle: b[68..132].try_into().ok()?, time: u64::from_le_bytes(b[132..140].try_into().ok()?),
            bits_a: u32::from_le_bytes(b[140..144].try_into().ok()?), bits_b: u32::from_le_bytes(b[144..148].try_into().ok()?), nonce: u64::from_le_bytes(b[148..156].try_into().ok()?), extra: b[156..220].try_into().ok()? })
    }
    pub fn hash(&self) -> Hash { h512(&self.ser()) }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Block { pub header: Header, pub txs: Vec<Tx> }
impl Block {
    pub fn consensus_size(&self) -> usize { HEADER_LEN + 9 + self.txs.iter().map(|t| t.ser().len()).sum::<usize>() }
    pub fn ser(&self) -> Vec<u8> { let mut o = Vec::new(); o.extend_from_slice(&self.header.ser()); varint(self.txs.len() as u64, &mut o); for t in &self.txs { t.ser_into(&mut o, false) } o }
    pub fn parse(b: &[u8]) -> Option<Block> {
        let header = Header::parse(b)?; let mut c = Cur::new(b); c.p = HEADER_LEN;
        let n = c.varint()?; if n > 1_000_000 { return None } let mut txs = Vec::new(); for _ in 0..n { txs.push(Tx::parse(&mut c)?) }
        if !c.done() { return None } Some(Block { header, txs })
    }
}
pub fn merkle_root(txids: &[Hash]) -> Hash {
    if txids.is_empty() { return [0u8; 64] }
    let mut level: Vec<Hash> = txids.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 { level.push(*level.last().unwrap()) }
        level = level.chunks(2).map(|p| { let mut c = Vec::with_capacity(128); c.extend_from_slice(&p[0]); c.extend_from_slice(&p[1]); h512(&c) }).collect();
    }
    level[0]
}

pub const T_LOCKED: u8 = 0; pub const T_MLDSA: u8 = 1; pub const T_SLHDSA: u8 = 2; pub const T_DUAL: u8 = 3; pub const T_SCRIPT: u8 = 4; pub const T_DATA: u8 = 5;
pub fn spk_valid(spk: &[u8]) -> bool {
    match spk.first() { Some(&T_LOCKED) => spk.len() == 1, Some(&T_MLDSA) | Some(&T_SLHDSA) | Some(&T_DUAL) | Some(&T_SCRIPT) => spk.len() == 65, Some(&T_DATA) => spk.len() <= 1 + 3 + 1024 && { let mut c = Cur::new(&spk[1..]); c.bytes().map(|_| c.done()).unwrap_or(false) }, _ => false }
}
pub fn spk_spendable(spk: &[u8]) -> bool { matches!(spk.first(), Some(&T_MLDSA) | Some(&T_SLHDSA) | Some(&T_DUAL)) }
pub fn verify_spend(spk: &[u8], script_sig: &[u8], msg: &Hash) -> Result<(), &'static str> {
    use crate::mldsa;
    let mut c = Cur::new(script_sig);
    let hash = &spk[1..65];
    match spk[0] {
        T_MLDSA => { let pk = c.bytes().ok_or("sig fmt")?; let sig = c.bytes().ok_or("sig fmt")?; if !c.done() { return Err("sig trailing") } if h512(&pk)[..] != *hash { return Err("pk hash") }
            if mldsa::verify(&pk, msg, &sig) { Ok(()) } else { Err("bad mldsa sig") } }
        T_SLHDSA => { let pk = c.bytes().ok_or("sig fmt")?; let sig = c.bytes().ok_or("sig fmt")?; if !c.done() { return Err("sig trailing") } if h512(&pk)[..] != *hash { return Err("pk hash") }
            slh_verify(&pk, &sig, msg) }
        T_DUAL => { let pk1 = c.bytes().ok_or("sig fmt")?; let pk2 = c.bytes().ok_or("sig fmt")?; let s1 = c.bytes().ok_or("sig fmt")?; let s2 = c.bytes().ok_or("sig fmt")?; if !c.done() { return Err("sig trailing") }
            let mut cat = pk1.clone(); cat.extend_from_slice(&pk2); if h512(&cat)[..] != *hash { return Err("pk hash") }
            if !mldsa::verify(&pk1, msg, &s1) { return Err("bad mldsa sig") }
            slh_verify(&pk2, &s2, msg) }
        _ => Err("unspendable"),
    }
}

fn slh_verify(pk: &[u8], sig: &[u8], msg: &Hash) -> Result<(), &'static str> {
    use fips205::slh_dsa_sha2_256s as sl;
    let pkb: [u8; sl::PK_LEN] = pk.try_into().map_err(|_| "slh pk len")?; let sb: [u8; sl::SIG_LEN] = sig.try_into().map_err(|_| "slh sig len")?;
    let p = sl::PublicKey::try_from_bytes(pkb).map_err(|_| "slh pk")?; if p.verify(msg, &sb, b"") { Ok(()) } else { Err("bad slh-dsa sig") }
}
const CS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
fn polymod(v: &[u8]) -> u32 { let g = [0x3b6a57b2u32, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; let mut c = 1u32; for &x in v { let b = c >> 25; c = ((c & 0x1ffffff) << 5) ^ x as u32; for i in 0..5 { if (b >> i) & 1 == 1 { c ^= g[i] } } } c }
fn hrp_expand(h: &str) -> Vec<u8> { let mut v: Vec<u8> = h.bytes().map(|b| b >> 5).collect(); v.push(0); v.extend(h.bytes().map(|b| b & 31)); v }
fn to5(d: &[u8]) -> Vec<u8> { let mut acc = 0u32; let mut bits = 0; let mut o = Vec::new(); for &b in d { acc = (acc << 8) | b as u32; bits += 8; while bits >= 5 { bits -= 5; o.push(((acc >> bits) & 31) as u8) } } if bits > 0 { o.push(((acc << (5 - bits)) & 31) as u8) } o }
fn from5(d: &[u8]) -> Option<Vec<u8>> { let mut acc = 0u32; let mut bits = 0; let mut o = Vec::new(); for &b in d { acc = (acc << 5) | b as u32; bits += 5; if bits >= 8 { bits -= 8; o.push(((acc >> bits) & 255) as u8) } } if bits >= 5 || (acc & ((1 << bits) - 1)) != 0 { return None } Some(o) }
pub fn address_encode(hrp: &str, spk: &[u8]) -> String {
    let data = to5(spk); let mut v = hrp_expand(hrp); v.extend(&data); v.extend([0u8; 6]); let pm = polymod(&v) ^ 0x2bc830a3;
    let mut s = format!("{}1", hrp); for d in &data { s.push(CS[*d as usize] as char) } for i in 0..6 { s.push(CS[((pm >> (5 * (5 - i))) & 31) as usize] as char) } s
}
pub fn address_decode(hrp: &str, s: &str) -> Option<Vec<u8>> {
    let s = s.to_lowercase(); let (h, d) = s.rsplit_once('1')?; if h != hrp { return None }
    let data: Option<Vec<u8>> = d.bytes().map(|c| CS.iter().position(|&x| x == c).map(|p| p as u8)).collect(); let data = data?;
    if data.len() < 7 { return None } let mut v = hrp_expand(hrp); v.extend(&data); if polymod(&v) != 0x2bc830a3 { return None }
    let spk = from5(&data[..data.len() - 6])?; if !spk_valid(&spk) { return None } Some(spk)
}

pub fn payable_address(hrp: &str, s: &str) -> Result<Vec<u8>, String> {
    let spk = address_decode(hrp, s).ok_or("not a valid address for this network")?;
    if spk_spendable(&spk) { Ok(spk) } else { Err("coins sent to this address could never be spent".into()) }
}
pub fn parse_rbo(s: &str) -> Option<u64> {
    let (w, f) = s.split_once('.').unwrap_or((s, "0"));
    if w.is_empty() || f.is_empty() || f.len() > 8 || !w.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit()) { return None }
    w.parse::<u64>().ok()?.checked_mul(COIN)?.checked_add(format!("{:0<8}", f).parse().ok()?).filter(|v| *v > 0 && *v <= 210_000_000 * COIN)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mldsa_verifier_matches_wycheproof() {
        let mut n = [0; 2];
        for l in include_str!("../tests/mldsa87_wycheproof.txt").lines() {
            let v: Vec<&str> = l.split(' ').collect(); let b = |i: usize| unhex(v[i]).unwrap(); let want = v[0] == "valid";
            let ok = crate::mldsa::verify(&b(1), &b(2), &b(3));
            assert_eq!(ok, want, "vector {}", v[4]); n[want as usize] += 1;
        }
        assert!(n[0] > 0 && n[1] > 0);
    }
    #[test]
    fn slhdsa_agrees_with_independent_implementation() {
        use slh_dsa::{Sha2_256s, Signature, SigningKey, VerifyingKey};
        let k = crate::wallet::Key::gen(T_SLHDSA); let m = h512(b"slh cross-check"); let ss = k.sign(&m).unwrap(); let mut c = Cur::new(&ss); let pk = c.bytes().unwrap(); let sig = c.bytes().unwrap();
        let vk = VerifyingKey::<Sha2_256s>::try_from(&pk[..]).unwrap(); let theirs = |s: &[u8]| Signature::<Sha2_256s>::try_from(s).is_ok_and(|s| vk.try_verify_with_context(&m, &[], &s).is_ok());
        assert!(theirs(&sig) && slh_verify(&pk, &sig, &m).is_ok());
        let sk = SigningKey::<Sha2_256s>::try_from(&k.sk[..]).unwrap(); let s2 = sk.try_sign_with_context(&m, &[], None).unwrap().to_vec();
        assert!(slh_verify(&pk, &s2, &m).is_ok()); assert!(slh_verify(&pk, &sig, &h512(b"other")).is_err());
        for i in (0..sig.len()).step_by(997) { let mut bad = sig.clone(); bad[i] ^= 1; assert!(slh_verify(&pk, &bad, &m).is_err() && !theirs(&bad), "byte {}", i); }
        assert!(slh_verify(&pk, &sig[1..], &m).is_err() && slh_verify(&pk[1..], &sig, &m).is_err());
    }
    #[test]
    fn amounts_and_addresses_are_strict() {
        assert_eq!(parse_rbo("50"), Some(50 * COIN)); assert_eq!(parse_rbo("0.00000001"), Some(1)); assert_eq!(parse_rbo("1.5"), Some(150_000_000));
        for bad in ["", ".", "1.", ".5", "0", "-1", "+1", "1e3", "1.000000001", "210000001", "99999999999999999999", "1 "] { assert_eq!(parse_rbo(bad), None, "{}", bad); }
        let a = |t: u8| address_encode("ribo", &[vec![t], vec![7u8; 64]].concat());
        assert!(payable_address("ribo", &a(T_MLDSA)).is_ok()); assert!(payable_address("tribo", &a(T_MLDSA)).is_err()); assert!(payable_address("ribo", &a(T_SCRIPT)).is_err()); assert!(payable_address("ribo", &address_encode("ribo", &[0])).is_err());
    }
    #[test]
    fn start_bits_roundtrip() {
        let t = target_from_bits(START_BITS, 32);
        assert_eq!(bits_from_target(&t), START_BITS);
        assert_eq!(work(&t, 256), 256);
    }
    #[test]
    fn next_bits_matches_independent_vectors() {
        let mut k = 0;
        for l in include_str!("../tests/asert_vectors.txt").lines() {
            let v: Vec<u64> = l.split(' ').map(|x| x.parse().unwrap()).collect();
            assert_eq!(next_bits(START_BITS, v[2] as u32, 1000, 1000 + v[0], v[1]) as u64, v[3], "{}", l); k += 1;
        }
        assert_eq!(k, 400);
    }
    #[test]
    fn target_scale_is_exact_for_whole_doublings() {
        let bit = |k: usize| { let mut t = vec![0u8; 32]; t[31 - k / 8] = 1 << (k % 8); t };
        for k in 0..256usize {
            assert_eq!(target_scale_pow2(&bit(0), k as i64, 1), bit(k), "ease 2^{}", k);
            assert_eq!(target_scale_pow2(&bit(255), -(k as i64), 1), bit(255 - k), "harden 2^{}", k);
        }
        assert_eq!(target_scale_pow2(&bit(0), 256, 1), vec![0xff; 32]);
    }
}
