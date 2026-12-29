use crate::consensus::*;

pub const REL: u64 = 2;
const RKEY: &str = "ribo1q0h7vpsvcwtv0gy7un5pzul4emma3a4hmmm940c37w9w3r5j83k29ldazgwhl08gdd0923gvuyvyzzn7knku3nk2mtwkq9hkh98zhsywg490vj";
const K1: &str = "a6425064b71719537fd06b5a1ea9034bfebd73d39233ab1f58e8a8b147ab5c75";
const K3: &str = "419982203fca4fd691e1e588c30887ac437e16dde7c6900146248861ffb40362";
const TAG: &[u8] = b"RiboCoinRelease";
const AHEAD: u64 = 20;

#[derive(Clone, Debug, PartialEq)]
pub struct Keys { pub low: u64, pub spk: Vec<u8>, pub k1: [u8; 32], pub k3: [u8; 32] }
#[derive(Clone, Debug, PartialEq)]
pub struct Notice { pub num: u64, pub sum: [u8; 32] }
pub struct News { pub net: Hash, pub keys: Keys, pub top: Option<Notice>, raw: Option<Vec<u8>>, file: Option<String> }

fn key32(s: &str) -> [u8; 32] { unhex(s).and_then(|b| b.try_into().ok()).expect("built-in value") }
pub fn built_in() -> Keys { Keys { low: 0, spk: address_decode("ribo", RKEY).expect("built-in value"), k1: key32(K1), k3: key32(K3) } }
impl Keys {
    pub fn read(b: &[u8]) -> Option<Keys> { let mut c = Cur::new(b); let k = Keys { low: c.u64()?, spk: c.take(65)?.to_vec(), k1: c.take(32)?.try_into().ok()?, k3: c.take(32)?.try_into().ok()? }; (c.done() && k.spk[0] == T_DUAL).then_some(k) }
    pub fn ser(&self) -> Vec<u8> { [&self.low.to_le_bytes()[..], &self.spk, &self.k1, &self.k3].concat() }
}
pub fn msg(net: &Hash, body: &[u8]) -> Hash { h512(&[TAG, &net[..], body].concat()) }
pub fn notice_body(num: u64, sum: &[u8; 32]) -> Vec<u8> { [&[1u8][..], &num.to_le_bytes(), sum].concat() }
fn parse(p: &[u8]) -> Option<(u64, [u8; 32], &[u8])> { let mut c = Cur::new(p); if c.u8()? != 1 { return None } let num = c.u64()?; let sum = c.take(32)?.try_into().ok()?; let at = c.p; for _ in 0..4 { c.bytes()?; } c.done().then(|| (num, sum, &p[at..])) }

pub fn ssh_line(k: &[u8; 32]) -> String {
    let b = [&[0u8, 0, 0, 11][..], b"ssh-ed25519", &[0, 0, 0, 32], k].concat(); let a = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; let mut s = String::from("ssh-ed25519 ");
    for c in b.chunks(3) { let v = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32; for i in 0..4 { s.push(if i <= c.len() { a[(v >> (18 - 6 * i)) as usize & 63] as char } else { '=' }); } } s
}

impl News {
    pub fn new(net: Hash) -> News { News { net, keys: built_in(), top: None, raw: None, file: None } }
    pub fn load(net: Hash, dir: &str, rel: Option<&[u8]>) -> News {
        let mut n = News::new(net); n.set_keys(rel); let file = format!("{}/news.dat", dir); if let Some(p) = std::fs::read_to_string(&file).ok().and_then(|t| unhex(t.trim())) { let _ = n.take(&p); } n.file = Some(file); n
    }
    fn save(&self) {
        let Some(f) = &self.file else { return }; let t = self.raw.as_ref().map_or(String::new(), |r| hex(r) + "\n");
        if let Err(e) = std::fs::write(format!("{}.tmp", f), t).and_then(|_| std::fs::rename(format!("{}.tmp", f), f)) { eprintln!("[ribocoin] cannot write {}: {}", f, e); }
    }
    pub fn set_keys(&mut self, rel: Option<&[u8]>) {
        let k = rel.and_then(Keys::read).unwrap_or_else(built_in); if k == self.keys { return }
        if k.spk != self.keys.spk || self.top.as_ref().is_some_and(|t| t.num < k.low) { self.top = None; self.raw = None; }
        self.keys = k; self.save();
    }
    pub fn take(&mut self, p: &[u8]) -> Result<bool, &'static str> {
        let (num, sum, it) = parse(p).ok_or("u1")?; if num < self.keys.low || self.top.as_ref().is_some_and(|t| num <= t.num) { return Ok(false) } if num > REL + AHEAD { return Err("u6") }
        verify_spend(&self.keys.spk, it, &msg(&self.net, &notice_body(num, &sum))).map_err(|_| "u2")?;
        self.top = Some(Notice { num, sum }); self.raw = Some(p.to_vec()); self.save(); Ok(true)
    }
    pub fn mark(&self) -> Vec<u8> { self.top.as_ref().map_or(0, |t| t.num).to_le_bytes().to_vec() }
    pub fn newer_than(&self, p: &[u8]) -> Option<Vec<u8>> { let n = u64::from_le_bytes(p.try_into().ok()?); if self.top.as_ref()?.num > n { self.raw.clone() } else { None } }
    pub fn code(&self) -> Option<u16> { if REL < self.keys.low { Some(101) } else if self.top.as_ref().is_some_and(|t| t.num > REL) { Some(100) } else { None } }
    pub fn list_ok(&self, list: &[u8], p: &[u8]) -> Result<u64, &'static str> {
        use sha2::{Digest, Sha256}; let (num, sum, it) = parse(p).ok_or("u1")?;
        if Sha256::digest(list)[..] != sum || list.split(|b| *b == b'\n').next() != Some(format!("ribocoin-release {}", num).as_bytes()) { return Err("u4") }
        verify_spend(&self.keys.spk, it, &msg(&self.net, &notice_body(num, &sum))).map_err(|_| "u2")?;
        if num < self.keys.low { return Err("u5") } Ok(num)
    }
}
