use crate::consensus::*;
use crate::mldsa; use fips205::slh_dsa_sha2_256s as sl; use fips205::traits::{KeyGen, SerDes, Signer};
#[allow(unused_imports)] use KeyGen as _K;

pub struct Key { pub t: u8, pub pk: Vec<u8>, pub sk: Vec<u8>, pub pk2: Vec<u8>, pub sk2: Vec<u8> }
impl Key {
    pub fn gen(t: u8) -> Key { match t { T_MLDSA => { let (pk, sk) = mldsa::keypair(); Key { t, pk, sk, pk2: vec![], sk2: vec![] } } T_SLHDSA => { let (p, s) = sl::try_keygen().expect("slh keygen"); Key { t, pk: p.into_bytes().to_vec(), sk: s.into_bytes().to_vec(), pk2: vec![], sk2: vec![] } } _ => { let (pk, sk) = mldsa::keypair(); let (p2, s2) = sl::try_keygen().expect("slh keygen"); Key { t: T_DUAL, pk, sk, pk2: p2.into_bytes().to_vec(), sk2: s2.into_bytes().to_vec() } } } }
    pub fn spk(&self) -> Vec<u8> { let mut o = vec![self.t]; let h = if self.t == T_DUAL { let mut c = self.pk.clone(); c.extend_from_slice(&self.pk2); h512(&c) } else { h512(&self.pk) }; o.extend_from_slice(&h); o }
    pub fn address(&self, hrp: &str) -> String { address_encode(hrp, &self.spk()) }
    fn text(&self) -> String { format!("ribocoin-key v1\n{}\n{}\n{}\n{}\n{}\n", self.t, hex(&self.pk), hex(&self.sk), hex(&self.pk2), hex(&self.sk2)) }
    pub fn save(&self, path: &str, pass: Option<&str>) -> std::io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt; use std::io::Write;
        let raw = match pass { Some(p) => lock(&self.text(), p)?, None => self.text().into_bytes() };
        let tmp = format!("{}.{}.tmp", path, std::process::id()); let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        let r = f.write_all(&raw).and_then(|_| f.sync_all()).and_then(|_| match std::fs::hard_link(&tmp, path) { Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists && !std::path::Path::new(path).exists() => std::fs::rename(&tmp, path), r => r }); let _ = std::fs::remove_file(&tmp); r?;
        let dir = std::path::Path::new(path).parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(std::path::Path::new(".")); std::fs::File::open(dir)?.sync_all()
    }
    pub fn load(path: &str) -> Result<Key, String> {
        if !std::fs::read(path).is_ok_and(|r| r.starts_with(LOCKED)) { return Self::load_with(path, "") }
        for _ in 0..3 { match Self::load_with(path, &ask(&format!("Passphrase for {}: ", path))?) { Err(e) if e == WRONG => eprintln!("{}", e), r => return r } }
        Err(WRONG.into())
    }
    pub fn load_with(path: &str, pass: &str) -> Result<Key, String> {
        let k = Self::read(path, pass)?.ok_or(format!("{} is missing or not a Ribocoin key file", path))?;
        if k.can_sign() { Ok(k) } else { Err(format!("{} is damaged: it cannot sign for its own address. Restore a backup", path)) }
    }
    pub fn can_sign(&self) -> bool {
        let lens_ok = match self.t { T_MLDSA => true, T_SLHDSA => self.sk.len() == sl::SK_LEN, T_DUAL => self.sk2.len() == sl::SK_LEN, _ => false };
        let pair_ok = self.t == T_SLHDSA || mldsa::public_from_secret(&self.sk).as_ref() == Some(&self.pk);
        let m = h512(b"Ribocoin key self-test"); lens_ok && pair_ok && self.sign(&m).is_some_and(|s| verify_spend(&self.spk(), &s, &m).is_ok())
    }
    fn read(path: &str, pass: &str) -> Result<Option<Key>, String> {
        let Ok(raw) = std::fs::read(path) else { return Ok(None) }; let raw = if raw.starts_with(LOCKED) { unlock(&raw, pass)? } else { raw }; Ok(String::from_utf8(raw).ok().and_then(|s| Self::parse(&s)))
    }
    fn parse(s: &str) -> Option<Key> { let l: Vec<&str> = s.lines().collect(); if l.first() != Some(&"ribocoin-key v1") || l.len() < 6 { return None } Some(Key { t: l[1].parse().ok()?, pk: unhex(l[2])?, sk: unhex(l[3])?, pk2: unhex(l[4])?, sk2: unhex(l[5])? }) }
    pub fn sign(&self, msg: &Hash) -> Option<Vec<u8>> {
        let mut o = Vec::new();
        match self.t {
            T_MLDSA => { let s = mldsa::sign(&self.sk, msg)?; varint(self.pk.len() as u64, &mut o); o.extend_from_slice(&self.pk); varint(s.len() as u64, &mut o); o.extend_from_slice(&s); }
            T_SLHDSA => { let s = slh_sign(&self.sk, msg)?; varint(self.pk.len() as u64, &mut o); o.extend_from_slice(&self.pk); varint(s.len() as u64, &mut o); o.extend_from_slice(&s); }
            _ => { let s1 = mldsa::sign(&self.sk, msg)?; let s2 = slh_sign(&self.sk2, msg)?; for b in [&self.pk, &self.pk2, &s1, &s2] { varint(b.len() as u64, &mut o); o.extend_from_slice(b); } }
        }
        Some(o)
    }
}
const LOCKED: &[u8] = b"age-encryption.org/";
const WRONG: &str = "wrong passphrase, or the key file is damaged";
fn lock(text: &str, pass: &str) -> std::io::Result<Vec<u8>> {
    use std::io::Write; let mut r = age::scrypt::Recipient::new(pass.to_string().into()); r.set_work_factor(18);
    let e = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).map_err(std::io::Error::other)?;
    let mut o = Vec::new(); let mut w = e.wrap_output(&mut o)?; w.write_all(text.as_bytes())?; w.finish()?; Ok(o)
}
fn unlock(raw: &[u8], pass: &str) -> Result<Vec<u8>, String> {
    use std::io::Read; let mut id = age::scrypt::Identity::new(pass.to_string().into()); id.set_max_work_factor(20);
    let d = age::Decryptor::new(raw).map_err(|_| WRONG)?; let r = d.decrypt(std::iter::once(&id as &dyn age::Identity)).map_err(|_| WRONG)?;
    let mut o = Vec::new(); r.take(1_000_000).read_to_end(&mut o).map_err(|_| WRONG)?; Ok(o)
}
fn ask(q: &str) -> Result<String, String> { rpassword::prompt_password(q).map_err(|_| "a passphrase must be typed in a terminal".into()) }
pub fn pass_fault(p: &str) -> Option<&'static str> {
    if p.len() < 8 { return Some("use at least 8 characters") } if p.len() > 1000 { return Some("it is too long") }
    if !p.chars().all(|c| (' '..='~').contains(&c)) { return Some("use only English letters, digits, spaces and common signs") }
    if p.trim() != p { return Some("it must not start or end with a space") } None
}
pub fn new_pass() -> Result<Option<String>, String> {
    loop {
        let p = ask("New passphrase for the key file, at least 8 characters (empty for none): ")?;
        if !p.is_empty() { if let Some(e) = pass_fault(&p) { eprintln!("{}", e); continue } }
        if ask("The same again: ")? != p { eprintln!("the two are not the same"); continue }
        if p.is_empty() { eprintln!("no passphrase: anyone who copies this file can spend the coins") } return Ok((!p.is_empty()).then_some(p));
    }
}
fn slh_sign(sk: &[u8], msg: &Hash) -> Option<Vec<u8>> { let skb: [u8; sl::SK_LEN] = sk.try_into().ok()?; sl::PrivateKey::try_from_bytes(skb).ok().and_then(|k| k.try_sign(msg, b"", true).ok()).map(|s| s.to_vec()) }
pub fn build_tx(key: &Key, genesis: &Hash, utxos: &[(Hash, u32, u64)], to_spk: &[u8], amount: u64, fee_rate: u64, net: Option<(u16, &[u8])>) -> Result<Tx, String> {
    let nf0 = match net { Some((rate, f)) if to_spk != key.spk() && to_spk != f && key.spk() != f => (amount as u128 * rate as u128 / 10_000) as u64, _ => 0 };
    let base = if net.is_some() { 300 } else { 200 };
    if amount > u64::MAX / 4 || fee_rate > 1_000_000 { return Err("the amount is too large".into()) }
    let my = key.spk(); let sig_size = match key.t { T_MLDSA => 7300u64, T_SLHDSA => 29900, _ => 37300 };
    let mut utxos = utxos.to_vec(); utxos.sort_by(|a, b| b.2.cmp(&a.2)); let max_ins = ((TX_MAX as u64 - 10_000) / (sig_size + 80)) as usize;
    let mut more = 0u64;
    for _ in 0..4 {
        let nf = nf0 + more; let amount_all = amount.checked_add(nf).ok_or("the amount is too large")?; let mut ins = Vec::new(); let mut total = 0u64;
        for (t, i, v) in &utxos { if ins.len() == max_ins { let room = total.saturating_sub((ins.len() as u64 * (sig_size + 70) + base) * fee_rate); let most = match net { Some((rate, _)) => (room as u128 * 10_000 / (10_000 + rate as u128)) as u64, None => room }; return Err(format!("too many small coins for one payment: send at most about {} RBO at a time (the fees are already taken off)", most / COIN)) } ins.push(TxIn { prev: *t, idx: *i, script_sig: vec![], seq: 0xffff_ffff }); total = total.checked_add(*v).ok_or("the node reported impossible amounts")?; let fee = (ins.len() as u64 * (sig_size + 70) + base) * fee_rate; if total >= amount_all + fee { break } }
        let fee = (ins.len() as u64 * (sig_size + 70) + base) * fee_rate; if total < amount_all + fee { return Err(format!("insufficient: have {} need {}", total, amount_all + fee)) }
        let mut outs = vec![TxOut { value: amount, spk: to_spk.to_vec() }]; if nf > 0 { outs.push(TxOut { value: nf, spk: net.unwrap().1.to_vec() }) }
        let change = total - amount_all - fee; if change > 0 { outs.push(TxOut { value: change, spk: my.clone() }) }
        let mut tx = Tx { version: if net.is_some() { 2 } else { 1 }, ins, outs, locktime: 0 };
        let vals: Vec<u64> = tx.ins.iter().map(|i| utxos.iter().find(|(t, x, _)| *t == i.prev && *x == i.idx).unwrap().2).collect();
        for k in 0..tx.ins.len() { let m = tx.sighash(genesis, k as u32, vals[k], &my); tx.ins[k].script_sig = key.sign(&m).ok_or("this key cannot sign")?; }
        let Some((rate, f)) = net else { return Ok(tx) };
        let spent: Vec<(&[u8], u64)> = vals.iter().map(|v| (&my[..], *v)).collect();
        let (required, paid) = crate::rules::fee_parts(&spent, &tx.outs, tx.ser().len(), rate, f).map_err(|e| e.to_string())?;
        if paid >= required { return Ok(tx) }
        more += (required - paid) as u64;
    }
    Err("could not build this payment".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn damaged_key_file_is_refused() {
        for t in [T_MLDSA, T_SLHDSA, T_DUAL] {
            let p = std::env::temp_dir().join(format!("ribo-key-test-{}-{}", std::process::id(), t)).to_string_lossy().into_owned(); let _ = std::fs::remove_file(&p);
            let k = Key::gen(t); k.save(&p, None).unwrap(); assert_eq!(Key::load(&p).unwrap().spk(), k.spk());
            let mut bad = Key::read(&p, "").unwrap().unwrap(); bad.sk[0] ^= 1; std::fs::remove_file(&p).unwrap(); bad.save(&p, None).unwrap();
            assert!(Key::load(&p).is_err()); std::fs::remove_file(&p).unwrap();
        }
    }
    #[test]
    fn payment_size_is_capped() {
        let k = Key::gen(T_MLDSA); let to = k.spk(); let g = [1u8; 64];
        let u: Vec<(Hash, u32, u64)> = (0..200u32).map(|i| ([2u8; 64], i, 50 * COIN)).collect();
        assert!(build_tx(&k, &g, &u, &to, 9_000 * COIN, 1, None).unwrap_err().contains("at a time"));
        assert!(build_tx(&k, &g, &u, &to, 6_000 * COIN, 1, None).unwrap().ser().len() <= TX_MAX);
    }
}
