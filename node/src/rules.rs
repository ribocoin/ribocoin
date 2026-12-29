use crate::consensus::*;
use std::collections::{BTreeMap, BTreeSet};

pub const WAIT: u64 = 6_720;
pub const WAIT_TIME: u64 = 604_800;
pub const RATE_MIN: u16 = 10; pub const RATE_MAX: u16 = 100; pub const RATE_START: u16 = 10;
pub const FEE_FREE: u128 = 100;
pub const REACH_START: u16 = 3; pub const REACH_MAX: u16 = 1_000;
pub const ADDRS_MIN: usize = 3; pub const ADDRS_MAX: usize = 7;
pub const SKS_MAX: usize = 4; pub const ASIDE_MAX: usize = 8;
pub const ENTRY_MAX: usize = 600_000;
pub const DEEP: u64 = 960;
pub const LATER_MAX: usize = 16;
pub const T_ENTRY: u8 = 6;
const PK: usize = crate::mldsa::PK_LEN; const SIG: usize = crate::mldsa::SIG_LEN;
const TAG_ENT: &[u8] = b"RiboCoinControl"; const TAG_SIG: &[u8] = b"RiboCoinFinal"; const TAG_SET: &[u8] = b"RiboCoinSeal";
const MAGIC: &[u8] = b"RBOC";

pub fn need(n: usize) -> usize { n / 2 + 1 }
pub fn key_id(pk: &[u8]) -> Hash { h512(pk) }
fn dual_addr(a: &[u8]) -> bool { a.len() == 65 && a[0] == T_DUAL }
fn pay_addr(a: &[u8]) -> bool { a.len() == 65 && spk_spendable(a) }

#[derive(Clone, Debug, PartialEq)]
pub enum Change { Rate(u16), FeeAddress(Vec<u8>), Addrs(Vec<Vec<u8>>), NewKey(Vec<u8>), Reach(u16), Rel(Vec<u8>) }
#[derive(Clone, Debug, PartialEq)]
pub struct Later { pub seq: u64, pub height: u64, pub mtp: u64, pub change: Change }

#[derive(Clone, Debug, PartialEq)]
pub struct State {
    pub addrs: Vec<Vec<u8>>,
    pub sks: Vec<Vec<u8>>,
    pub aside: Vec<Vec<u8>>,
    pub gone_ids: BTreeSet<Hash>,
    pub rate: u16, pub fee_address: Vec<u8>, pub reach: u16,
    pub seq: u64,
    pub k3: u64,
    pub used: BTreeSet<Hash>,
    pub later: Vec<Later>,
    pub rel: Option<Vec<u8>>,
}

fn distinct<T: Ord>(v: &[T]) -> bool { v.iter().collect::<BTreeSet<_>>().len() == v.len() }
fn addrs_ok(m: &[Vec<u8>]) -> bool { (ADDRS_MIN..=ADDRS_MAX).contains(&m.len()) && m.iter().all(|a| dual_addr(a)) && distinct(m) }

impl State {
    pub fn start(addrs: Vec<Vec<u8>>, sks: Vec<Vec<u8>>, aside: Vec<Vec<u8>>, fee_address: Vec<u8>) -> Option<State> {
        let keys: Vec<&Vec<u8>> = sks.iter().chain(aside.iter()).collect();
        if !addrs_ok(&addrs) || sks.len() < 2 || sks.len() > SKS_MAX || aside.len() > ASIDE_MAX || !keys.iter().all(|k| k.len() == PK) || !distinct(&keys) || !pay_addr(&fee_address) { return None }
        Some(State { addrs, sks, aside, gone_ids: BTreeSet::new(), rate: RATE_START, fee_address, reach: REACH_START, seq: 0, k3: 0, used: BTreeSet::new(), later: Vec::new(), rel: None })
    }
    pub fn due(&mut self, height: u64, mtp: u64) {
        let mut now: Vec<Later> = Vec::new();
        self.later.retain(|p| { let d = height >= p.height && mtp >= p.mtp.saturating_add(WAIT_TIME); if d { now.push(p.clone()) } !d });
        now.sort_by_key(|p| p.seq);
        for p in now { match p.change {
            Change::Rate(r) => self.rate = r,
            Change::FeeAddress(a) => self.fee_address = a,
            Change::Addrs(m) => { self.addrs = m; self.k3 += 1 }
            Change::Reach(g) => self.reach = g,
            Change::Rel(b) => self.rel = Some(b),
            Change::NewKey(pk) => if self.aside.len() < ASIDE_MAX && !self.gone_ids.contains(&key_id(&pk)) { self.aside.push(pk) },
        } }
    }
    fn waiting(&self) -> impl Iterator<Item = &Vec<u8>> { self.later.iter().filter_map(|p| if let Change::NewKey(pk) = &p.change { Some(pk) } else { None }) }
    pub fn find_key(&self, id: &Hash) -> Option<&Vec<u8>> { self.sks.iter().chain(self.aside.iter()).chain(self.waiting()).find(|pk| key_id(pk) == *id) }
    fn drop_key(&mut self, id: &Hash) {
        self.sks.retain(|pk| key_id(pk) != *id); self.aside.retain(|pk| key_id(pk) != *id);
        self.later.retain(|p| !matches!(&p.change, Change::NewKey(pk) if key_id(pk) == *id));
        self.gone_ids.insert(*id);
    }
    fn can_add(&self, pk: &[u8]) -> bool { let id = key_id(pk); pk.len() == PK && self.find_key(&id).is_none() && !self.gone_ids.contains(&id) && self.aside.len() + self.waiting().count() < ASIDE_MAX }
}

pub const REL_BODY: usize = 8 + 65 + 32 + 32;
fn rel_ok(b: &[u8], addrs: &[Vec<u8>]) -> bool { b.len() == REL_BODY && dual_addr(&b[8..73]) && !addrs.iter().any(|a| a[..] == b[8..73]) && b[73..105] != b[105..] && b[73..105] != [0; 32] && b[105..] != [0; 32] }

#[derive(Clone, Debug, PartialEq)]
pub struct Entry { pub kind: u8, pub seq: u64, pub body: Vec<u8>, pub sigs: Vec<(u8, u8, Vec<u8>)> }

fn list_len(d: &[u8], at: usize) -> Option<usize> { Some(1 + *d.get(at)? as usize * 65) }
fn parse_list(b: &[u8]) -> Option<Vec<Vec<u8>>> {
    let n = *b.first()? as usize; if b.len() != 1 + n * 65 { return None }
    let m: Vec<Vec<u8>> = b[1..].chunks(65).map(|c| c.to_vec()).collect(); addrs_ok(&m).then_some(m)
}
fn u16le(b: &[u8]) -> u16 { u16::from_le_bytes([b[0], b[1]]) }
fn u64le(b: &[u8]) -> u64 { u64::from_le_bytes(b[..8].try_into().unwrap()) }

impl Entry {
    pub fn parse(d: &[u8]) -> Option<Entry> {
        if d.len() > ENTRY_MAX { return None }
        let mut c = Cur::new(d);
        if c.take(4)? != MAGIC { return None }
        let kind = c.u8()?; let seq = c.u64()?;
        let len = match kind { 1 | 11 => 2, 2 => 65, 3 => list_len(d, c.p)?, 4 => PK, 5 | 6 => 64, 7 => 8, 8 => 64 + 8 + 2 * (64 + SIG), 9 => 72 + list_len(d, c.p + 72)?, 10 => 72 + PK, 12 => 74, 13 => REL_BODY, 14 => 72 + REL_BODY, _ => return None };
        let body = c.take(len)?.to_vec();
        let count = c.u8()?; let mut sigs = Vec::with_capacity(count as usize);
        for _ in 0..count { let role = c.u8()?; let index = c.u8()?; let at = c.p; for _ in 0..4 { c.bytes()?; } sigs.push((role, index, d[at..c.p].to_vec())); }
        c.done().then_some(Entry { kind, seq, body, sigs })
    }
    pub fn ser(&self) -> Vec<u8> {
        let mut o = MAGIC.to_vec(); o.push(self.kind); o.extend_from_slice(&self.seq.to_le_bytes()); o.extend_from_slice(&self.body); o.push(self.sigs.len() as u8);
        for (role, index, item) in &self.sigs { o.push(*role); o.push(*index); o.extend_from_slice(item); } o
    }
    pub fn msg(&self, genesis: &Hash) -> Hash {
        let mut m = TAG_ENT.to_vec(); m.extend_from_slice(genesis); m.push(self.kind); m.extend_from_slice(&self.seq.to_le_bytes()); m.extend_from_slice(&self.body); h512(&m)
    }
    pub fn spk(&self) -> Vec<u8> { let n = self.ser(); let mut o = vec![T_ENTRY]; varint(n.len() as u64, &mut o); o.extend_from_slice(&n); o }
}
pub fn entry_out_ok(o: &TxOut) -> bool { o.value == 0 && entry_bytes(&o.spk).and_then(Entry::parse).is_some() }
pub fn entry_key(n: &Entry) -> Hash { let mut k = vec![if n.seq > 0 { 0 } else { n.kind }]; if n.seq > 0 { k.extend_from_slice(&n.seq.to_le_bytes()) } else if n.kind == 8 { k.extend_from_slice(&n.body[..64]) } else { k.extend_from_slice(&n.body) } h512(&k) }
pub fn entry_bytes(spk: &[u8]) -> Option<&[u8]> {
    if spk.first() != Some(&T_ENTRY) { return None }
    let mut c = Cur::new(&spk[1..]); let n = c.varint()?; if n > ENTRY_MAX as u64 { return None }
    let b = c.take(n as usize)?; c.done().then_some(b)
}

pub struct Ctx<'a> { pub height: u64, pub mtp: u64, pub start: u64, pub rel_from: u64, pub genesis: &'a Hash, pub hash_at: &'a dyn Fn(u64) -> Option<Hash> }

fn count_sigs(n: &Entry, addrs: &[Vec<u8>], new: Option<&[Vec<u8>]>, msg: &Hash) -> Result<(usize, usize), &'static str> {
    let (mut c0, mut c1) = (0, 0); let mut last: Option<(u8, u8)> = None;
    for (role, index, item) in &n.sigs {
        if last.is_some_and(|l| (*role, *index) <= l) { return Err("n:3") } last = Some((*role, *index));
        let addr = match role { 0 => addrs.get(*index as usize), 1 => new.and_then(|m| m.get(*index as usize)), _ => None }.ok_or("n:21")?;
        verify_spend(addr, item, msg).map_err(|_| "n:8")?;
        if *role == 0 { c0 += 1 } else { c1 += 1 }
    }
    Ok((c0, c1))
}

pub fn apply(w: &mut State, n: &Entry, cx: &Ctx) -> Result<(), &'static str> {
    if matches!(n.kind, 13 | 14) && cx.height < cx.rel_from { return Err("n:15") }
    let msg = n.msg(cx.genesis); let b = &n.body;
    if n.kind == 8 {
        if n.seq != 0 || !n.sigs.is_empty() { return Err("n:17") }
        let id: Hash = b[..64].try_into().unwrap(); let h = u64le(&b[64..72]);
        let (h1, s1) = (&b[72..136], &b[136..136 + SIG]); let (h2, s2) = (&b[136 + SIG..200 + SIG], &b[200 + SIG..]);
        if h < cx.start || h1 >= h2 { return Err("n:5") }
        let pk = w.find_key(&id).ok_or("n:11")?.clone();
        for (hash, sig) in [(h1, s1), (h2, s2)] { if !crate::mldsa::verify(&pk, &sig_msg(cx.genesis, h, hash.try_into().unwrap()), sig) { return Err("n:26") } }
        w.drop_key(&id); return Ok(())
    }
    let all = matches!(n.kind, 9 | 10 | 12 | 14);
    let by_all = n.sigs.iter().filter(|s| s.0 == 0).count(); let mut used_key = None;
    if all {
        if n.seq != 0 || by_all != w.addrs.len() { return Err("n:2") }
        let rh = u64le(&b[..8]); let rhash: Hash = b[8..72].try_into().unwrap();
        if rh >= cx.height || cx.height > rh.saturating_add(WAIT) { return Err("n:19") }
        let mut kb = vec![n.kind]; kb.extend_from_slice(b); let k = h512(&kb); if w.used.contains(&k) { return Err("n:7") } used_key = Some(k);
        if (cx.hash_at)(rh) != Some(rhash) { return Err("n:19") }
    } else {
        if n.seq != w.seq + 1 { return Err("n:23") }
        if by_all < need(w.addrs.len()) { return Err("n:12") }
    }
    let new = match n.kind { 3 => Some(parse_list(b).ok_or("n:1")?), 9 => Some(parse_list(&b[72..]).ok_or("n:1")?), _ => None };
    let (_, c1) = count_sigs(n, &w.addrs, new.as_deref(), &msg)?;
    if let Some(m) = &new { if c1 != m.len() { return Err("n:16") } }
    if matches!(n.kind, 1 | 2 | 11) && w.later.iter().filter(|p| matches!(p.change, Change::Rate(_) | Change::FeeAddress(_) | Change::Reach(_))).count() >= LATER_MAX { return Err("n:24") }
    let wait = |change| Later { seq: n.seq, height: cx.height + WAIT, mtp: cx.mtp, change };
    match n.kind {
        1 => { let r = u16le(b); if !(RATE_MIN..=RATE_MAX).contains(&r) { return Err("n:9") } w.later.push(wait(Change::Rate(r))) }
        2 => { if !pay_addr(b) { return Err("n:20") } w.later.push(wait(Change::FeeAddress(b.clone()))) }
        3 => { if w.later.iter().any(|p| matches!(p.change, Change::Addrs(_))) { return Err("n:4") } w.later.push(wait(Change::Addrs(new.unwrap()))) }
        4 => { if !w.can_add(b) { return Err("n:13") } w.later.push(wait(Change::NewKey(b.clone()))) }
        5 => { let id: Hash = b[..].try_into().unwrap(); if w.find_key(&id).is_none() { return Err("n:25") } w.drop_key(&id) }
        6 => { let id: Hash = b[..].try_into().unwrap(); let at = w.aside.iter().position(|pk| key_id(pk) == id).ok_or("n:6")?; if w.sks.len() >= SKS_MAX { return Err("n:18") } let pk = w.aside.remove(at); w.sks.push(pk) }
        7 => { let s = u64le(b); let at = w.later.iter().position(|p| p.seq == s && s != 0).ok_or("n:10")?; w.later.remove(at); }
        11 => { let g = u16le(b); if g > REACH_MAX { return Err("n:22") } w.later.push(wait(Change::Reach(g))) }
        13 => { if w.later.iter().any(|p| matches!(p.change, Change::Rel(_))) { return Err("n:4") } if !rel_ok(b, &w.addrs) { return Err("n:27") } w.later.push(wait(Change::Rel(b.clone()))) }
        14 => { if !rel_ok(&b[72..], &w.addrs) { return Err("n:27") } w.rel = Some(b[72..].to_vec()); w.later.retain(|p| !matches!(p.change, Change::Rel(_))) }
        9 => { w.addrs = new.unwrap(); w.later.clear() }
        10 => { let pk = &b[72..]; if !w.can_add(pk) { return Err("n:13") } w.aside.push(pk.to_vec()) }
        12 => { let g = u16le(&b[72..]); if g > REACH_MAX { return Err("n:22") } w.reach = g; w.later.retain(|p| !matches!(p.change, Change::Reach(_))) }
        _ => return Err("n:15"),
    }
    if let Some(k) = used_key { w.used.insert(k); } else { w.seq += 1 }
    Ok(())
}

fn tag_msg(tag: &[u8], genesis: &Hash, height: u64, block: &Hash) -> Hash { let mut m = tag.to_vec(); m.extend_from_slice(genesis); m.extend_from_slice(&height.to_le_bytes()); m.extend_from_slice(block); h512(&m) }
pub fn sig_msg(genesis: &Hash, height: u64, block: &Hash) -> Hash { tag_msg(TAG_SIG, genesis, height, block) }
pub fn set_msg(genesis: &Hash, height: u64, block: &Hash) -> Hash { tag_msg(TAG_SET, genesis, height, block) }
pub fn sig_need(sks: usize) -> Option<usize> { (sks >= 2).then(|| need(sks).max(2)) }
pub fn grp_lvl(st: &State, genesis: &Hash, height: u64, block: &Hash, sigs: &[(u8, Vec<u8>)]) -> u8 {
    let msg = set_msg(genesis, height, block); let mut last: Option<u8> = None;
    for (index, item) in sigs {
        if last.is_some_and(|l| *index <= l) { return 0 } last = Some(*index);
        let Some(addr) = st.addrs.get(*index as usize) else { return 0 }; if verify_spend(addr, item, &msg).is_err() { return 0 }
    }
    if sigs.len() == st.addrs.len() { 3 } else if sigs.len() >= need(st.addrs.len()) { 2 } else { 0 }
}

pub fn network_fee_ok(ins: &[(&[u8], u64)], outs: &[TxOut], size: usize, rate: u16, fee_address: &[u8]) -> Result<(), &'static str> {
    let (required, paid) = fee_parts(ins, outs, size, rate, fee_address)?;
    if paid >= required { Ok(()) } else { Err("network fee too low") }
}
pub fn fee_parts(ins: &[(&[u8], u64)], outs: &[TxOut], size: usize, rate: u16, fee_address: &[u8]) -> Result<(u128, u128), &'static str> {
    let mut flow: BTreeMap<&[u8], (u128, u128)> = BTreeMap::new(); let (mut tin, mut tout) = (0u128, 0u128);
    for (spk, v) in ins { flow.entry(*spk).or_default().0 += *v as u128; tin += *v as u128; }
    for o in outs { flow.entry(&o.spk[..]).or_default().1 += o.value as u128; tout += o.value as u128; }
    if tout > tin { return Err("outputs exceed inputs") }
    if ins.iter().any(|(spk, _)| *spk == fee_address) { return Ok((0, 0)) }
    let gained: u128 = flow.iter().filter(|(x, _)| **x != fee_address).map(|(_, (i, o))| o.saturating_sub(*i)).sum();
    let base = gained + (tin - tout).saturating_sub(FEE_FREE * size as u128);
    let required = base * rate as u128 / 10_000;
    let paid = flow.get(fee_address).map_or(0, |f| f.1);
    Ok((required, paid))
}
