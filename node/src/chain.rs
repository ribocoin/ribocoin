use crate::consensus::*;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

#[derive(Clone, Debug)]
pub struct Meta {
    pub header: Header, pub hash: Hash, pub height: u64, pub size: usize, pub offset: u64, pub len: u32, pub seq: u64,
    pub chainwork: u128,
    pub anchor: Option<(u64, u32)>, pub n_since: u64,
    pub next_bits: u32,
}
#[derive(Clone, Debug)]
pub struct Utxo { pub value: u64, pub spk: Vec<u8>, pub height: u64, pub coinbase: bool }
pub struct Params { pub magic: [u8; 4], pub hrp: String, pub genesis: Header, pub genesis_txid: Hash, pub genesis_txs: Vec<Tx>, pub launch_time: u64, pub ext: Option<Ext> }
#[derive(Clone)]
pub struct Ext { pub start: u64, pub rel_from: u64, pub state: crate::rules::State,
    pub pin: Option<(u64, Hash)> }

#[derive(Clone, Debug, PartialEq)]
pub struct Mark { pub height: u64, pub lvl: u8, pub k3: u64, pub sgn: Vec<(Hash, Vec<u8>)>, pub grp: Vec<(u8, Vec<u8>)> }
impl Mark {
    fn to_line(&self, h: &Hash) -> String {
        let j = |v: Vec<String>| if v.is_empty() { "-".to_string() } else { v.join(",") };
        let body = format!("{} {} {} {} {} {}", hex(h), self.height, self.lvl, self.k3, j(self.sgn.iter().map(|(i, s)| format!("{}:{}", hex(i), hex(s))).collect()), j(self.grp.iter().map(|(i, s)| format!("{}:{}", i, hex(s))).collect()));
        format!("{} {}", body, hex(&h512(body.as_bytes())[..4]))
    }
    fn from_line(l: &str) -> Option<(Hash, Mark)> {
        let (body, sum) = l.rsplit_once(' ')?; if hex(&h512(body.as_bytes())[..4]) != sum { return None }
        let w: Vec<&str> = body.split(' ').collect(); if w.len() != 6 { return None }
        let sgn = if w[4] == "-" { vec![] } else { w[4].split(',').map(|p| { let (a, b) = p.split_once(':')?; Some((unhex(a)?.try_into().ok()?, unhex(b)?)) }).collect::<Option<Vec<(Hash, Vec<u8>)>>>()? };
        let grp = if w[5] == "-" { vec![] } else { w[5].split(',').map(|p| { let (a, b) = p.split_once(':')?; Some((a.parse().ok()?, unhex(b)?)) }).collect::<Option<Vec<(u8, Vec<u8>)>>>()? };
        Some((unhex(w[0])?.try_into().ok()?, Mark { height: w[1].parse().ok()?, lvl: w[2].parse().ok()?, k3: w[3].parse().ok()?, sgn, grp }))
    }
}
#[derive(Clone, Copy, Default)]
pub struct OpenOpts { pub verify: bool }

pub struct Chain {
    _lock: File,
    pub params: Params, pub dir: String, file: File,
    pub blocks: HashMap<Hash, Meta>, pub invalid: HashSet<Hash>,
    pub by_height: Vec<Hash>,
    pub utxo: HashMap<(Hash, u32), Utxo>,
    undo: HashMap<Hash, Vec<((Hash, u32), Utxo)>>,
    pub mempool: HashMap<Hash, Tx>, pub mempool_max: usize,
    pub seq: u64, pub log: Vec<String>, replaying: bool,
    side_bytes: u64,
    pub states: HashMap<Hash, std::sync::Arc<crate::rules::State>>,
    pub marks: HashMap<Hash, Mark>, sigs: HashMap<Hash, Vec<(Hash, Vec<u8>)>>, signed: HashMap<(u64, Hash), Vec<(Hash, Vec<u8>)>>, pub dups: Vec<crate::rules::Entry>,
    children: HashMap<Hash, Vec<Hash>>, main_marks: std::collections::BTreeMap<u64, Hash>, pruned_len: usize,
    path_ok: Option<HashSet<Hash>>,
    late: HashMap<Hash, (u64, Vec<Hash>)>,
    said: HashSet<(Hash, Hash)>, leaves: HashMap<Hash, (Hash, Hash)>,
    free: HashSet<Hash>,
}
pub const MEMPOOL_MAX: usize = 5000; const MEMPOOL_BYTES: usize = 64_000_000;
const SIDE_BYTES: u64 = 1_000_000_000;
fn tx_bytes(t: &Tx) -> usize { t.ins.iter().map(|i| i.script_sig.len() + 80).sum::<usize>() + t.outs.iter().map(|o| o.spk.len() + 16).sum::<usize>() }
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }

const REC_HEAD: u64 = 12;
fn checksum(raw: &[u8]) -> [u8; 8] { h512(raw)[..8].try_into().unwrap() }
fn halt(e: &str) -> ! { crate::restart(&format!("chain data problem ({})", e)) }
pub fn pow_ok(h: &Header) -> bool { meets(&pow_a(&h.ser()), &target_from_bits(h.bits_a, 32)) }
pub fn submit(chain: &std::sync::Mutex<Chain>, blk: Block) -> Result<bool, String> {
    chain.lock().unwrap().check(&blk)?;
    if !pow_ok(&blk.header) { return Err("pow above target".into()) }
    chain.lock().unwrap().accept_pow_checked(blk, None)
}

impl Chain {
    pub fn open(dir: &str, params: Params, opts: OpenOpts) -> std::io::Result<Chain> {
        std::fs::create_dir_all(dir)?;
        let lock = File::create(format!("{}/lock", dir))?;
        if lock.try_lock().is_err() { return Err(std::io::Error::other(format!("{} is already in use by another node", dir))) }
        let path = format!("{}/blocks.dat", dir);
        let file = OpenOptions::new().read(true).append(true).create(true).open(&path)?;
        let g = &params.genesis; let ghash = g.hash();
        let gmeta = Meta { header: g.clone(), hash: ghash, height: 0, size: 0, offset: 0, len: 0, seq: 0, chainwork: 0, anchor: None, n_since: 0, next_bits: START_BITS };
        let mut c = Chain { _lock: lock, params, dir: dir.to_string(), file, blocks: HashMap::new(), invalid: HashSet::new(), by_height: vec![ghash], utxo: HashMap::new(), undo: HashMap::new(), mempool: HashMap::new(), mempool_max: MEMPOOL_MAX, seq: 1, log: Vec::new(), replaying: true, side_bytes: 0, states: HashMap::new(), marks: HashMap::new(), sigs: HashMap::new(), signed: HashMap::new(), dups: Vec::new(),
            children: HashMap::new(), main_marks: std::collections::BTreeMap::new(), pruned_len: 1000, path_ok: None, late: HashMap::new(), said: HashSet::new(), leaves: HashMap::new(), free: HashSet::new() };
        c.blocks.insert(ghash, gmeta);
        let mut f = File::open(&path)?; let total = f.metadata()?.len(); let mut off = 0u64; let mut n = 0; let mut good_end = 0u64; let mut orphans = 0;
        let mut bad_pow = 0;
        while off + REC_HEAD <= total {
            let mut l = [0u8; 4]; f.read_exact(&mut l)?; let len = u32::from_le_bytes(l) as u64; let mut sum = [0u8; 8]; f.read_exact(&mut sum)?;
            if off + REC_HEAD + len > total { break }
            let mut b = vec![0u8; len as usize]; f.read_exact(&mut b)?;
            if checksum(&b) != sum { break }
            if let Some(blk) = Block::parse(&b) {
                if opts.verify && !pow_ok(&blk.header) { bad_pow += 1 } else { match c.accept_pow_checked(blk, Some((off, len as u32))) { Ok(_) => n += 1, Err(e) if e == "orphan" => orphans += 1, Err(_) => {} } }
            }
            off += REC_HEAD + len; good_end = off;
        }
        if good_end < total {

                        let copy = format!("{}.damaged-{}", path, now()); let saved = f.seek(SeekFrom::Start(good_end)).and_then(|_| std::io::copy(&mut f, &mut File::create(&copy)?)).is_ok(); if !saved { let _ = std::fs::remove_file(&copy); }
            OpenOptions::new().write(true).open(&path)?.set_len(good_end)?;
            c.logln(format!("WARNING: blocks.dat is damaged at byte {} of {}; {}, continuing from the last good block", good_end, total, if saved { format!("the rest was saved as {}", copy) } else { "the rest could not be saved".into() }));
        }
        if bad_pow > 0 { c.logln(format!("WARNING: {} stored blocks have no valid proof of work and were ignored", bad_pow)); }
        c.replaying = false;
        if c.params.ext.is_some() {
            let mut best: Option<Hash> = None; let mut changed = false;
            if opts.verify { let from = format!("{}/claims.dat", dir); if std::fs::rename(&from, format!("{}.untrusted-{}", from, now())).is_ok() { c.logln(coded(204, "")); } }
            if !opts.verify {
                c.load_marks(); changed = c.check_marks();
                for l in std::fs::read_to_string(format!("{}/proofs.dat", dir)).unwrap_or_default().lines() { if let Some(n) = unhex(l).and_then(|b| crate::rules::Entry::parse(&b)) { if n.kind == 8 { c.dups.push(n); } } }
                best = std::fs::read_to_string(format!("{}/best", dir)).ok().and_then(|s| unhex(s.trim())).and_then(|b| b.try_into().ok()).filter(|b| c.blocks.contains_key(b) && !c.invalid.contains(b));
            }
            if let Some(b) = best { if c.tip().hash != b { c.switch(b); } }
            if let Some((_, hh)) = c.wanted_pin() { if c.blocks.contains_key(&hh) && !c.invalid.contains(&hh) { c.switch(hh); } }
            c.remap_marks();
            if best.is_none() || changed { let tip = c.tip().clone(); if let Some(g) = c.state_for(&tip).map(|s| s.reach as u64) { let lim = c.floor() + g; if g > 0 && tip.height > lim { let t = c.by_height[lim as usize]; c.switch(t); } } }
            c.settle(); c.save_best();
        }
        c.logln(format!("loaded {} blocks, height {}", n, c.height()));
        if orphans > 0 { c.logln(format!("WARNING: {} stored blocks in {} do not connect to this chain. They are ignored, not deleted.", orphans, dir)); }
        Ok(c)
    }
    fn side_limit(&self) -> u64 { SIDE_BYTES + SIDE_BYTES / 864_000 * now().saturating_sub(self.params.genesis.time) + 2 * self.file.metadata().map_or(0, |m| m.len()).saturating_sub(self.side_bytes) }
    pub fn logln(&mut self, s: String) { eprintln!("[chain] {}", s); self.log.push(s); if self.log.len() > 200 { self.log.remove(0); } }
    pub fn tip(&self) -> &Meta { self.blocks.get(self.by_height.last().unwrap()).unwrap() }
    pub fn height(&self) -> u64 { self.by_height.len() as u64 - 1 }
    pub fn meta_at(&self, h: u64) -> Option<&Meta> { self.by_height.get(h as usize).and_then(|x| self.blocks.get(x)) }
    pub fn read_block_at(dir: &str, m: &Meta, genesis_txs: &[Tx]) -> Option<Block> {
        if m.height == 0 { return Some(Block { header: m.header.clone(), txs: genesis_txs.to_vec() }) }
        let mut f = File::open(format!("{}/blocks.dat", dir)).ok()?; f.seek(SeekFrom::Start(m.offset + REC_HEAD)).ok()?; let mut b = vec![0u8; m.len as usize]; f.read_exact(&mut b).ok()?; Block::parse(&b)
    }
    pub fn read_block(&self, m: &Meta) -> Option<Block> { Self::read_block_at(&self.dir, m, &self.params.genesis_txs) }
    fn ancestors<'a>(&'a self, mut h: &'a Hash, n: usize) -> Vec<&'a Meta> { let mut v = Vec::new(); while v.len() < n { let Some(m) = self.blocks.get(h) else { break }; v.push(m); if m.height == 0 { break } h = &m.header.prev; } v }
    pub fn mtp(&self, prev: &Hash) -> u64 { let mut t: Vec<u64> = self.ancestors(prev, 11).iter().map(|m| m.header.time).collect(); t.sort(); t[t.len() / 2] }
    fn max_size(&self, prev: &Hash) -> usize { let mut s: Vec<usize> = self.ancestors(prev, 100).iter().map(|m| m.size.max(1)).collect(); s.sort(); let med = s[s.len() / 2]; (2 * med).max(SIZE_FLOOR).min(SIZE_CAP) }
    fn child_next_bits(m: &Meta) -> u32 {
        let Some((t0, b0)) = m.anchor else { return m.next_bits };
        next_bits(b0, m.header.bits_a, t0, m.header.time, m.n_since)
    }
    pub fn ext_at(&self, height: u64) -> bool { self.params.ext.as_ref().is_some_and(|v| height >= v.start) }
    pub fn state_after(&self, m: &Meta) -> Option<std::sync::Arc<crate::rules::State>> {
        let v = self.params.ext.as_ref()?; if m.height + 1 < v.start { return None }
        if m.height + 1 == v.start { return Some(std::sync::Arc::new(v.state.clone())) } self.states.get(&m.hash).cloned()
    }
    pub fn state_for(&self, prev: &Meta) -> Option<crate::rules::State> {
        if !self.ext_at(prev.height + 1) { return None }
        let mut s = (*self.state_after(prev)?).clone(); s.due(prev.height + 1, self.mtp(&prev.hash)); Some(s)
    }
    pub fn apply_entries(&self, w: &mut crate::rules::State, tx: &Tx) -> Result<(), String> {
        let tip = self.tip(); let start = self.params.ext.as_ref().map_or(0, |v| v.start); let genesis = self.by_height[0];
        let hash_at = |h: u64| self.by_height.get(h as usize).copied();
        let cx = crate::rules::Ctx { height: tip.height + 1, mtp: self.mtp(&tip.hash), start, rel_from: self.params.ext.as_ref().map_or(u64::MAX, |e| e.rel_from), genesis: &genesis, hash_at: &hash_at };
        for o in &tx.outs { if let Some(nb) = crate::rules::entry_bytes(&o.spk) { let n = crate::rules::Entry::parse(nb).ok_or("n:14")?; crate::rules::apply(w, &n, &cx)?; } } Ok(())
    }
    pub fn apply_entry(&self, w: &mut crate::rules::State, n: &crate::rules::Entry) -> Result<(), String> {
        let tip = self.tip(); let start = self.params.ext.as_ref().map_or(0, |v| v.start); let genesis = self.by_height[0];
        let hash_at = |h: u64| self.by_height.get(h as usize).copied();
        let cx = crate::rules::Ctx { height: tip.height + 1, mtp: self.mtp(&tip.hash), start, rel_from: self.params.ext.as_ref().map_or(u64::MAX, |e| e.rel_from), genesis: &genesis, hash_at: &hash_at };
        Ok(crate::rules::apply(w, n, &cx)?)
    }
    fn drop_spent(&mut self) { if self.dups.is_empty() { return }
        let Some(st) = self.meta_at(self.floor()).cloned().and_then(|m| self.state_after(&m)) else { return }; let before = self.dups.len();
        self.dups.retain(|n| st.find_key(&n.body[..64].try_into().unwrap()).is_some()); if self.dups.len() != before { self.save_dups(); }
    }
    pub fn fits_next(&self, tx: &Tx, w: &mut Option<crate::rules::State>) -> bool {
        let ext = self.ext_at(self.height() + 1); if tx.version != if ext { 2 } else { 1 } { return false }
        let Some(st) = w.as_mut() else { return !ext };
        let ins: Option<Vec<(&[u8], u64)>> = tx.ins.iter().map(|i| self.utxo.get(&(i.prev, i.idx)).map(|u| (&u.spk[..], u.value))).collect();
        let Some(ins) = ins else { return false };
        if crate::rules::network_fee_ok(&ins, &tx.outs, tx.ser().len(), st.rate, &st.fee_address).is_err() { return false }
        if !Self::has_entry(tx) { return true }
        let mut c = st.clone(); if self.apply_entries(&mut c, tx).is_err() { return false } *st = c; true
    }
    fn has_entry(tx: &Tx) -> bool { tx.outs.iter().any(|o| o.spk.first() == Some(&crate::rules::T_ENTRY)) }
    fn purge(&mut self) {
        self.drop_spent();
        if self.mempool.is_empty() { return } let base = self.state_for(&self.tip().clone()); let mut plain = base.clone();
        let gone: Vec<Hash> = self.mempool.iter().filter(|(_, t)| if Self::has_entry(t) { !self.fits_next(t, &mut base.clone()) } else { !self.fits_next(t, &mut plain) }).map(|(k, _)| *k).collect();
        for id in gone { self.mempool.remove(&id); }
    }
    fn load_marks(&mut self) {
        let path = format!("{}/claims.dat", self.dir); let Ok(raw) = std::fs::read(&path) else { return }; let (mut ok, mut bad) = (0, 0);
        for l in String::from_utf8_lossy(&raw).lines() { match Mark::from_line(l) { Some((h, c)) => { self.marks.insert(h, c); ok += 1 } None => if !l.is_empty() { bad += 1 } } }
        if raw.last().is_some_and(|b| *b != b'\n') { if let Ok(mut f) = OpenOptions::new().append(true).open(&path) { let _ = f.write_all(b"\n"); } }
        if bad > 0 { self.logln(coded(217, &format!("{} {}", bad, ok))); }
    }
    fn check_marks(&mut self) -> bool {
        let genesis = self.by_height[0]; let mut kept = HashMap::new(); let mut changed = 0usize;
        for (h, mut k) in std::mem::take(&mut self.marks) {
            let was = k.clone();
            let m = self.blocks.get(&h).cloned().filter(|m| m.height == k.height && self.ext_at(m.height)); let st = m.as_ref().and_then(|m| self.state_of(m));
            let (Some(m), Some(st)) = (m, st) else { changed += 1; continue };
            if !k.sgn.is_empty() {
                let msg = crate::rules::sig_msg(&genesis, m.height, &h); let mut seen: HashSet<Hash> = HashSet::new();
                if k.sgn.len() > st.sks.len() { k.sgn.clear(); }
                k.sgn.retain(|(id, sig)| st.sks.iter().find(|pk| crate::rules::key_id(pk) == *id).is_some_and(|pk| crate::mldsa::verify(pk, &msg, sig)) && seen.insert(*id));
                if crate::rules::sig_need(st.sks.len()).is_none_or(|q| k.sgn.len() < q) { k.sgn.clear(); }
            }
            let grp = if k.grp.is_empty() { 0 } else { crate::rules::grp_lvl(&st, &genesis, m.height, &h, &k.grp) }; if grp == 0 { k.grp.clear(); }
            k.lvl = grp.max(if k.sgn.is_empty() { 0 } else { 1 }); k.k3 = st.k3;
            if k != was { changed += 1; } if k.lvl > 0 { kept.insert(h, k); }
        }
        self.marks = kept; if changed > 0 { self.logln(coded(215, &changed.to_string())); } changed > 0
    }
    fn save_mark(&mut self, h: &Hash, c: &Mark) {
        let r = OpenOptions::new().append(true).create(true).open(format!("{}/claims.dat", self.dir)).and_then(|mut f| { writeln!(f, "{}", c.to_line(h))?; f.sync_data() });
        if let Err(e) = r { self.logln(coded(211, &e.to_string())); }
    }
    fn save_best(&mut self) {
        let p = format!("{}/best", self.dir); let t = format!("{}.tmp", p); let h = hex(&self.tip().hash);
        let r = File::create(&t).and_then(|mut f| { f.write_all(h.as_bytes())?; f.sync_all() }).and_then(|_| std::fs::rename(&t, &p));
        if let Err(e) = r { self.logln(coded(212, &e.to_string())); }
    }
    pub fn state_of(&self, m: &Meta) -> Option<crate::rules::State> { self.state_for(self.blocks.get(&m.header.prev)?) }
    fn on_best(&self, m: &Meta) -> bool { self.by_height.get(m.height as usize) == Some(&m.hash) }
    fn remap_marks(&mut self) { self.main_marks = self.marks.iter().filter(|(h, c)| self.by_height.get(c.height as usize) == Some(*h)).map(|(h, c)| (c.height, *h)).collect(); }
    fn floor_at(&self, at: u64) -> u64 { let base = self.params.ext.as_ref().map_or(0, |v| v.start.saturating_sub(1)).max(self.pin_on_best().filter(|h| *h <= at).unwrap_or(0)); self.main_marks.range(..=at).next_back().map_or(base, |(h, _)| (*h).max(base)) }
    pub fn wanted_pin(&self) -> Option<(u64, Hash)> { let pn = self.params.ext.as_ref()?.pin?; self.pin_on_best().is_none().then_some(pn) }
    pub fn has_path(&self) -> bool { self.path_ok.is_some() }
    pub fn set_path(&mut self, hashes: Vec<Hash>) { let n = hashes.len(); self.path_ok = Some(hashes.into_iter().collect()); self.logln(coded(207, &n.to_string())); }
    fn pin_on_best(&self) -> Option<u64> { let (h, hash) = self.params.ext.as_ref()?.pin?; (self.by_height.get(h as usize) == Some(&hash)).then_some(h) }
    pub fn floor(&self) -> u64 { self.floor_at(self.height()) }
    pub fn can_grow(&self) -> bool { let tip = self.tip(); let h = tip.height + 1; if self.wanted_pin().is_some() { return false } if !self.ext_at(h) { return true } let Some(g) = self.state_for(tip).map(|s| s.reach as u64) else { return false }; g == 0 || h <= self.floor_at(tip.height) + g }
    fn branch(&self, tip: &Hash) -> Option<(Meta, Vec<Meta>)> { let mut v = Vec::new(); let mut m = self.blocks.get(tip)?; while !self.on_best(m) { v.push(m.clone()); m = self.blocks.get(&m.header.prev)?; } v.reverse(); Some((m.clone(), v)) }
    fn reach_at(&self, m: &Meta) -> Option<u64> { let a = self.state_after(self.blocks.get(&m.header.prev)?)?; if a.later.is_empty() { Some(a.reach as u64) } else { self.state_of(m).map(|s| s.reach as u64) } }
    fn mark_lvl(c: &Mark, k3_base: u64, bare: bool) -> u8 { let r = if c.lvl == 3 && c.k3 != k3_base { 2 } else { c.lvl }; if bare && r == 2 { if c.sgn.is_empty() { 0 } else { 1 } } else { r } }
    fn pick(&mut self, cand: &Hash) -> Option<Hash> {
        if self.stuck(cand) { return None }
        let (p, mut path) = self.branch(cand)?; if path.is_empty() { return None }
        if let Some(i) = path.iter().position(|m| self.invalid.contains(&m.hash)) { path.truncate(i) }
        if self.pin_on_best().is_some_and(|h| p.height < h) { return None }
        let their_pin = self.params.ext.as_ref().and_then(|v| v.pin).filter(|(h, hh)| path.iter().any(|m| m.height == *h && m.hash == *hh)).map(|(h, _)| h);
        let tip = self.tip().clone(); let k3 = self.state_for(&p).map_or(0, |s| s.k3);
        let r = self.main_marks.range(p.height + 1..).filter_map(|(_, h)| self.marks.get(h)).map(|c| Self::mark_lvl(c, k3, false)).max().unwrap_or(0);
        let mut bare = false;
        let onp = self.path_ok.as_ref().map_or(0, |a| path.iter().filter(|m| a.contains(&m.hash)).map(|m| m.height).max().unwrap_or(0));
        loop {
            let held: Vec<(u64, u8)> = path.iter().filter_map(|m| self.marks.get(&m.hash).map(|c| (m.height, Self::mark_lvl(c, k3, bare)))).filter(|(_, r)| *r > 0).collect();
            let low = held.iter().map(|(h, _)| *h).max().unwrap_or(0).max(self.floor_at(p.height)).max(their_pin.unwrap_or(0)).max(onp);
            let mut keep = 0usize;
            for m in &path { if self.ext_at(m.height) { match self.reach_at(m) { None => break, Some(g) => if g > 0 && m.height > low + g { break } } } keep += 1; }
            let t = path.get(keep.checked_sub(1)?)?.clone();
            if their_pin.is_some() { return Some(t.hash) }
            let r2 = held.iter().map(|(_, r)| *r).max().unwrap_or(0);
            if r2 == 2 && r < 2 && !bare && tip.height - p.height > crate::rules::DEEP {
                self.logln(coded(201, &format!("{} {}", &hex(&t.hash)[..16], tip.height - p.height))); bare = true; continue
            }
            if r == 0 && r2 == 0 { return (t.chainwork > tip.chainwork).then_some(t.hash) }
            if r2 > r { return Some(t.hash) }
            if r2 >= 1 && self.marks.contains_key(cand) { if self.said.len() >= 64 { if let Some(k) = self.said.iter().next().copied() { self.said.remove(&k); } } if self.said.insert((tip.hash, *cand)) { self.logln(coded(202, &format!("{} {}", &hex(&tip.hash)[..16], &hex(cand)[..16]))); } }
            return None
        }
    }
    fn stuck(&mut self, cand: &Hash) -> bool {
        let Some(m) = self.blocks.get(cand) else { return false }; if self.on_best(m) || self.invalid.contains(cand) || self.path_ok.is_some() { return false }
        let (height, prev) = (m.height, m.header.prev);
        let best = |c: &Chain, h: &Hash| c.blocks.get(h).is_some_and(|x| c.on_best(x));
        let known = self.leaves.get(&prev).copied().filter(|(p, f)| best(self, p) && self.blocks.contains_key(f) && !best(self, f));
        let (p, first) = match known { Some(x) => x, None if best(self, &prev) => (prev, *cand), None => { let mut f = prev; loop { let Some(x) = self.blocks.get(&f) else { return false }; if best(self, &x.header.prev) { break (x.header.prev, f) } if x.height == 0 { return false } f = x.header.prev; } } };
        if self.leaves.len() >= 200_000 { self.leaves.clear(); } self.leaves.insert(*cand, (p, first));
        let Some(ph) = self.blocks.get(&p).map(|x| x.height) else { return false };
        if self.marks.iter().any(|(b, c)| c.height > ph && c.height <= height && self.main_marks.get(&c.height) != Some(b)) { return false }
        if self.params.ext.as_ref().and_then(|v| v.pin).is_some_and(|(h, _)| h > ph && h <= height) { return false }
        let Some(f) = self.blocks.get(&first) else { return false }; if !self.ext_at(f.height) { return false }
        match self.reach_at(f) { None => true, Some(g) => g > 0 && f.height > self.floor_at(ph) + g }
    }
    fn switch(&mut self, t: Hash) -> bool {
        match self.reorg_to(t) {
            Ok(()) => { self.leaves.clear(); self.remap_marks(); self.purge(); if !self.replaying { self.save_best(); } true }
            Err(e) => { if e.starts_with("read block") || e.starts_with("undo") || e.starts_with("reorg: missing") { if !self.replaying { halt(&e) } } else { self.logln(format!("could not move to {}: {}", &hex(&t)[..16], e)); } false }
        }
    }
    fn settle(&mut self) {
        for _ in 0..16 {
            let before = self.tip().hash;
            let mut tagged: Vec<(u64, Hash)> = self.marks.iter().filter(|(h, _)| !self.invalid.contains(*h) && self.blocks.get(*h).is_some_and(|m| !self.on_best(m))).map(|(h, c)| (c.height, *h)).collect(); tagged.sort();
            for (_, h) in tagged { if let Some(t) = self.pick(&h) { self.switch(t); } }
            let tip = self.tip().clone(); let from = self.floor().max(tip.height.saturating_sub(64)).min(tip.height);
            let mut todo = vec![self.by_height[from as usize]]; let mut cands: Vec<(u128, u64, Hash)> = Vec::new();
            while let Some(h) = todo.pop() { for c in self.children.get(&h).cloned().unwrap_or_default() {
                if self.invalid.contains(&c) { continue } let Some(m) = self.blocks.get(&c) else { continue }; if m.height > tip.height + 1 + crate::rules::REACH_MAX as u64 { continue }
                if !self.on_best(m) { cands.push((m.chainwork, m.seq, c)); } todo.push(c); } }
            cands.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            for (_, _, h) in cands { if let Some(t) = self.pick(&h) { if self.switch(t) { break } } }
            if self.tip().hash == before { break }
        }
    }
    pub fn has_sig(&self, block: &Hash, id: &Hash) -> bool { self.sigs.get(block).is_some_and(|v| v.iter().any(|(i, _)| i == id)) }
    pub fn stored_sig(&self, block: &Hash, id: &Hash) -> Option<(u64, Vec<u8>)> { let h = self.blocks.get(block)?.height; self.sigs.get(block)?.iter().find(|(i, _)| i == id).map(|(_, s)| (h, s.clone())) }
    pub fn newest_sgn(&self) -> Option<(Hash, &Mark)> { self.main_marks.iter().rev().filter_map(|(_, h)| self.marks.get(h).map(|c| (*h, c))).find(|(_, c)| !c.sgn.is_empty()) }
    pub fn loose_sigs(&self, above: u64) -> Vec<(u64, Hash, Hash, Vec<u8>)> {
        self.sigs.iter().filter(|(b, _)| !self.marks.get(*b).is_some_and(|c| !c.sgn.is_empty())).filter_map(|(b, v)| self.blocks.get(b).filter(|m| m.height > above).map(|m| (m.height, *b, v))).flat_map(|(h, b, v)| v.iter().map(move |(id, sig)| (h, b, *id, sig.clone()))).take(64).collect()
    }
    fn save_dups(&mut self) { let p = format!("{}/proofs.dat", self.dir); let text: String = self.dups.iter().map(|n| hex(&n.ser()) + "\n").collect(); if let Err(e) = std::fs::write(format!("{}.tmp", p), text).and_then(|_| std::fs::rename(format!("{}.tmp", p), &p)) { self.logln(coded(213, &e.to_string())); } }
    fn on_mark(&mut self) {
        self.remap_marks();
        let low = self.floor(); { let b = &self.blocks; self.sigs.retain(|h, _| b.get(h).is_some_and(|m| m.height + 2 > low)); self.signed.retain(|(h, _), _| *h + 2 > low); }
        self.settle();
        if self.marks.len() > self.pruned_len + 200 { self.prune_marks(); self.pruned_len = self.marks.len().max(1000); }
    }
    fn prune_marks(&mut self) {
        let low = self.floor(); let mut keep: HashSet<Hash> = HashSet::new(); let mut span = u64::MAX;
        for (h, b) in self.main_marks.iter().rev() { if h / 100 != span { span = h / 100; keep.insert(*b); } }
        let before = self.marks.len(); self.marks.retain(|b, c| !c.grp.is_empty() || c.height + 1000 > low || keep.contains(b));
        if self.marks.len() == before { return } self.remap_marks();
        let p = format!("{}/claims.dat", self.dir); let text: String = self.marks.iter().map(|(h, c)| c.to_line(h) + "\n").collect();
        let r = File::create(format!("{}.tmp", p)).and_then(|mut f| { f.write_all(text.as_bytes())?; f.sync_all() }).and_then(|_| std::fs::rename(format!("{}.tmp", p), &p));
        if let Err(e) = r { self.logln(coded(214, &e.to_string())); }
    }
    pub fn add_sig(&mut self, block: Hash, id: Hash, sig: Vec<u8>) -> Result<bool, String> {
        let m = self.blocks.get(&block).ok_or("unknown block")?.clone();
        if !self.ext_at(m.height) || self.invalid.contains(&block) { return Err("e52".into()) }
        if m.height + 2 <= self.floor() { return Err(match self.count_late(&m, id, &sig) { Some(true) => "e58", Some(false) => "e52", None => "e56 sig" }.into()) }
        if self.sigs.get(&block).is_some_and(|v| v.iter().any(|(i, _)| *i == id)) { return Ok(false) }
        let st = self.state_of(&m).ok_or("e50")?; let genesis = self.by_height[0];
        let pk = st.sks.iter().find(|pk| crate::rules::key_id(pk) == id).ok_or("e51")?;
        if !crate::mldsa::verify(pk, &crate::rules::sig_msg(&genesis, m.height, &block), &sig) { return Err("e56 sig".into()) }
        let prior = self.signed.get(&(m.height, id)).cloned().unwrap_or_default();
        if prior.len() == 1 && prior[0].0 != block && !self.dups.iter().any(|n| n.body[..64] == id[..]) {
            let (a, b) = if prior[0].0 < block { (prior[0].clone(), (block, sig.clone())) } else { ((block, sig.clone()), prior[0].clone()) };
            let body = [id.to_vec(), m.height.to_le_bytes().to_vec(), a.0.to_vec(), a.1, b.0.to_vec(), b.1].concat();
            self.dups.push(crate::rules::Entry { kind: 8, seq: 0, body, sigs: vec![] }); self.save_dups();
            self.logln(coded(203, &format!("{} {}", &hex(&id)[..16], m.height)));
        }
        if prior.len() < 2 && !prior.iter().any(|(b, _)| *b == block) { self.signed.entry((m.height, id)).or_default().push((block, sig.clone())); }
        let have = { let v = self.sigs.entry(block).or_default(); v.push((id, sig)); v.clone() };
        let Some(q) = crate::rules::sig_need(st.sks.len()) else { return Ok(false) };
        if have.len() < q || self.marks.get(&block).is_some_and(|c| !c.sgn.is_empty()) { return Ok(false) }
        let c = { let c = self.marks.entry(block).or_insert(Mark { height: m.height, lvl: 0, k3: st.k3, sgn: vec![], grp: vec![] }); c.sgn = have; c.lvl = c.lvl.max(1); c.clone() };
        self.save_mark(&block, &c); self.logln(coded(216, &format!("{} {}", m.height, &hex(&block)[..16]))); self.on_mark(); Ok(true)
    }
    fn count_late(&mut self, m: &Meta, id: Hash, sig: &[u8]) -> Option<bool> {
        if self.on_best(m) || self.late.get(&m.hash).is_some_and(|v| v.1.contains(&id)) { return Some(false) }
        let Some(st) = self.state_of(m) else { return Some(false) }; let genesis = self.by_height[0];
        let Some(pk) = st.sks.iter().find(|pk| crate::rules::key_id(pk) == id) else { return Some(false) };
        if !self.late.contains_key(&m.hash) && self.late.len() >= 64 && self.late.values().map(|v| v.0).min().is_some_and(|low| m.height <= low) { return Some(false) }
        if !crate::mldsa::verify(pk, &crate::rules::sig_msg(&genesis, m.height, &m.hash), sig) { return None }
        if !self.late.contains_key(&m.hash) && self.late.len() >= 64 { if let Some(k) = self.late.iter().min_by_key(|(k, v)| (v.0, **k)).map(|(k, _)| *k) { self.late.remove(&k); } }
        let n = { let v = self.late.entry(m.hash).or_insert((m.height, Vec::new())); v.1.push(id); v.1.len() };
        if crate::rules::sig_need(st.sks.len()) == Some(n) { self.logln(coded(210, &format!("{} {}", m.height, &hex(&m.hash)[..16]))); }
        Some(true)
    }
    pub fn grp_likely(&self, height: u64, block: &Hash, sigs: &[(u8, Vec<u8>)]) -> bool { self.state_for(self.tip()).is_some_and(|st| crate::rules::grp_lvl(&st, &self.by_height[0], height, block, sigs) >= 2) }
    pub fn set_free(&mut self, hashes: Vec<Hash>) { self.free = hashes.into_iter().collect(); }
    pub fn add_grp(&mut self, block: Hash, sigs: Vec<(u8, Vec<u8>)>) -> Result<bool, String> {
        let m = self.blocks.get(&block).ok_or("unknown block")?.clone();
        if !self.ext_at(m.height) || self.invalid.contains(&block) { return Err("e55".into()) }
        let st = self.state_of(&m).ok_or("e50")?; let genesis = self.by_height[0];
        let aim = if sigs.len() == st.addrs.len() { 3 } else if sigs.len() >= crate::rules::need(st.addrs.len()) { 2 } else { return Err("e53".into()) };
        if self.marks.get(&block).is_some_and(|c| c.lvl >= aim) { return Ok(false) }
        if sigs.windows(2).any(|w| w[1].0 <= w[0].0) || sigs.iter().any(|(i, _)| *i as usize >= st.addrs.len()) { return Err("e57 sig".into()) }
        let lvl = crate::rules::grp_lvl(&st, &genesis, m.height, &block, &sigs); if lvl == 0 { return Err("e57 sig".into()) }
        let c = { let c = self.marks.entry(block).or_insert(Mark { height: m.height, lvl: 0, k3: st.k3, sgn: vec![], grp: vec![] }); c.grp = sigs; c.lvl = lvl; c.clone() };
        self.save_mark(&block, &c); self.logln(coded(205, &format!("{} {} {}", lvl, m.height, &hex(&block)[..16]))); if !self.free.is_empty() && self.free.iter().all(|h| self.blocks.contains_key(h)) { self.free.clear(); } self.on_mark(); Ok(true)
    }
    fn entries_after(&self, blk: &Block, prev: &Meta) -> Result<Option<crate::rules::State>, String> {
        let height = prev.height + 1; if !self.ext_at(height) { return Ok(None) }
        let mut w = self.state_for(prev).ok_or("e50")?;
        let start = self.params.ext.as_ref().map_or(0, |v| v.start); let genesis = self.by_height[0];
        let hash_at = |h: u64| -> Option<Hash> { let mut m = self.blocks.get(&blk.header.prev)?; while m.height > h { m = self.blocks.get(&m.header.prev)?; } (m.height == h).then_some(m.hash) };
        let cx = crate::rules::Ctx { height, mtp: self.mtp(&blk.header.prev), start, rel_from: self.params.ext.as_ref().map_or(u64::MAX, |e| e.rel_from), genesis: &genesis, hash_at: &hash_at };
        for tx in &blk.txs { for o in &tx.outs { if let Some(nb) = crate::rules::entry_bytes(&o.spk) { let n = crate::rules::Entry::parse(nb).ok_or("n:14")?; crate::rules::apply(&mut w, &n, &cx)?; } } }
        Ok(Some(w))
    }
    pub fn check(&self, blk: &Block) -> Result<(Hash, Meta, Vec<Hash>), String> {
        let hash = blk.header.hash();
        if self.blocks.contains_key(&hash) { return Err("duplicate".into()) }
        if self.invalid.contains(&hash) || self.invalid.contains(&blk.header.prev) { return Err("invalid".into()) }
        let prev = self.blocks.get(&blk.header.prev).ok_or("orphan")?.clone();
        let height = prev.height + 1;
        if self.params.ext.as_ref().and_then(|v| v.pin).is_some_and(|(ch, hh)| height == ch && hash != hh) { return Err("e41".into()) }
        if !self.replaying && self.pin_on_best().is_some_and(|ch| height <= ch) { return Err("e45".into()) }
        if !self.replaying { if let Some((ch, _)) = self.wanted_pin() { if height <= ch { match &self.path_ok { Some(a) if a.contains(&hash) => {}, Some(_) => return Err("e42".into()), None => return Err("e43".into()) } } else { return Err("e44".into()) } } }
        let size = blk.consensus_size();
        if size > self.max_size(&blk.header.prev) { return Err("block too large".into()) }
        if blk.header.time <= self.mtp(&blk.header.prev) { return Err("time <= median".into()) }
        if !self.replaying && blk.header.time > now() + MAX_FUTURE { return Err("time too far in future".into()) }
        if blk.header.time < self.params.launch_time { return Err("before launch time".into()) }
        let ext = self.ext_at(height);
        if blk.header.version != if ext { 2 } else { 1 } { return Err("bad version".into()) }
        if blk.header.bits_a != prev.next_bits { return Err(format!("bad bits: got {:08x} want {:08x}", blk.header.bits_a, prev.next_bits)) }
        if blk.header.bits_b != 0 { return Err("reserved header field (bytes 144..148) must be 0".into()) }
        if blk.txs.is_empty() || !blk.txs[0].is_coinbase() { return Err("first tx must be coinbase".into()) }
        if blk.txs.len() > 1_000_000 { return Err("too many txs".into()) }
        let txids: Vec<Hash> = blk.txs.iter().map(|t| t.txid()).collect();
        if txids.iter().collect::<HashSet<_>>().len() != txids.len() { return Err("duplicate txid".into()) }
        if merkle_root(&txids) != blk.header.merkle { return Err("merkle mismatch".into()) }
        { let ss = &blk.txs[0].ins[0].script_sig; let mut c = Cur::new(ss); let h = c.varint().ok_or("coinbase height")?; if h != height { return Err("coinbase height mismatch".into()) } if ss.len() - c.p > CB_PAYLOAD_MAX { return Err("coinbase payload > 256".into()) } }
        for (i, tx) in blk.txs.iter().enumerate() { if i > 0 && tx.is_coinbase() { return Err("second coinbase".into()) } tx.check_standalone(i == 0, ext)?; }
        Ok((hash, prev, txids))
    }
    pub fn accept_pow_checked(&mut self, blk: Block, stored: Option<(u64, u32)>) -> Result<bool, String> {
        let (hash, prev, txids) = self.check(&blk)?;
        let after = match self.entries_after(&blk, &prev) { Ok(a) => a, Err(e) => { if e.starts_with("n:") { self.invalid.insert(hash); } return Err(e) } };
        let height = prev.height + 1; let size = blk.consensus_size(); let tip = self.tip().clone();
        let raw = blk.ser();
        let w = work(&target_from_bits(blk.header.bits_a, 32), 256);
        let behind = prev.chainwork.saturating_add(w) <= self.meta_at(height.min(tip.height)).map_or(0, |m| m.chainwork);
        let cheap = w.saturating_mul(4) < work(&target_from_bits(tip.header.bits_a, 32), 256);
        if stored.is_none() && raw.len() > 20_000 && !self.free.contains(&hash) && !self.path_ok.as_ref().is_some_and(|a| a.contains(&hash)) && self.side_bytes + raw.len() as u64 > self.side_limit() {
            let far = self.ext_at(height) && height > tip.height + 100 + self.state_for(&tip).map_or(0, |s| s.reach as u64);
            if (blk.header.prev != tip.hash && behind && cheap) || far { return Err("side branch storage full".into()) }
        }
        let (offset, len) = match stored { Some(x) => x, None => { let off = self.file.metadata().map_err(|e| e.to_string())?.len(); let mut rec = (raw.len() as u32).to_le_bytes().to_vec(); rec.extend_from_slice(&checksum(&raw)); rec.extend_from_slice(&raw); if let Err(e) = self.file.write_all(&rec) { let _ = self.file.set_len(off); return Err(format!("disk write: {}", e)) } let _ = self.file.sync_data(); (off, raw.len() as u32) } };
        let (anchor, n_since) = match prev.anchor { None => (Some((blk.header.time, blk.header.bits_a)), 0), a => (a, prev.n_since + 1) };
        self.seq += 1;
        let mut meta = Meta { header: blk.header.clone(), hash, height, size, offset, len, seq: self.seq, chainwork: prev.chainwork.saturating_add(w.max(1)), anchor, n_since, next_bits: 0 };
        meta.next_bits = Self::child_next_bits(&meta);
        self.blocks.insert(hash, meta.clone());
        if let Some(a) = after { let arc = match self.state_after(&prev) { Some(p) if *p == a => p, _ => std::sync::Arc::new(a) }; self.states.insert(hash, arc); }
        self.children.entry(blk.header.prev).or_default().push(hash);
        let target = if self.params.ext.is_none() || self.replaying { (meta.chainwork > tip.chainwork).then_some(hash) } else { self.pick(&hash) };
        let Some(target) = target else { self.logln(format!("side block h={} {}", height, &hex(&hash)[..16])); self.side_bytes += len as u64; return Ok(false) };
        let direct = target == hash && blk.header.prev == tip.hash;
        let res = if direct { self.connect(&blk, &meta).map(|_| ()) } else { self.reorg_to(target) };
        match res {
            Ok(()) => { if target == hash { for id in &txids { self.mempool.remove(id); } let spent: std::collections::HashSet<(Hash,u32)> = blk.txs.iter().skip(1).flat_map(|t| t.ins.iter().map(|i| (i.prev, i.idx))).collect(); self.mempool.retain(|_, t| !t.ins.iter().any(|i| spent.contains(&(i.prev, i.idx)))); } self.purge();
                if direct { if self.marks.contains_key(&hash) { self.main_marks.insert(height, hash); } } else if self.params.ext.is_some() && !self.replaying { self.remap_marks(); self.settle(); }
                if self.params.ext.is_some() && !self.replaying { self.save_best(); }
                if self.path_ok.is_some() && self.pin_on_best().is_some() { self.path_ok = None; self.logln(coded(208, "")); } self.logln(format!("tip {} h={} txs {} size {}", &hex(&hash)[..16], height, blk.txs.len(), size)); Ok(self.on_best(&meta)) }
            Err(e) => { if e.starts_with("read block") || e.starts_with("undo") || e.starts_with("reorg: missing") { if !self.replaying { halt(&e) } self.blocks.remove(&hash); self.states.remove(&hash); } else { self.invalid.insert(hash); } Err(e) }
        }
    }
    fn connect(&mut self, blk: &Block, meta: &Meta) -> Result<(), String> {
        let height = meta.height; let txids: Vec<Hash> = blk.txs.iter().map(|t| t.txid()).collect();
        let ext = self.ext_at(height);
        let st = if ext { Some(self.blocks.get(&blk.header.prev).cloned().and_then(|p| self.state_for(&p)).ok_or("e50")?) } else { None };
        let mut spent: HashMap<(Hash, u32), Utxo> = HashMap::new(); let mut created: HashMap<(Hash, u32), Utxo> = HashMap::new(); let mut fees = 0u64;
        for (i, tx) in blk.txs.iter().enumerate() {
            let out_sum = tx.check_standalone(i == 0, ext)?;
            if i > 0 {
                let mut in_sum = 0u64; let mut paid: Vec<(Vec<u8>, u64)> = Vec::new();
                for (k, inp) in tx.ins.iter().enumerate() {
                    let key = (inp.prev, inp.idx);
                    if spent.contains_key(&key) { return Err("double spend in block".into()) }
                    let u = created.get(&key).or_else(|| self.utxo.get(&key)).ok_or("missing input")?.clone();
                    if u.coinbase && height - u.height < MATURITY { return Err("immature coinbase spend".into()) }
                    if !spk_spendable(&u.spk) { return Err("unspendable input".into()) }
                    verify_spend(&u.spk, &inp.script_sig, &tx.sighash(&self.by_height[0], k as u32, u.value, &u.spk))?;
                    in_sum = in_sum.checked_add(u.value).ok_or("overflow")?;
                    paid.push((u.spk.clone(), u.value));
                    created.remove(&key); spent.insert(key, u);
                }
                if in_sum < out_sum { return Err("outputs exceed inputs".into()) }
                if let Some(s) = &st { let ins: Vec<(&[u8], u64)> = paid.iter().map(|(a, v)| (&a[..], *v)).collect(); crate::rules::network_fee_ok(&ins, &tx.outs, tx.ser().len(), s.rate, &s.fee_address)?; }
                fees = fees.checked_add(in_sum - out_sum).ok_or("fee overflow")?;
            }
            for (j, o) in tx.outs.iter().enumerate() { if spk_spendable(&o.spk) { created.insert((txids[i], j as u32), Utxo { value: o.value, spk: o.spk.clone(), height, coinbase: i == 0 }); } }
        }
        let cb_sum: u64 = blk.txs[0].outs.iter().map(|o| o.value).sum();
        if cb_sum > reward(height).checked_add(fees).ok_or("overflow")? { return Err("coinbase overpays".into()) }
        let undo: Vec<_> = spent.iter().map(|(k, u)| (*k, u.clone())).collect();
        for k in spent.keys() { self.utxo.remove(k); }
        for (k, u) in created { self.utxo.insert(k, u); }
        self.undo.insert(meta.hash, undo); self.by_height.push(meta.hash); Ok(())
    }
    fn disconnect_tip(&mut self) -> Result<(), String> {
        let h = *self.by_height.last().ok_or("empty")?; if self.by_height.len() == 1 { return Err("cannot disconnect genesis".into()) }
        let m = self.blocks[&h].clone(); let blk = self.read_block(&m).ok_or("read block")?;
        let undo = self.undo.get(&h).cloned().ok_or("undo data missing")?;
        for (k, u) in undo { self.utxo.insert(k, u); }
        for tx in &blk.txs { let id = tx.txid(); for j in 0..tx.outs.len() { self.utxo.remove(&(id, j as u32)); } }
        self.by_height.pop(); Ok(())
    }
    fn reorg_to(&mut self, tip: Hash) -> Result<(), String> {
        let mut new_part: Vec<Hash> = Vec::new(); let mut at = tip;
        let fork = loop { let m = self.blocks.get(&at).ok_or("reorg: missing ancestor")?; if self.by_height.get(m.height as usize) == Some(&at) { break m.height as usize + 1 } if m.height == 0 { return Err("reorg: missing ancestor".into()) } new_part.push(at); at = m.header.prev; }; new_part.reverse();
        let depth = self.by_height.len() - fork;
        let old: Vec<Hash> = self.by_height[fork..].to_vec();
        for h in &old { if !self.undo.contains_key(h) { return Err("undo data missing".into()) } }
        for _ in 0..depth { if let Err(e) = self.disconnect_tip() { halt(&e) } }
        let mut connected = 0;
        let mut err = None;
        let mut bad_from = None;
        for (j, h) in new_part.iter().enumerate() { let m = self.blocks[h].clone(); match self.read_block(&m).ok_or("read block".to_string()).and_then(|b| self.connect(&b, &m)) { Ok(()) => connected += 1, Err(e) if e == "read block" => { err = Some(e); break } Err(e) => { err = Some(format!("reorg block {} invalid: {}", &hex(h)[..16], e)); bad_from = Some(fork + j); break } } }
        if let Some(bf) = bad_from {
            self.invalid.insert(new_part[bf - fork]); let mut above: Vec<(u64, Hash, Hash)> = self.blocks.values().filter(|m| m.height > bf as u64).map(|m| (m.height, m.hash, m.header.prev)).collect(); above.sort_unstable();
            for (_, h, prev) in above { if self.invalid.contains(&prev) { self.invalid.insert(h); } }
        }
        if let Some(e) = err {
            for _ in 0..connected { if let Err(e) = self.disconnect_tip() { halt(&e) } }
            for h in &old { let m = self.blocks[h].clone(); if let Err(e) = self.read_block(&m).ok_or("read block".to_string()).and_then(|b| self.connect(&b, &m)) { halt(&e) } }
            return Err(e)
        }
        self.side_bytes = self.blocks.values().filter(|m| self.by_height.get(m.height as usize) != Some(&m.hash)).map(|m| m.len as u64).sum();
        self.logln(format!("REORG depth {} to h={}", depth, fork + new_part.len() - 1));
        let waiting = std::mem::take(&mut self.mempool);
        if !self.replaying {
            for h in &old { if self.mempool.len() >= self.mempool_max { break } if let Some(b) = self.read_block(&self.blocks[h]) { self.keep_waiting(b.txs.into_iter().skip(1)); } }
            let mut w: Vec<(u64, usize, Tx)> = waiting.into_values().filter_map(|t| Some((self.miner_fee(&t)?, tx_bytes(&t), t))).collect(); w.sort_by(|a, b| (b.0 as u128 * a.1 as u128).cmp(&(a.0 as u128 * b.1 as u128)));
            self.keep_waiting(w.into_iter().map(|x| x.2));
        }
        Ok(())
    }
    pub fn by_fee(&self) -> Vec<(Hash, u64, usize)> {
        let mut v: Vec<(Hash, u64, usize)> = self.mempool.iter().filter_map(|(id, t)| Some((*id, self.miner_fee(t)?, tx_bytes(t)))).collect();
        v.sort_by(|a, b| (b.1 as u128 * a.2 as u128).cmp(&(a.1 as u128 * b.2 as u128)).then(a.0.cmp(&b.0))); v
    }
    fn miner_fee(&self, t: &Tx) -> Option<u64> { let mut i = 0u64; for x in &t.ins { i = i.checked_add(self.utxo.get(&(x.prev, x.idx))?.value)?; } let mut o = 0u64; for x in &t.outs { o = o.checked_add(x.value)?; } i.checked_sub(o) }
    fn make_room(&self, fee: u64, bytes: usize) -> Option<Vec<Hash>> {
        let (mut n, mut sum) = (self.mempool.len(), self.mempool.values().map(tx_bytes).sum::<usize>()); let fits = |n: usize, sum: usize| n < self.mempool_max && sum + bytes <= MEMPOOL_BYTES;
        if fits(n, sum) { return Some(vec![]) } let mut out = Vec::new(); let beats = |f: u64, b: usize| (fee as u128) * (b as u128) >= (f as u128 + b as u128) * bytes as u128;
        if bytes > MEMPOOL_BYTES || !self.mempool.values().any(|t| self.miner_fee(t).is_some_and(|f| beats(f, tx_bytes(t)))) { return None }
        for (id, f, b) in self.by_fee().into_iter().rev() { if !beats(f, b) { return None } out.push(id); n -= 1; sum -= b; if fits(n, sum) { return Some(out) } } None
    }
    fn keep_waiting(&mut self, txs: impl Iterator<Item = Tx>) {
        let next = self.height() + 1; let mut spent: HashSet<(Hash, u32)> = self.mempool.values().flat_map(|t| t.ins.iter().map(|i| (i.prev, i.idx))).collect();
        for t in txs {
            if self.mempool.len() >= self.mempool_max || self.mempool.values().map(tx_bytes).sum::<usize>() > MEMPOOL_BYTES { break }
            let free = t.ins.iter().all(|i| { let k = (i.prev, i.idx); !spent.contains(&k) && self.utxo.get(&k).is_some_and(|u| !u.coinbase || next - u.height >= MATURITY) });
            if free { spent.extend(t.ins.iter().map(|i| (i.prev, i.idx))); self.mempool.insert(t.txid(), t); }
        }
    }
    pub fn balance_of(&self, spk: &[u8]) -> (u64, u64, Vec<(Hash, u32, u64)>) { let h = self.height(); let pool: HashSet<(Hash, u32)> = self.mempool.values().flat_map(|t| t.ins.iter().map(|i| (i.prev, i.idx))).collect(); let mut mature = 0; let mut imm = 0; let mut v = Vec::new(); for ((t, i), u) in &self.utxo { if u.spk == spk { if u.coinbase && h + 1 - u.height < MATURITY { imm += u.value } else { mature += u.value; if !pool.contains(&(*t, *i)) { v.push((*t, *i, u.value)) } } } } v.sort(); (mature, imm, v) }
    pub fn accept_tx(&mut self, tx: Tx) -> Result<Hash, String> {
        let id = tx.txid(); if self.mempool.contains_key(&id) { return Err("known".into()) }
        let ext = self.ext_at(self.height() + 1);
        let out_sum = tx.check_standalone(false, ext)?; let raw_len = tx.ser().len();
        let h = self.height() + 1; let mut in_sum = 0u64;
        for inp in &tx.ins { let key = (inp.prev, inp.idx); let u = self.utxo.get(&key).ok_or("missing input")?; if u.coinbase && h - u.height < MATURITY { return Err("immature".into()) } in_sum = in_sum.checked_add(u.value).ok_or("overflow")?; }
        if in_sum < out_sum { return Err("insufficient".into()) }
        if in_sum - out_sum < raw_len as u64 { return Err("fee below 1 sat/byte floor".into()) }
        let mine: HashSet<(Hash, u32)> = tx.ins.iter().map(|i| (i.prev, i.idx)).collect(); if self.mempool.values().any(|t| t.ins.iter().any(|i| mine.contains(&(i.prev, i.idx)))) { return Err("double spend".into()) }
        let gone = self.make_room(in_sum - out_sum, tx_bytes(&tx)).ok_or("mempool full")?;
        if ext {
            let st = self.state_for(&self.tip().clone()).ok_or("e50")?;
            let ins: Vec<(&[u8], u64)> = tx.ins.iter().filter_map(|i| self.utxo.get(&(i.prev, i.idx)).map(|u| (&u.spk[..], u.value))).collect();
            crate::rules::network_fee_ok(&ins, &tx.outs, raw_len, st.rate, &st.fee_address)?;
            let keys = |t: &Tx| -> Vec<Hash> { t.outs.iter().filter_map(|o| crate::rules::entry_bytes(&o.spk).and_then(crate::rules::Entry::parse)).map(|n| crate::rules::entry_key(&n)).collect() };
            let mine = keys(&tx); if !mine.is_empty() && self.mempool.values().any(|t| keys(t).iter().any(|k| mine.contains(k))) { return Err("e54".into()) }
            if !mine.is_empty() { self.apply_entries(&mut st.clone(), &tx)?; }
        }
        for (k, inp) in tx.ins.iter().enumerate() { let u = self.utxo.get(&(inp.prev, inp.idx)).ok_or("missing input")?; verify_spend(&u.spk, &inp.script_sig, &tx.sighash(&self.by_height[0], k as u32, u.value, &u.spk)).map_err(|e| if e.ends_with(" sig") { e.to_string() } else { format!("{}: bad sig", e) })?; }
        for g in gone { self.mempool.remove(&g); } self.mempool.insert(id, tx); Ok(id)
    }
    pub fn locator(&self) -> Vec<Hash> { let mut v = Vec::new(); let mut h = self.height() as i64; let mut step = 1; while h > 0 { v.push(self.by_height[h as usize]); if v.len() >= 10 { step *= 2 } h -= step; } v.push(self.by_height[0]); v }
}

pub fn coded(n: u16, d: &str) -> String { if d.is_empty() { format!("code {}", n) } else { format!("code {}: {}", n, d) }
}
