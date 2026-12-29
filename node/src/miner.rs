use crate::chain::Chain; use crate::consensus::*;
use std::sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}};

const THREAD_KIB: u64 = ribocoin_hash::argon2::POW_M_KIB as u64;
const RESERVE_KIB: u64 = 2 * THREAD_KIB;

pub fn threads_that_fit(want: usize, avail_kib: u64) -> usize { want.min((avail_kib.saturating_sub(RESERVE_KIB) / THREAD_KIB) as usize).max(1) }
pub fn available_kib() -> Option<u64> { std::fs::read_to_string("/proc/meminfo").ok()?.lines().find_map(|l| l.strip_prefix("MemAvailable:")?.trim().strip_suffix("kB")?.trim().parse().ok()) }

pub struct MinerStats { pub hashes: AtomicU64, pub blocks: AtomicU64, pub started: std::time::Instant }

pub fn template(chain: &Chain, payto: &[u8], extra_tag: &[u8]) -> Block {
    let tip = chain.tip().clone(); let height = tip.height + 1;
    let ver = if chain.ext_at(height) { 2 } else { 1 }; let mut w = chain.state_for(&tip);
    let mut txs: Vec<Tx> = Vec::new(); let mut fees = 0u64; let mut size = 1000usize;
    let max = SIZE_FLOOR.min(SIZE_CAP);
    let mut extra_outs: Vec<TxOut> = Vec::new();
    let ents: Vec<&crate::rules::Entry> = chain.dups.iter().collect();
    if let Some(st) = w.as_mut() { for n in ents {
        let spk = n.spk(); let used: usize = extra_outs.iter().map(|o| o.spk.len() + 16).sum(); if used + spk.len() > TX_MAX - 100_000 { continue }
        let mut c = st.clone(); if chain.apply_entry(&mut c, n).is_ok() { *st = c; extra_outs.push(TxOut { value: 0, spk }); } } }
    size += extra_outs.iter().map(|o| o.spk.len() + 16).sum::<usize>();
    let mut spent = std::collections::HashSet::new();
    for (id, _, _) in chain.by_fee() { let tx = &chain.mempool[&id]; let s = tx.ser().len(); if size + s > max { continue } if tx.ins.iter().any(|i| !spent.insert((i.prev, i.idx))) { continue } let mut in_sum = 0u64; let mut ok = true; for i in &tx.ins { match chain.utxo.get(&(i.prev, i.idx)) { Some(u) => in_sum += u.value, None => { ok = false; break } } } if !ok || !chain.fits_next(tx, &mut w) { continue } let out: u64 = tx.outs.iter().map(|o| o.value).sum(); fees += in_sum - out; size += s; txs.push(tx.clone()); }
    let mut ss = Vec::new(); varint(height, &mut ss); ss.extend_from_slice(extra_tag);
    let cb = Tx { version: ver, ins: vec![TxIn { prev: [0u8; 64], idx: 0xffff_ffff, script_sig: ss, seq: 0xffff_ffff }], outs: [vec![TxOut { value: reward(height) + fees, spk: payto.to_vec() }], extra_outs].concat(), locktime: 0 };
    txs.insert(0, cb);
    let ids: Vec<Hash> = txs.iter().map(|t| t.txid()).collect();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mtp = { let mut t: Vec<u64> = Vec::new(); let mut h = tip.hash; for _ in 0..11 { let m = &chain.blocks[&h]; t.push(m.header.time); if m.height == 0 { break } h = m.header.prev; } t.sort(); t[t.len() / 2] };
    let header = Header { version: ver, prev: tip.hash, merkle: merkle_root(&ids), time: now.max(mtp + 1), bits_a: tip.next_bits, bits_b: 0, nonce: 0, extra: [0u8; 64] };
    Block { header, txs }
}

pub fn run(chain: Arc<Mutex<Chain>>, payto: Vec<u8>, threads: usize, stats: Arc<MinerStats>, on_block: Arc<dyn Fn(Block) + Send + Sync>) {
    for t in 0..threads {
        let chain = chain.clone(); let payto = payto.clone(); let stats = stats.clone(); let on_block = on_block.clone();
        let rig = std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), std::process::id()).to_le_bytes();
        std::thread::spawn(move || { let mut nonce = 0u64; let mut waits = 0u32; loop {
            let launch = { chain.lock().unwrap().params.launch_time };
            let now_s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            if now_s < launch { std::thread::sleep(std::time::Duration::from_secs((launch - now_s).min(30))); continue }
            let (mut blk, tip_hash, tip_seq) = { let c = chain.lock().unwrap();
                if !c.can_grow() { drop(c); waits += 1; if t == 0 && waits % 300 == 60 { eprintln!("[miner] mining is paused and resumes by itself") } std::thread::sleep(std::time::Duration::from_secs(1)); continue } waits = 0;
                let b = template(&c, &payto, b"ribo"); (b, c.tip().hash, c.seq) };
            blk.header.extra[0..8].copy_from_slice(&(t as u64).to_le_bytes()); blk.header.extra[8..16].copy_from_slice(&rig);
            let target = target_from_bits(blk.header.bits_a, 32);
            let mut hb = blk.header.ser(); let start = std::time::Instant::now();
            'inner: loop {
                hb[148..156].copy_from_slice(&nonce.to_le_bytes());
                if meets(&pow_a(&hb), &target) { blk.header.nonce = nonce; nonce += 1; stats.blocks.fetch_add(1, Ordering::Relaxed); on_block(blk.clone()); break 'inner }
                stats.hashes.fetch_add(1, Ordering::Relaxed);
                nonce += 1;
                let c = chain.lock().unwrap();
                if c.tip().hash != tip_hash || c.seq != tip_seq || start.elapsed().as_secs() > 30 { break 'inner }
            }
        } });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn threads_are_limited_by_free_ram() {
        let gib = 1024 * 1024;
        assert_eq!(threads_that_fit(8, 16 * gib), 8);
        assert_eq!(threads_that_fit(8, 2 * gib), 6);
        assert_eq!(threads_that_fit(8, 0), 1);
    }
}
