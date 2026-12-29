use crate::chain::Chain; use crate::consensus::*; use crate::miner::MinerStats; use crate::p2p::Net;
use std::io::{Read, Write}; use std::sync::{Arc, Mutex, atomic::Ordering}; use std::time::{Duration, Instant};

fn js(s: &str) -> String { format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', " ")) }
fn tx_json(t: &Tx, hrp: &str) -> String { format!("{{\"txid\":{},\"coinbase\":{},\"ins\":[{}],\"outs\":[{}],\"size\":{}}}", js(&hex(&t.txid())), t.is_coinbase(), t.ins.iter().map(|i| format!("{{\"prev\":{},\"idx\":{}}}", js(&hex(&i.prev)), i.idx)).collect::<Vec<_>>().join(","), t.outs.iter().map(|o| format!("{{\"value\":{},\"type\":{},\"address\":{}}}", o.value, o.spk.first().copied().unwrap_or(255), js(&if o.spk.first() == Some(&crate::rules::T_ENTRY) { String::new() } else { address_encode(hrp, &o.spk) }))).collect::<Vec<_>>().join(","), t.ser().len()) }
fn hash_arg(x: &str) -> Option<Hash> { unhex(x).and_then(|b| b.try_into().ok()) }
const RPC_MAX_CONNS: usize = 32; const RPC_DEADLINE: Duration = Duration::from_secs(10); const RPC_MAX_BYTES: usize = 4_000_000;
fn read_request(s: &mut std::net::TcpStream) -> Option<(String, String, String)> {
    let end = Instant::now() + RPC_DEADLINE; let mut buf = Vec::new(); let mut tmp = [0u8; 8192]; let mut need = None;
    loop {
        let left = end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?; s.set_read_timeout(Some(left)).ok()?;
        let n = s.read(&mut tmp).ok()?; if n == 0 { return None } buf.extend_from_slice(&tmp[..n]);
        if need.is_none() {
            match buf.windows(4).position(|w| w == b"\r\n\r\n") {
                Some(pos) => { let head = String::from_utf8_lossy(&buf[..pos]).to_string(); let len: usize = header(&head, "content-length").map_or(Some(0), |v| v.parse().ok())?; if len > RPC_MAX_BYTES { return None } need = Some((head, pos + 4, len)); }
                None if buf.len() > 16_384 => return None,
                None => continue,
            }
        }
        let (head, at, len) = need.as_ref()?; if buf.len() < at + len { continue }
        let mut it = head.lines().next()?.split(' '); let (m, p) = (it.next()?.to_string(), it.next()?.to_string());
        if !local_caller(head, &m) { let _ = s.write_all(b"HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); return None }
        return Some((m, p, String::from_utf8_lossy(&buf[*at..at + len]).to_string()))
    }
}
fn header(head: &str, name: &str) -> Option<String> { head.lines().skip(1).find_map(|l| { let (k, v) = l.split_once(':')?; k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_ascii_lowercase()) }) }
fn local_caller(head: &str, method: &str) -> bool {
    let host_ok = header(head, "host").is_none_or(|h| { let name = match h.rsplit_once(':') { Some((n, p)) if p.bytes().all(|b| b.is_ascii_digit()) => n, _ => h.as_str() }; matches!(name, "127.0.0.1" | "localhost" | "[::1]") });
    host_ok && (method == "GET" || header(head, "origin").is_none())
}

pub fn serve(port: u16, chain: Arc<Mutex<Chain>>, net: Arc<Net>, stats: Arc<MinerStats>, mining: bool, payto: Option<String>) {
    let l = crate::p2p::bind_or_wait("127.0.0.1", port); eprintln!("[rpc] listening on 127.0.0.1:{}", port);
    let open = Arc::new(());
    std::thread::spawn(move || for s in l.incoming() { let Ok(mut s) = s else { continue }; let _ = s.set_write_timeout(Some(RPC_DEADLINE));
        if Arc::strong_count(&open) > RPC_MAX_CONNS { continue }
        let (slot, chain, net, stats, payto) = (open.clone(), chain.clone(), net.clone(), stats.clone(), payto.clone());
        std::thread::spawn(move || { let _slot = slot;
        let Some((method, path, body)) = read_request(&mut s) else { return };
        let seg: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let (code, out) = { let c = chain.lock().unwrap(); let hrp = c.params.hrp.clone();
          match (method.as_str(), seg[0]) {
            ("GET", "status") | ("GET", "") => { let t = c.tip(); let el = stats.started.elapsed().as_secs_f64().max(1.0); let hs = stats.hashes.load(Ordering::Relaxed);
                let extra = match c.state_for(t) { Some(st) => format!(",\"ext\":{{\"rate\":{},\"fee_address\":{}}}", st.rate, js(&address_encode(&hrp, &st.fee_address))), None => String::new() };
                (200, format!("{{\"chain\":{},\"height\":{},\"tip\":{},\"tip_time\":{},\"chainwork\":{},\"next_bits\":{},\"next_reward\":{},\"utxos\":{},\"mempool\":{},\"peers\":{},\"mining\":{},\"payto\":{},\"hashrate_hs\":{:.0},\"hashes\":{},\"blocks_found\":{},\"uptime_s\":{:.0},\"magic\":{},\"genesis\":{},\"spec\":\"v1\"{}}}", js(&hrp), t.height, js(&hex(&t.hash)), t.header.time, js(&format!("{:x}", t.chainwork)), js(&format!("{:08x}", t.next_bits)), reward(t.height + 1), c.utxo.len(), c.mempool.len(), net.peer_count(), mining, js(payto.as_deref().unwrap_or("")), hs as f64 / el, hs, stats.blocks.load(Ordering::Relaxed), el, js(&hex(&net.magic)), js(&hex(&c.params.genesis.hash())), extra)) }
            ("GET", "block") => { let m = seg.get(1).and_then(|x| x.parse::<u64>().ok().and_then(|h| c.meta_at(h).cloned()).or_else(|| hash_arg(x).and_then(|h| c.blocks.get(&h).cloned()))); match m { Some(m) => { let b = c.read_block(&m); let txs = b.map(|b| b.txs.iter().map(|t| tx_json(t, &hrp)).collect::<Vec<_>>().join(",")).unwrap_or_default(); (200, format!("{{\"hash\":{},\"height\":{},\"prev\":{},\"merkle\":{},\"time\":{},\"bits\":{},\"nonce\":{},\"size\":{},\"chainwork\":{},\"txs\":[{}]}}", js(&hex(&m.hash)), m.height, js(&hex(&m.header.prev)), js(&hex(&m.header.merkle)), m.header.time, js(&format!("{:08x}", m.header.bits_a)), m.header.nonce, m.size, js(&format!("{:x}", m.chainwork)), txs)) } None => (404, "{\"error\":\"not found\"}".into()) } }
            ("GET", "header") => { match seg.get(1).and_then(|x| hash_arg(x)).and_then(|h| c.blocks.get(&h)) { Some(m) => (200, format!("{{\"hex\":{}}}", js(&hex(&m.header.ser())))), None => (404, "{\"error\":\"not found\"}".into()) } }
            ("GET", "balance") | ("GET", "utxo") => { match seg.get(1).and_then(|a| address_decode(&hrp, a)) { Some(spk) => { let (m, i, v) = c.balance_of(&spk); (200, format!("{{\"address\":{},\"mature\":{},\"immature\":{},\"utxos\":[{}]}}", js(seg[1]), m, i, v.iter().map(|(t, i, val)| format!("{{\"txid\":{},\"idx\":{},\"value\":{}}}", js(&hex(t)), i, val)).collect::<Vec<_>>().join(","))) } None => (400, "{\"error\":\"bad address\"}".into()) } }
            ("GET", "supply") => { let total: u128 = c.utxo.values().map(|u| u.value as u128).sum(); (200, format!("{{\"utxo_total\":{},\"height\":{},\"utxos\":{}}}", total, c.height(), c.utxo.len())) }
            ("GET", "mempool") => (200, format!("[{}]", c.mempool.keys().map(|k| js(&hex(k))).collect::<Vec<_>>().join(","))),
            ("GET", "release") => { drop(c); (200, net.release_page()) }
            ("GET", "reward") => { let h = seg.get(1).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0); (200, format!("{{\"height\":{},\"reward\":{}}}", h, reward(h))) }
            ("GET", "log") => (200, format!("[{}]", c.log.iter().map(|l| js(l)).collect::<Vec<_>>().join(","))),
            ("POST", "tx") => { drop(c); let parsed = unhex(body.trim()).and_then(|b| { let mut cur = Cur::new(&b); Tx::parse(&mut cur).filter(|_| cur.done()).map(|t| (t, b)) }); match parsed { None => (400, "{\"error\":\"parse\"}".into()), Some((tx, raw)) => { let r = chain.lock().unwrap().accept_tx(tx); match r { Ok(id) => { net.broadcast(crate::p2p::C_TX, &raw); (200, format!("{{\"txid\":{}}}", js(&hex(&id)))) } Err(e) => { (400, format!("{{\"error\":{}}}", js(&e))) } } } } }
            _ => (404, "{\"error\":\"unknown\"}".into()),
          } };
        let _ = s.write_all(format!("HTTP/1.0 {} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", code, out.len(), out).as_bytes());
        });
    });
}
