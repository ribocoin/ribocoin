use crate::news::News;
use crate::chain::Chain; use crate::consensus::*;
use std::io::{Read, Write}; use std::net::{TcpListener, TcpStream, IpAddr, SocketAddr}; use std::sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU16, Ordering::Relaxed}}; use std::time::{Duration, Instant}; use std::collections::{HashMap, HashSet};

pub const C_VERSION: u8 = 1; pub const C_GETHEADERS: u8 = 2; pub const C_HEADERS: u8 = 3; pub const C_GETBLOCK: u8 = 4; pub const C_BLOCK: u8 = 5; pub const C_INV: u8 = 6; pub const C_PING: u8 = 7; pub const C_PONG: u8 = 8; pub const C_TX: u8 = 9; pub const C_GETADDR: u8 = 10; pub const C_ADDR: u8 = 11;
pub const C_SIG: u8 = 12; pub const C_GETSIG: u8 = 13; pub const C_GRP: u8 = 14;
pub const C_NEWS: u8 = 15; pub const C_GETNEWS: u8 = 16;
const SIG_FRAME: usize = 8 + 64 + 64 + crate::mldsa::SIG_LEN;
pub fn sig_payload(height: u64, block: &Hash, id: &Hash, sig: &[u8]) -> Vec<u8> { let mut p = height.to_le_bytes().to_vec(); p.extend_from_slice(block); p.extend_from_slice(id); p.extend_from_slice(sig); p }
pub fn grp_payload(height: u64, block: &Hash, sigs: &[(u8, Vec<u8>)]) -> Vec<u8> { let mut p = height.to_le_bytes().to_vec(); p.extend_from_slice(block); p.push(sigs.len() as u8); for (i, item) in sigs { p.push(*i); p.extend_from_slice(item); } p }
pub fn parse_grp(p: &[u8]) -> Option<(u64, Hash, Vec<(u8, Vec<u8>)>)> { let mut c = Cur::new(p); let h = c.u64()?; let b: Hash = c.take(64)?.try_into().ok()?; let n = c.u8()?; let mut v = Vec::new(); for _ in 0..n { let i = c.u8()?; let at = c.p; for _ in 0..4 { c.bytes()?; } v.push((i, p[at..c.p].to_vec())); } c.done().then_some((h, b, v)) }
pub const PROTOCOL: u32 = 1;
const MAX_MSG: usize = 40_000_000; const MAX_PER_IP: usize = 4; const MAX_STRIKES: u32 = 3;
const BAN: Duration = Duration::from_secs(24 * 3600); const STRIKE_MEMORY: Duration = Duration::from_secs(3600); const SYNC_STALL: Duration = Duration::from_secs(180);

const OUTBOUND: usize = 8; const BOOK_MAX: usize = 2000; const SHARE_MAX: usize = 100; const SHARE_AGE: u64 = 7 * 86_400;

pub struct Peer { pub w: Mutex<TcpStream>, pub ip: IpAddr, out: Option<SocketAddr>, asked: AtomicBool, proto: std::sync::atomic::AtomicU32 }
#[derive(Clone, Copy)]
struct Known { ok: u64, fails: u32, next: u64 }
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
fn random() -> u64 { let mut b = [0u8; 8]; getrandom::fill(&mut b).expect("system randomness"); u64::from_le_bytes(b) }
fn public(a: &SocketAddr) -> bool {
    a.port() >= 1024 && match a.ip() {
        IpAddr::V4(i) => { let o = i.octets(); !(i.is_private() || i.is_loopback() || i.is_link_local() || i.is_documentation() || o[0] == 0 || o[0] >= 224 || (o[0] == 100 && o[1] & 0xc0 == 64) || (o[0] == 198 && o[1] & 0xfe == 18) || (o[0] == 192 && o[1] == 0 && o[2] == 0)) }
        IpAddr::V6(i) => { let s = i.segments(); s[0] & 0xe000 == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && (s[1] == 0xdb8 || s[1] == 0)) }
    }
}
fn group(ip: IpAddr) -> [u8; 4] { match ip { IpAddr::V4(i) => { let o = i.octets(); [4, o[0], o[1], 0] } IpAddr::V6(i) => { let o = i.octets(); [o[0], o[1], o[2], o[3]] } } }
fn addr_bytes(a: &SocketAddr) -> [u8; 18] { let mut b = [0u8; 18]; b[..16].copy_from_slice(&match a.ip() { IpAddr::V4(i) => i.to_ipv6_mapped(), IpAddr::V6(i) => i }.octets()); b[16..].copy_from_slice(&a.port().to_le_bytes()); b }
fn addr_from(b: &[u8]) -> Option<SocketAddr> { let ip: [u8; 16] = b.get(..16)?.try_into().ok()?; Some(SocketAddr::new(IpAddr::from(ip).to_canonical(), u16::from_le_bytes(b.get(16..18)?.try_into().ok()?))) }
pub struct Net { pub chain: Arc<Mutex<Chain>>, pub magic: [u8; 4], pub peers: Mutex<Vec<Arc<Peer>>>, pub strikes: Mutex<HashMap<IpAddr, (u32, Instant)>>, max_peers: usize, verify: Mutex<()>, pub stats: Mutex<(u64, u64)>, book: Mutex<HashMap<SocketAddr, Known>>, port: AtomicU16, run_id: [u8; 8], local: bool, file: String, held: Mutex<Vec<(IpAddr, Vec<u8>)>>, held_grps: Mutex<Vec<(IpAddr, Vec<u8>)>>, resent: Mutex<HashMap<(Hash, Hash), Instant>>, ext: bool, asks: Mutex<HashMap<IpAddr, (Vec<Instant>, Vec<Instant>)>>, news: Mutex<News>, refused: Mutex<HashMap<IpAddr, Vec<Instant>>> }

fn frame(magic: &[u8; 4], cmd: u8, payload: &[u8]) -> Vec<u8> { let mut f = Vec::with_capacity(9 + payload.len()); f.extend_from_slice(magic); f.push(cmd); f.extend_from_slice(&(payload.len() as u32).to_le_bytes()); f.extend_from_slice(payload); f }
fn recv(s: &mut TcpStream, magic: &[u8; 4], ext: bool, first: bool) -> std::io::Result<(u8, Vec<u8>)> { let mut h = [0u8; 9]; s.read_exact(&mut h)?; if h[0..4] != *magic { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad magic")) } let len = u32::from_le_bytes(h[5..9].try_into().unwrap()) as usize; let lim = match h[4] { C_VERSION if first => 1_000, _ if first => 0, C_BLOCK => MAX_MSG, C_HEADERS => 2000 * HEADER_LEN + 9, C_TX => 1_100_000, C_GRP | C_NEWS if ext => 300_000, _ => 70_000 }; if len > lim { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "too big")) } let mut p = vec![0u8; len]; s.read_exact(&mut p)?; Ok((h[4], p)) }
fn locator_msg(c: &Chain, side: Option<Hash>) -> Vec<u8> { let mut loc = c.locator(); if let Some(h) = side { loc.insert(0, h) } let mut q = Vec::new(); varint(loc.len() as u64, &mut q); for l in &loc { q.extend_from_slice(l) } q }

pub fn bind_or_wait(ip: &str, port: u16) -> TcpListener { loop { match TcpListener::bind((ip, port)) { Ok(l) => return l, Err(e) if e.kind() != std::io::ErrorKind::AddrInUse => { eprintln!("[ribocoin] cannot open {}:{}: {}", ip, port, e); std::process::exit(1) } Err(e) => { eprintln!("[ribocoin] cannot open {}:{} ({}); trying again in 30 seconds", ip, port, e); std::thread::sleep(Duration::from_secs(30)) } } } }

pub fn rel_keys(c: &Chain) -> Option<Vec<u8>> { c.meta_at(c.floor()).cloned().and_then(|m| c.state_after(&m)).and_then(|s| s.rel.clone()) }

fn ready(t: u64, now: u64) -> bool { t + 10_800 > now && t < now + 7_200 }
fn by_block(ip: IpAddr) -> IpAddr { match ip.to_canonical() { IpAddr::V6(i) => { let mut o = i.octets(); o[8..].fill(0); IpAddr::from(o) } x => x } }

impl Net {
    pub fn new(chain: Arc<Mutex<Chain>>, magic: [u8; 4], max_peers: usize) -> Arc<Net> {
        let local = magic != MAGIC; let file = format!("{}/peers.txt", chain.lock().unwrap().dir); let ext = chain.lock().unwrap().params.ext.is_some(); let mut book = HashMap::new();
        for l in std::fs::read_to_string(&file).unwrap_or_default().lines().take(BOOK_MAX) { let mut w = l.split(' '); if let (Some(a), Some(ok)) = (w.next().and_then(|x| x.parse::<SocketAddr>().ok()), w.next().and_then(|x| x.parse().ok())) { if local || public(&a) { book.insert(a, Known { ok, fails: 0, next: 0 }); } } }
        let news = { let c = chain.lock().unwrap(); News::load(c.by_height[0], &c.dir, rel_keys(&c).as_deref()) };
        Arc::new(Net { refused: Mutex::new(HashMap::new()), news: Mutex::new(news), book: Mutex::new(book), port: AtomicU16::new(0), run_id: random().to_le_bytes(), local, file, held: Mutex::new(Vec::new()), held_grps: Mutex::new(Vec::new()), resent: Mutex::new(HashMap::new()), asks: Mutex::new(HashMap::new()), ext, chain, magic, max_peers, peers: Mutex::new(Vec::new()), strikes: Mutex::new(HashMap::new()), verify: Mutex::new(()), stats: Mutex::new((0, 0)) })
    }
    pub fn broadcast(&self, cmd: u8, payload: &[u8]) { let f = frame(&self.magic, cmd, payload); let peers = self.peers.lock().unwrap().clone(); for p in peers { if cmd == C_GETNEWS && p.proto.load(Relaxed) < 3 { continue } for _ in 0..50 { if let Ok(mut s) = p.w.try_lock() { if s.write_all(&f).is_err() { let _ = s.shutdown(std::net::Shutdown::Both); } break } std::thread::sleep(Duration::from_millis(10)); } } }
    pub fn broadcast_now(&self, cmd: u8, payload: &[u8]) {
        let f = Arc::new(frame(&self.magic, cmd, payload)); let peers = self.peers.lock().unwrap().clone();
        for p in peers { if cmd == C_NEWS && p.proto.load(Relaxed) < 3 { continue } let f = f.clone(); std::thread::spawn(move || { for _ in 0..50 { if let Ok(mut s) = p.w.try_lock() { if s.write_all(&f).is_err() { let _ = s.shutdown(std::net::Shutdown::Both); } break } std::thread::sleep(Duration::from_millis(10)); } }); }
    }
    pub fn peer_count(&self) -> usize { self.peers.lock().unwrap().len() }
    pub fn listen(self: &Arc<Self>, bind: &str, port: u16) { let l = bind_or_wait(bind, port); eprintln!("[p2p] listening on {}:{}", bind, port); if self.local || !l.local_addr().is_ok_and(|a| a.ip().is_loopback()) { self.port.store(l.local_addr().map_or(port, |a| a.port()), Relaxed); } let me = self.clone(); std::thread::spawn(move || for s in l.incoming() { if let Ok(s) = s { let ip = match s.peer_addr() { Ok(a) => a.ip(), Err(_) => continue }; { let ps = me.peers.lock().unwrap(); if ps.len() >= me.max_peers || ps.iter().filter(|p| by_block(p.ip) == by_block(ip)).count() >= MAX_PER_IP { continue } } if me.banned(ip) { continue } let me = me.clone(); std::thread::spawn(move || me.handle(s, ip, None, false)); } }); }
    pub fn connect_loop(self: &Arc<Self>, addr: String, seed: bool) { let me = self.clone(); std::thread::spawn(move || loop {
        if seed && me.outbound() >= OUTBOUND / 2 { std::thread::sleep(Duration::from_secs(60)); continue }
        let target = std::net::ToSocketAddrs::to_socket_addrs(&addr).ok().and_then(|mut i| i.next());
        match target.map(|t| TcpStream::connect_timeout(&t, Duration::from_secs(10))) { Some(Ok(s)) => { eprintln!("[p2p] connected {}", addr); let a = target.unwrap(); me.handle(s, a.ip(), Some(a), false); eprintln!("[p2p] disconnected {}", addr); } Some(Err(e)) => eprintln!("[p2p] connect {} failed: {}", addr, e), None => eprintln!("[p2p] cannot resolve {}", addr) }
        std::thread::sleep(Duration::from_secs(15)); }); }
    fn outbound(&self) -> usize { self.peers.lock().unwrap().iter().filter(|p| p.out.is_some()).count() }
    fn learn(&self, a: SocketAddr) {
        if !self.local && !public(&a) { return }
        let mut b = self.book.lock().unwrap(); if b.contains_key(&a) || (!self.local && b.keys().filter(|k| group(k.ip()) == group(a.ip())).count() >= 32) || b.keys().filter(|k| k.ip() == a.ip()).count() >= if self.local { 64 } else { 2 } { return }
        if b.len() >= BOOK_MAX { let Some(old) = b.iter().filter(|(_, k)| k.ok == 0).map(|(a, _)| *a).nth(random() as usize % 16) else { return }; b.remove(&old); }
        b.insert(a, Known { ok: 0, fails: 0, next: 0 });
    }
    fn tried(&self, a: SocketAddr, ok: bool) {
        let mut b = self.book.lock().unwrap(); let t = now();
        if ok { if self.local || public(&a) { b.insert(a, Known { ok: t, fails: 0, next: t + 60 }); } return }
        if let Some(k) = b.get_mut(&a) { k.fails += 1; k.next = t + (60 << k.fails.min(10)); if k.fails >= if k.ok == 0 { 3 } else { 20 } { b.remove(&a); } }
    }
    fn pick(&self, new_only: bool) -> Option<SocketAddr> {
        let peers = self.peers.lock().unwrap().clone(); let t = now(); let mut b = self.book.lock().unwrap();
        let free: Vec<(SocketAddr, u64)> = b.iter().filter(|(a, k)| k.next <= t && (!new_only || k.ok == 0) && !peers.iter().any(|p| p.out == Some(**a) || (!self.local && (p.ip == a.ip() || p.out.is_some_and(|o| group(o.ip()) == group(a.ip())))))).map(|(a, k)| (*a, k.ok)).collect();
        let known: Vec<_> = free.iter().filter(|x| x.1 > 0).collect();
        let a = if !known.is_empty() && random() & 1 == 0 { known[random() as usize % known.len()].0 } else if !free.is_empty() { free[random() as usize % free.len()].0 } else { return None };
        b.get_mut(&a).unwrap().next = t + 60; Some(a)
    }
    pub fn dialer(self: &Arc<Self>) { let me = self.clone(); std::thread::spawn(move || { let every = if me.local { 1 } else { 5 }; let mut n = 0u64; loop {
        std::thread::sleep(Duration::from_secs(every)); n += 1;
        if n % 120 == 0 || (me.local && n % 5 == 0) {
            let ps = me.peers.lock().unwrap().clone(); for p in ps { if p.out.is_some() { p.asked.store(true, Relaxed); if let Ok(mut w) = p.w.try_lock() { let _ = w.write_all(&frame(&me.magic, C_GETADDR, &[])); } } }
            let list: String = me.book.lock().unwrap().iter().map(|(a, k)| format!("{} {}\n", a, k.ok)).collect(); let tmp = format!("{}.tmp", me.file); if std::fs::write(&tmp, list).is_ok() { let _ = std::fs::rename(&tmp, &me.file); }
        }
        let full = me.outbound() >= OUTBOUND; if full && n % 24 != 0 { continue }
        if let Some(a) = me.pick(full) { if me.banned(a.ip()) { continue } let me = me.clone(); std::thread::spawn(move || match TcpStream::connect_timeout(&a, Duration::from_secs(10)) { Ok(s) => me.handle(s, a.ip(), Some(a), full), Err(_) => me.tried(a, false) }); }
    } }); }
    fn ask_ok(&self, ip: IpAddr, slow: bool) -> bool {
        if ip.is_loopback() { return true }
        let ip = by_block(ip);
        let mut a = self.asks.lock().unwrap(); let e = a.entry(ip).or_default(); let (v, win) = if slow { (&mut e.1, 60) } else { (&mut e.0, 8) };
        v.retain(|t| t.elapsed() < Duration::from_secs(win)); if v.len() >= MAX_PER_IP { return false } v.push(Instant::now()); true
    }
    fn banned(&self, ip: IpAddr) -> bool { let ip = by_block(ip); self.strikes.lock().unwrap().get(&ip).is_some_and(|(n, at)| *n >= MAX_STRIKES && at.elapsed() < BAN) }
    fn strike(&self, ip: IpAddr) -> bool { if ip.is_loopback() { return false } let ip = by_block(ip); let mut s = self.strikes.lock().unwrap(); let e = s.entry(ip).or_insert((0, Instant::now())); e.0 += 1; e.1 = Instant::now(); e.0 >= MAX_STRIKES }
    fn handle(&self, s: TcpStream, ip: IpAddr, out: Option<SocketAddr>, probe: bool) {
        let _ = s.set_read_timeout(Some(Duration::from_secs(120))); let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
        let Ok(w) = s.try_clone() else { return }; let peer = Arc::new(Peer { w: Mutex::new(w), ip, out, asked: AtomicBool::new(false), proto: std::sync::atomic::AtomicU32::new(0) }); let mut r = s;
        let mut first = peer.w.lock().unwrap(); self.peers.lock().unwrap().push(peer.clone());
        let magic = self.magic;
        let hello = { let c = self.chain.lock().unwrap(); let mut p = c.height().to_le_bytes().to_vec(); p.extend_from_slice(&c.tip().hash); p.extend_from_slice(&(if c.params.ext.is_some() { 3u32 } else { PROTOCOL }).to_le_bytes()); p.extend_from_slice(&c.by_height[0]); p.extend_from_slice(&self.port.load(Relaxed).to_le_bytes()); p.extend_from_slice(&self.run_id); p };
        let sent = first.write_all(&frame(&magic, C_VERSION, &hello)); drop(first);
        if sent.is_err() { if let Some(a) = out { self.tried(a, false); } self.drop_peer(&peer); return }
        let mut got_version = false; let mut listens = false; let mut last_getsig: Option<Instant> = None; let mut answered: HashSet<Hash> = HashSet::new(); let mut way: Vec<Hash> = Vec::new(); let mut way_base = 0u64; let mut last_grps: Option<Instant> = None; let mut goal: Option<Hash> = None; let mut sway: Vec<Hash> = Vec::new(); let mut asked_sig: Option<Instant> = None; let mut tried_at: Option<Instant> = None;
        let mut pending: HashSet<Hash> = HashSet::new(); let mut last_block = Instant::now(); let mut progress = false; let mut syncing = false; let mut side: Option<Hash> = None;
        loop {
            let (cmd, p) = match recv(&mut r, &magic, self.ext, !got_version) { Ok(x) => x, Err(_) => break };
            self.stats.lock().unwrap().0 += 1;
            if !got_version && cmd != C_VERSION { break }
            if !self.ext && matches!(cmd, C_SIG | C_GETSIG | C_GRP | C_NEWS | C_GETNEWS) { continue }

            if cmd == C_VERSION && (p.len() < 140 || p[76..140] != self.chain.lock().unwrap().by_height[0]) { eprintln!("[p2p] {} is on another network", ip); break }
            if cmd == C_VERSION && (got_version || p.get(142..150) == Some(&self.run_id)) { if let Some(a) = out { self.book.lock().unwrap().remove(&a); } break }
            let mut bad = false;
            let mut reply: Vec<(u8, Vec<u8>)> = match cmd {
                C_VERSION => { got_version = true; peer.proto.store(u32::from_le_bytes(p[72..76].try_into().unwrap()), Relaxed);
                    { let c = self.chain.lock().unwrap(); if c.params.ext.as_ref().is_some_and(|v| c.height() >= v.start) && u32::from_le_bytes(p[72..76].try_into().unwrap()) < 2 { eprintln!("[p2p] {}", crate::chain::coded(209, &ip.to_string())); drop(c); if let Some(a) = out { self.tried(a, false); } break } } let port = p.get(140..142).map_or(0, |b| u16::from_le_bytes([b[0], b[1]])); listens = port > 0;
                    match out { Some(a) if listens => self.tried(a, true), Some(a) => { self.book.lock().unwrap().remove(&a); } None if listens => self.learn(SocketAddr::new(ip, port)), None => {} }
                    if probe { break }
                    let mut v = {let h = u64::from_le_bytes(p[0..8].try_into().unwrap()); let c = self.chain.lock().unwrap(); let tip: Hash = p[8..72].try_into().unwrap(); if h > c.height() || !c.blocks.contains_key(&tip) { vec![(C_GETHEADERS, locator_msg(&c, None))] } else { vec![] } };
                    if out.is_some() { peer.asked.store(true, Relaxed); v.push((C_GETADDR, vec![])); }
                    { let c = self.chain.lock().unwrap(); if c.params.ext.is_some() { v.push((C_GETSIG, c.floor().to_le_bytes().to_vec())); } }
                    if self.ext && peer.proto.load(Relaxed) >= 3 { v.push((C_GETNEWS, self.news.lock().unwrap().mark())); } v }
                C_GETADDR => { let t = now(); let b = self.book.lock().unwrap(); let mut l: Vec<_> = b.iter().filter(|(_, k)| k.ok + SHARE_AGE > t).map(|(a, _)| *a).collect(); for i in 0..l.len().min(SHARE_MAX) { let j = i + random() as usize % (l.len() - i); l.swap(i, j); } l.truncate(SHARE_MAX); let mut q = Vec::new(); varint(l.len() as u64, &mut q); for a in &l { q.extend_from_slice(&addr_bytes(a)); } vec![(C_ADDR, q)] }
                C_ADDR => { if peer.asked.swap(false, Relaxed) { if let Some(a) = out.filter(|_| listens) { self.tried(a, true); } let mut cur = Cur::new(&p); let n = cur.varint().unwrap_or(0).min(SHARE_MAX as u64); for _ in 0..n { let Some(a) = cur.take(18).and_then(addr_from) else { break }; self.learn(a); } } vec![] }
                C_GETHEADERS => { let c = self.chain.lock().unwrap(); let mut cur = Cur::new(&p); let n = cur.varint().unwrap_or(0).min(64); let mut start = 0u64; for _ in 0..n { let Some(hb) = cur.take(64) else { break }; let h: Hash = hb.try_into().unwrap(); if let Some(m) = c.blocks.get(&h) { if c.by_height.get(m.height as usize) == Some(&h) { start = m.height; break } } } let end = (start + 2000).min(c.height()); let mut out = Vec::new(); varint(end.saturating_sub(start), &mut out); for h in start + 1..=end { out.extend_from_slice(&c.meta_at(h).unwrap().header.ser()) } vec![(C_HEADERS, out)] }
                C_HEADERS if out.is_some() && { let c = self.chain.lock().unwrap(); c.wanted_pin().is_some() && !c.has_path() } => {
                    'w: { let mut c = self.chain.lock().unwrap(); let Some((ch, chash)) = c.wanted_pin() else { break 'w vec![] }; let mut cur = Cur::new(&p); let n = cur.varint().unwrap_or(0).min(2000); let mut reply = vec![];
                    for i in 0..n { let Some(hb) = cur.take(HEADER_LEN) else { break }; let Some(h) = Header::parse(hb) else { break };
                        match way.last() { None => { let Some(m) = c.blocks.get(&h.prev) else { break }; if m.height >= ch { break } way_base = m.height; } Some(l) => if h.prev != *l {
                            match c.blocks.get(&h.prev) { Some(m) if i == 0 && m.height < ch => { way.clear(); way_base = m.height; } _ => break } } }
                        way.push(h.hash()); if way_base + way.len() as u64 >= ch { break } }
                    if way_base + way.len() as u64 >= ch {
                        if way[(ch - way_base - 1) as usize] == chash { way.truncate((ch - way_base) as usize); c.set_path(std::mem::take(&mut way)); reply.push((C_GETHEADERS, locator_msg(&c, None))); }
                        else { eprintln!("[p2p] {}", crate::chain::coded(206, &ip.to_string())); way.clear(); bad = true; }
                    } else if n == 2000 { if let Some(l) = way.last() { let mut q = Vec::new(); varint(1, &mut q); q.extend_from_slice(l); reply.push((C_GETHEADERS, q)); } }
                    reply } }
                C_HEADERS if goal.is_some() => { let mut c = self.chain.lock().unwrap(); let g = goal.unwrap(); let mut cur = Cur::new(&p); let n = cur.varint().unwrap_or(0).min(2000); let mut found = false;
                    for _ in 0..n { let Some(hb) = cur.take(HEADER_LEN) else { break }; let Some(h) = Header::parse(hb) else { break };
                        if sway.last() != Some(&h.prev) { sway.clear(); if !c.blocks.contains_key(&h.prev) { continue } }
                        let hash = h.hash(); sway.push(hash); if hash == g { found = true; break } }
                    if found { c.set_free(std::mem::take(&mut sway)); goal = None; vec![(C_GETHEADERS, locator_msg(&c, None))] }
                    else if n == 2000 && !sway.is_empty() && sway.len() <= 20_000 { let mut q = Vec::new(); varint(1, &mut q); q.extend_from_slice(sway.last().unwrap()); vec![(C_GETHEADERS, q)] }
                    else { goal = None; sway.clear(); vec![(C_GETBLOCK, g.to_vec()), (C_GETHEADERS, locator_msg(&c, None))] } }
                C_HEADERS => { let mut cur = Cur::new(&p); let n = cur.varint().unwrap_or(0).min(2000); let mut req = Vec::new(); let mut last = None; let c = self.chain.lock().unwrap();
                    let n = if c.wanted_pin().is_some() && !c.has_path() { 0 } else { n }; for _ in 0..n { let Some(hb) = cur.take(HEADER_LEN) else { break }; if let Some(h) = Header::parse(hb) { let hash = h.hash(); last = Some(hash); if c.blocks.contains_key(&hash) || c.invalid.contains(&hash) || pending.contains(&hash) { continue } req.push((C_GETBLOCK, hash.to_vec())); pending.insert(hash); if pending.len() >= 32 { break } } } syncing = !pending.is_empty(); if !req.is_empty() { last_block = Instant::now() }
                    if pending.is_empty() && n == 2000 { if let Some(m) = last.and_then(|h| c.blocks.get(&h)) { req.push((C_GETHEADERS, locator_msg(&c, Some(m.hash)))) } }
                    req }
                C_GETBLOCK => { if p.len() == 64 { let h: Hash = p[..].try_into().unwrap(); let (meta, dir, gtx) = { let c = self.chain.lock().unwrap(); (c.blocks.get(&h).cloned(), c.dir.clone(), c.params.genesis_txs.clone()) }; match meta.filter(|m| m.height > 0).and_then(|m| Chain::read_block_at(&dir, &m, &gtx)) { Some(b) => vec![(C_BLOCK, b.ser())], None => vec![] } } else { vec![] } }
                C_BLOCK => { match Block::parse(&p) { None => { bad = true; vec![] } Some(b) => {
                    let hash = b.header.hash(); let mut orphan = false; let mut full = false;
                    let res = { let _one_at_a_time = self.verify.lock().unwrap(); crate::chain::submit(&self.chain, b) };
                    pending.remove(&hash); last_block = Instant::now();
                    if res.is_ok() { self.release_held(&hash); }
                    match res {
                        Ok(new_tip) => { progress = true; side = (!new_tip).then_some(hash); if new_tip { self.stats.lock().unwrap().1 += 1; self.broadcast_now(C_INV, &hash); } }
                        Err(e) => match e.as_str() {
                            "duplicate" => progress = true,
                            "orphan" => orphan = true,
                            "side branch storage full" => { full = true; eprintln!("[p2p] block {} from {} not stored: {}", &hex(&hash)[..16], ip, e) }
                            "time too far in future" | "before launch time" | "read block" | "undo data missing" | "reorg: missing ancestor" | "e42" | "e43" | "e44" | "e45" => {}
                            _ if e.starts_with("disk write") => eprintln!("[p2p] cannot store block: {}", e),
                            _ => { eprintln!("[p2p] rejected block {} from {}: {}", &hex(&hash)[..16], ip, e); bad = true }
                        }
                    }
                    let mut v = if !pending.is_empty() { vec![] } else {
                        let more = progress || (orphan && !syncing); progress = false; syncing = false;
                        if more { let c = self.chain.lock().unwrap(); vec![(C_GETHEADERS, locator_msg(&c, side))] } else { vec![] }
                    };
                    if full && self.ext && asked_sig.is_none_or(|t: Instant| t.elapsed() >= Duration::from_secs(8)) { asked_sig = Some(Instant::now()); let c = self.chain.lock().unwrap(); v.push((C_GETSIG, c.floor().to_le_bytes().to_vec())); }
                    v
                } } }
                C_INV => { if p.len() == 64 { let h: Hash = p[..].try_into().unwrap(); let c = self.chain.lock().unwrap(); if !c.blocks.contains_key(&h) && !c.invalid.contains(&h) && pending.len() < 64 && pending.insert(h) { if pending.len() == 1 { last_block = Instant::now() } vec![(C_GETBLOCK, h.to_vec())] } else { vec![] } } else { vec![] } }
                C_TX => { let mut cur = Cur::new(&p); if let Some(tx) = Tx::parse(&mut cur) { if cur.done() { let r = self.chain.lock().unwrap().accept_tx(tx); match r { Ok(_) => self.broadcast(C_TX, &p), Err(e) => bad = e.ends_with(" sig") } } } vec![] }
                C_SIG => { match self.on_sig(&p) {
                    Ok(Some(stepped)) => { let c = self.chain.lock().unwrap(); if stepped && !c.can_grow() { vec![(C_GETSIG, c.floor().to_le_bytes().to_vec())] } else { vec![] } }
                    Ok(None) => { let c = self.chain.lock().unwrap(); let block: Hash = p[8..72].try_into().unwrap(); let mut v = vec![];
                        if !answered.contains(&block) { if let Some(k) = c.marks.get(&block).filter(|k| !k.sgn.is_empty()) { if answered.len() >= 64 { answered.clear(); } answered.insert(block); for (id, sig) in &k.sgn { if id[..] != p[72..136] { v.push((C_SIG, sig_payload(k.height, &block, id, sig))); } } } }
                        v }
                    Err(e) if e == "unknown block" => { let b: Hash = p[8..72].try_into().unwrap(); self.hold_sig(ip, &p); if self.chain.lock().unwrap().blocks.contains_key(&b) { self.release_held(&b); vec![] } else { vec![(C_GETBLOCK, b.to_vec())] } }
                    Err(e) => { bad = e.ends_with(" sig") || e == "malformed"; vec![] } } }
                C_GRP => { match self.on_grp(&p) { Ok(_) => vec![], Err(e) if e == "unknown block" => { let b: Hash = p[8..72].try_into().unwrap(); { let mut h = self.held_grps.lock().unwrap(); if !h.iter().any(|(_, x)| x == &p) { if h.iter().filter(|(i, _)| *i == ip).count() >= 4 { let at = h.iter().position(|(i, _)| *i == ip).unwrap(); h.remove(at); } if h.len() >= 16 { h.remove(0); } h.push((ip, p.clone())); } }
                    let parsed = if goal.is_none() && tried_at.is_none_or(|t: Instant| t.elapsed() >= Duration::from_secs(8)) { parse_grp(&p) } else { None };
                    let c = self.chain.lock().unwrap(); if c.blocks.contains_key(&b) { drop(c); self.release_held(&b); vec![] } else if let Some((h, _, s)) = parsed.filter(|x| x.0 <= c.height() + 20_000) { tried_at = Some(Instant::now()); if c.grp_likely(h, &b, &s) { goal = Some(b); sway.clear(); vec![(C_GETHEADERS, locator_msg(&c, None))] } else { vec![(C_GETBLOCK, b.to_vec())] } } else { vec![(C_GETBLOCK, b.to_vec())] } } Err(e) => { bad = e.ends_with(" sig") || e == "malformed"; vec![] } } }
                C_GETSIG => { if p.len() == 8 && last_getsig.is_none_or(|t: Instant| t.elapsed() >= Duration::from_secs(8)) && self.ask_ok(ip, false) { last_getsig = Some(Instant::now());
                    let from = u64::from_le_bytes(p[..8].try_into().unwrap()); let c = self.chain.lock().unwrap(); let mut v = Vec::new();
                    let mut held: Vec<(&Hash, &crate::chain::Mark)> = c.marks.iter().collect(); held.sort_by_key(|(_, k)| k.height);
                    if last_grps.is_none_or(|t: Instant| t.elapsed() >= Duration::from_secs(60)) && self.ask_ok(ip, true) { last_grps = Some(Instant::now());
                        for (b, k) in held.iter().rev().filter(|(_, k)| k.lvl == 3 && !k.grp.is_empty()).take(5) { v.push((C_GRP, grp_payload(k.height, b, &k.grp))); }
                        for (b, k) in held.iter().rev().filter(|(_, k)| k.lvl != 3 && !k.grp.is_empty() && k.height + 1000 > from).take(20) { v.push((C_GRP, grp_payload(k.height, b, &k.grp))); } }
                    if let Some((b, k)) = c.newest_sgn() { if k.height > from { for (id, sig) in &k.sgn { v.push((C_SIG, sig_payload(k.height, &b, id, sig))); } } }
                    for (b, k) in held.iter().filter(|(_, k)| !k.sgn.is_empty() && k.height > from).take(25) { for (id, sig) in &k.sgn { v.push((C_SIG, sig_payload(k.height, b, id, sig))); } }
                    for (h, b, id, sig) in c.loose_sigs(from) { v.push((C_SIG, sig_payload(h, &b, &id, &sig))); }
                    v } else { vec![] } }
                C_GETNEWS => { let n = self.news.lock().unwrap().newer_than(&p); n.filter(|_| self.ask_ok(ip, true)).map(|x| (C_NEWS, x)).into_iter().collect() }
                C_NEWS => { if !self.too_many(ip, false) && self.on_news(&p).is_err() { self.too_many(ip, true); } vec![] }
                C_PING => vec![(C_PONG, vec![])],
                _ => vec![],
            };
            if !pending.is_empty() && last_block.elapsed() > SYNC_STALL { pending.clear(); progress = false; syncing = false; let c = self.chain.lock().unwrap(); reply.push((C_GETHEADERS, locator_msg(&c, None))); }
            if bad && peer.proto.load(Relaxed) < 2 && { let c = self.chain.lock().unwrap(); c.ext_at(c.height()) } { break }
            if bad && self.strike(ip) { eprintln!("[p2p] banning {}", ip); break }
            let mut dead = false; { let mut w = peer.w.lock().unwrap(); for (c, q) in reply { if w.write_all(&frame(&magic, c, &q)).is_err() { dead = true; break } } } if dead { break }
        }
        if !got_version { if let Some(a) = out { self.tried(a, false); } }
        self.drop_peer(&peer);
    }
    pub fn on_sig(&self, p: &[u8]) -> Result<Option<bool>, String> {
        if p.len() != SIG_FRAME { return Err("malformed".into()) }
        let height = u64::from_le_bytes(p[..8].try_into().unwrap()); let block: Hash = p[8..72].try_into().unwrap(); let id: Hash = p[72..136].try_into().unwrap();
        let (r, moved) = { let mut c = self.chain.lock().unwrap();
            if c.has_sig(&block, &id) {
                let ours = c.stored_sig(&block, &id).filter(|(h, _)| *h > c.floor() && !c.marks.contains_key(&block)); drop(c);
                if let Some((h, sig)) = ours { let k = (block, id); let p = &sig_payload(h, &block, &id, &sig); let again = { let mut r = self.resent.lock().unwrap(); r.retain(|_, t| t.elapsed() < Duration::from_secs(60)); if r.get(&k).is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) && r.len() < 4096 { r.insert(k, Instant::now()); true } else { false } }; if again { self.broadcast_now(C_SIG, p); } }
                return Ok(None)
            }
            if c.blocks.get(&block).is_some_and(|m| m.height != height) { return Err("malformed".into()) }
            let before = c.tip().hash; let r = match c.add_sig(block, id, p[136..].to_vec()) { Ok(r) => r, Err(e) => { drop(c); if e == "e58" { self.broadcast_now(C_SIG, p); } return Err(e) } }; (r, (c.tip().hash != before).then(|| c.tip().hash)) };
        self.broadcast_now(C_SIG, p); if let Some(t) = moved { self.broadcast_now(C_INV, &t); } Ok(Some(r))
    }
    pub fn on_grp(&self, p: &[u8]) -> Result<bool, String> {
        let (_, block, sigs) = parse_grp(p).ok_or("malformed")?;
        let (r, moved) = { let mut c = self.chain.lock().unwrap(); let before = c.tip().hash; let r = c.add_grp(block, sigs)?; (r, (c.tip().hash != before).then(|| c.tip().hash)) };
        if r { self.broadcast_now(C_GRP, p); } if let Some(t) = moved { self.broadcast_now(C_INV, &t); } Ok(r)
    }
    fn hold_sig(&self, ip: IpAddr, p: &[u8]) {
        let mut h = self.held.lock().unwrap(); if h.iter().any(|(_, x)| x == p) { return }
        if h.iter().filter(|(i, _)| *i == ip).count() >= 16 { let at = h.iter().position(|(i, _)| *i == ip).unwrap(); h.remove(at); } if h.len() >= 256 { h.remove(0); } h.push((ip, p.to_vec()));
    }
    fn release_held(&self, block: &Hash) {
        let mine: Vec<Vec<u8>> = { let mut h = self.held.lock().unwrap(); let (a, b): (Vec<_>, Vec<_>) = std::mem::take(&mut *h).into_iter().partition(|(_, p)| p[8..72] == block[..]); *h = b; a.into_iter().map(|(_, p)| p).collect() };
        for p in mine { let _ = self.on_sig(&p); }
        let grps: Vec<Vec<u8>> = { let mut h = self.held_grps.lock().unwrap(); let (a, b): (Vec<_>, Vec<_>) = std::mem::take(&mut *h).into_iter().partition(|(_, p)| p[8..72] == block[..]); *h = b; a.into_iter().map(|(_, p)| p).collect() };
        for p in grps { let _ = self.on_grp(&p); }
    }
    fn drop_peer(&self, peer: &Arc<Peer>) { self.peers.lock().unwrap().retain(|x| !Arc::ptr_eq(x, peer)); let _ = peer.w.lock().unwrap().shutdown(std::net::Shutdown::Both); }
    pub fn on_news(&self, p: &[u8]) -> Result<bool, &'static str> {
        self.fresh_keys(); let r = self.news.lock().unwrap().take(p)?; if r { self.broadcast_now(C_NEWS, p); } Ok(r)
    }
    fn too_many(&self, ip: IpAddr, add: bool) -> bool { let ip = by_block(ip); let mut m = self.refused.lock().unwrap(); m.retain(|_, v| { v.retain(|t| t.elapsed() < Duration::from_secs(60)); !v.is_empty() }); if add { m.entry(ip).or_default().push(Instant::now()); } m.get(&ip).is_some_and(|v| v.len() >= 8) }
    fn fresh_keys(&self) { let k = { let c = self.chain.lock().unwrap(); rel_keys(&c) }; self.news.lock().unwrap().set_keys(k.as_deref()); }
    pub fn release_page(&self) -> String {
        let (k, t) = { let c = self.chain.lock().unwrap(); (rel_keys(&c), c.meta_at(c.floor()).map_or(0, |m| m.header.time)) }; let mut n = self.news.lock().unwrap(); n.set_keys(k.as_deref());
        format!("net {}\nrelease {}\nready {}\nkeys {}\nnewest {}\n", hex(&n.net), crate::news::REL, if ready(t, now()) { "yes" } else { "no" }, hex(&n.keys.ser()), n.top.as_ref().map_or(0, |t| t.num))
    }
    pub fn news_code(&self) -> Option<u16> { self.fresh_keys(); self.news.lock().unwrap().code() }
    pub fn pinger(self: &Arc<Self>) { let me = self.clone(); std::thread::spawn(move || loop { std::thread::sleep(Duration::from_secs(45)); me.broadcast(C_PING, &[]);
        if me.ext && { let c = me.chain.lock().unwrap(); c.tip().header.time + 86_400 > now() } { let m = me.news.lock().unwrap().mark(); me.broadcast(C_GETNEWS, &m); }
        { let started = { let c = me.chain.lock().unwrap(); c.params.ext.as_ref().is_some_and(|v| c.height() >= v.start) }; if started { for p in me.peers.lock().unwrap().iter() { if p.proto.load(Relaxed) == 1 { if let Ok(w) = p.w.try_lock() { let _ = w.shutdown(std::net::Shutdown::Both); } } } } }
        { let ask = { let c = me.chain.lock().unwrap(); (c.params.ext.is_some() && c.ext_at(c.height() + 1)).then(|| c.floor()) }; if let Some(f) = ask { me.broadcast(C_GETSIG, &f.to_le_bytes()); } } me.strikes.lock().unwrap().retain(|_, (n, at)| at.elapsed() < if *n >= MAX_STRIKES { BAN } else { STRIKE_MEMORY }); me.asks.lock().unwrap().retain(|_, e| e.0.iter().chain(e.1.iter()).any(|t| t.elapsed() < Duration::from_secs(60))); }); }
}
