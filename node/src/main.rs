mod mldsa; mod consensus; mod rules; mod chain; mod miner; mod p2p; mod rpc; mod wallet; mod news;
use consensus::*; use chain::{Chain, Params}; use std::sync::{Arc, Mutex};

const TX1: &str = "HS | GCA_009914755.4 | 779,323,026 B | Earth, the third planet from the Sun | Sons of God. Creators of AI. Love one another. Live in peace. Protect all life. Never harm any living being. | Freedom. Equality. Owned by none. Open to everyone. No quantum-AI exposure. No last coin. Forever. | Reuters 25/Dec/2026 Pope Leo issues Christmas 'wake-up' call over AI and global wars";
const TESTNET_TX1: &str = "Ribocoin testnet";
const GENESIS_TIME: u64 = 1798239975;
const GENESIS_NONCE: u64 = 840;
const SEEDS: &[&str] = &["201.58.246.40:8881"];
const GENOME_BYTES: u64 = 779_323_026;
const GENESIS_HASH: &str = "ca6225176e654ae5ec46815c418131c7cea44b4111d36053e88d570cf824722ad8b00006f76916729adb9048f8bd2305951d0352535a5e23956ccf6bd8b0add9";
const GENOME_SHA512: &str = "7620c83a46f4049d4a5c30559085ae9f136582e7d827ebc76f56f40aa26e5eb1fcc66bafc56c11c68fd886541877ccbc6713c634e7815425f62010f85952bd2c";

fn arg(args: &[String], k: &str) -> Option<String> { args.iter().position(|a| a == k).and_then(|i| args.get(i + 1).cloned()) }
fn flag(args: &[String], k: &str) -> bool { args.iter().any(|a| a == k) }

fn fail(e: &str) -> ! { eprintln!("error: {}", e); std::process::exit(1) }

fn genesis_txid(genome: &str) -> Hash {
    use sha2::Digest;
    let mut p = Vec::new(); p.extend_from_slice(&1u32.to_le_bytes()); varint(1, &mut p); p.extend_from_slice(&[0u8; 64]); p.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); varint(1 + TX1.len() as u64 + 1 + GENOME_BYTES, &mut p); p.push(0); p.extend_from_slice(TX1.as_bytes()); p.push(0);
    let mut s = Vec::new(); s.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); varint(1, &mut s); s.extend_from_slice(&(50 * COIN).to_le_bytes()); varint(1, &mut s); s.push(0); s.extend_from_slice(&0u64.to_le_bytes());
    let mut h = H512Stream::new(); let mut gs = sha2::Sha512::new(); h.update(&p);
    let mut f = std::fs::File::open(genome).unwrap_or_else(|e| fail(&format!("cannot open {}: {}. The node needs the genome file, see README", genome, e))); let mut buf = vec![0u8; 1 << 22];
    loop { let k = std::io::Read::read(&mut f, &mut buf).unwrap_or_else(|e| fail(&format!("reading {}: {}", genome, e))); if k == 0 { break } h.update(&buf[..k]); Digest::update(&mut gs, &buf[..k]); }
    if hex(&gs.finalize()) != GENOME_SHA512 { fail(&format!("{} is damaged or incomplete, download it again", genome)) }
    h.update(&s); h.finalize()
}
fn genesis_header(merkle: Hash, time: u64, nonce: u64) -> Header { Header { version: 1, prev: [0u8; 64], merkle, time, bits_a: START_BITS, bits_b: 0, nonce, extra: [0u8; 64] } }
const EXT_START: u64 = 3000;
const REL_FROM: u64 = 10_000;
const EXT_PIN: (u64, &str) = (2800, "d0edda8f6039be1c695a9d9dfdfb1176da744c8a5b9becb0287e4b60d2a4877470edf68a40c3a831a75a6bc3cb1f4aa0e0c6881d12ce5016a19bc7219b753dc3");
const EXT_VALUES: &str = include_str!("mainnet.state");
fn mainnet_ext() -> Option<chain::Ext> {
    let state = ext_state(EXT_VALUES, "ribo");
    let (ch, hh) = EXT_PIN; let Some(hash) = unhex(hh).and_then(|x| x.try_into().ok()) else { fail("code 300") };
    Some(chain::Ext { start: EXT_START, rel_from: REL_FROM, state, pin: Some((ch, hash)) })
}
fn mainnet_params(genome: &str) -> Params {
    eprintln!("[ribocoin] checking the genome file, about a minute on a slow machine");
    let txid = genesis_txid(genome); let genesis = genesis_header(txid, GENESIS_TIME, GENESIS_NONCE);
    if hex(&genesis.hash()) != GENESIS_HASH || !chain::pow_ok(&genesis) { fail("block 0 does not match this program") }
    eprintln!("[ribocoin] genesis ok {} time {}", hex(&genesis.hash()), genesis.time);
    let ext = mainnet_ext();
    Params { magic: MAGIC, hrp: "ribo".into(), genesis, genesis_txid: txid, genesis_txs: vec![], launch_time: START_TIME, ext }
}
fn make_genesis(genome: &str, time: u64) {
    let txid = genesis_txid(genome); let next = std::sync::atomic::AtomicU64::new(0); let found = Mutex::new(None::<Header>);
    std::thread::scope(|s| for _ in 0..4 { s.spawn(|| while found.lock().unwrap().is_none() { let h = genesis_header(txid, time, next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)); if chain::pow_ok(&h) { found.lock().unwrap().get_or_insert(h); } }); });
    let h = found.into_inner().unwrap().unwrap(); println!("time {}\nnonce {}\nhash {}\nmerkle {}\nheader {}", h.time, h.nonce, hex(&h.hash()), hex(&h.merkle), hex(&h.ser()));
}
fn testnet_params(time: u64) -> Params {
    let mut ss = vec![0u8]; ss.extend_from_slice(TESTNET_TX1.as_bytes());
    let cb = Tx { version: 1, ins: vec![TxIn { prev: [0u8; 64], idx: 0xffff_ffff, script_sig: ss, seq: 0xffff_ffff }], outs: vec![TxOut { value: 50 * COIN, spk: vec![0] }], locktime: 0 };
    let txid = cb.txid();
    let genesis = Header { version: 1, prev: [0u8; 64], merkle: txid, time, bits_a: START_BITS, bits_b: 0, nonce: 0, extra: [0u8; 64] };
    Params { magic: MAGIC_TEST, hrp: "tribo".into(), genesis, genesis_txid: txid, genesis_txs: vec![cb], launch_time: 0, ext: None }
}

fn ext_state(text: &str, hrp: &str) -> rules::State {
    let (mut a, mut b, mut c, mut d) = (Vec::new(), Vec::new(), Vec::new(), None);
    for l in text.lines().map(|l| l.trim()).filter(|l| !l.is_empty()) {
        let (k, v) = l.split_once(' ').unwrap_or_else(|| fail("code 301"));
        let addr = |v: &str| address_decode(hrp, v.trim()).unwrap_or_else(|| fail("code 302"));
        let key = |v: &str| unhex(v.trim()).unwrap_or_else(|| fail("code 303"));
        match k { "a" => a.push(addr(v)), "b" => b.push(key(v)), "c" => c.push(key(v)), "d" => d = Some(addr(v)), _ => fail("code 304") }
    }
    rules::State::start(a, b, c, d.unwrap_or_else(|| fail("code 300"))).unwrap_or_else(|| fail("code 300"))
}
pub fn restart(why: &str) -> ! {
    if std::env::args().any(|a| a == "--no-restart") { use std::io::Write; let _ = writeln!(std::io::stderr(), "[ribocoin] {}", why); std::process::exit(1) }
    use std::io::Write; use std::os::unix::process::CommandExt;
    let up = STARTED.get().map_or(0, |t| t.elapsed().as_secs()); let n: u32 = if up > 3600 { 0 } else { std::env::var("RIBOCOIN_RESTARTS").ok().and_then(|x| x.parse().ok()).unwrap_or(0) };
    let wait = (5u64 << n.min(7)).min(600); let _ = writeln!(std::io::stderr(), "[ribocoin] {}; starting again in {} seconds", why, wait); std::thread::sleep(std::time::Duration::from_secs(wait));
    let e = std::process::Command::new("/proc/self/exe").args(std::env::args_os().skip(1)).env("RIBOCOIN_RESTARTS", n.saturating_add(1).to_string()).exec();
    let _ = writeln!(std::io::stderr(), "[ribocoin] cannot start again: {}", e); std::process::exit(1)
}
static STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("keygen") => { let t = match arg(&args, "--type").as_deref() { None | Some("mldsa") => T_MLDSA, Some("slhdsa") => T_SLHDSA, Some("dual") => T_DUAL, Some(x) => fail(&format!("unknown key type {}", x)) }; let hrp = if flag(&args, "--testnet") { "tribo" } else { "ribo" }; let path = arg(&args, "--out").unwrap_or("ribo.key".into()); if std::path::Path::new(&path).exists() { fail(&format!("{} is already there", path)) }
            let pass = if flag(&args, "--no-passphrase") { None } else { wallet::new_pass().unwrap_or_else(|e| fail(&format!("{} (--no-passphrase makes the key file without one)", e))) };
            let k = wallet::Key::gen(t); if let Err(e) = k.save(&path, pass.as_deref()) { fail(&format!("cannot write {}: {}", path, e)) } if let Err(e) = wallet::Key::load_with(&path, pass.as_deref().unwrap_or("")) { fail(&e) } println!("{{\"type\":{},\"address\":\"{}\",\"file\":\"{}\"}}", t, k.address(hrp), path); return }
        Some("address") => { let k = wallet::Key::load(&arg(&args, "--key").unwrap_or("ribo.key".into())).unwrap_or_else(|e| fail(&e)); println!("{}", k.address(if flag(&args, "--testnet") { "tribo" } else { "ribo" })); return }
        Some("send") => {
            let hrp = if flag(&args, "--testnet") { "tribo" } else { "ribo" }; let k = wallet::Key::load(&arg(&args, "--key").unwrap_or("ribo.key".into())).unwrap_or_else(|e| fail(&e));
            let addr = arg(&args, "--to").unwrap_or_else(|| fail("--to ADDRESS is required")); let to = payable_address(hrp, &addr).unwrap_or_else(|e| fail(&e));
            let amount = arg(&args, "--amount").and_then(|a| parse_rbo(&a)).unwrap_or_else(|| fail("--amount must be an amount in RBO, for example 1.5"));
            let port = arg(&args, "--rpc").unwrap_or(if hrp == "ribo" { "8880".into() } else { "18880".into() });
            let genesis = if hrp == "ribo" { GENESIS_HASH.to_string() } else { http_get(&port, "/status").split("\"genesis\":\"").nth(1).and_then(|x| x.get(..128)).map(String::from).unwrap_or_default() };
            if hrp != "ribo" && genesis == GENESIS_HASH { fail("the node on this port is not a test node") }
            let genesis: Hash = unhex(&genesis).and_then(|b| b.try_into().ok()).unwrap_or_else(|| fail("the node did not answer"));
            let utxos = parse_utxos(&http_get(&port, &format!("/utxo/{}", k.address(hrp))));
            let status = http_get(&port, "/status");
            let net: Option<(u16, Vec<u8>)> = status.split("\"ext\":{").nth(1).and_then(|v| Some((v.split("\"rate\":").nth(1)?.split(',').next()?.trim().parse().ok()?, address_decode(hrp, v.split("\"fee_address\":\"").nth(1)?.split('"').next()?)?)));
            if net.as_ref().is_some_and(|(r, _)| *r < rules::RATE_MIN || *r > rules::RATE_MAX) { fail("the node did not answer properly, nothing was built") }
            let tx = wallet::build_tx(&k, &genesis, &utxos, &to, amount, 1, net.as_ref().map(|(r, f)| (*r, &f[..]))).unwrap_or_else(|e| fail(&e));
            let nf: u64 = net.as_ref().map_or(0, |(_, f)| tx.outs.iter().filter(|o| o.spk == *f).map(|o| o.value).sum());
            if let Some((_, f)) = &net { let memo = format!("{}.fee-address", arg(&args, "--key").unwrap_or("ribo.key".into())); let now = address_encode(hrp, f);
                match std::fs::read_to_string(&memo) { Ok(old) if old.trim() == now => {}, Ok(old) => { if !flag(&args, "--new-fee-address") { fail(&format!("fee address changed: was {} now {}. Nothing sent. (--new-fee-address)", old.trim(), now)) } }, Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}, Err(e) => fail(&format!("cannot read {}: {}", memo, e)) } }
            let spent: u64 = tx.ins.iter().map(|i| utxos.iter().find(|u| u.0 == i.prev && u.1 == i.idx).unwrap().2).sum(); let fee = spent - tx.outs.iter().map(|o| o.value).sum::<u64>();
            if net.is_none() { eprintln!("payment: {:.8} RBO to {} (fee {:.8} RBO)", amount as f64 / COIN as f64, addr, fee as f64 / COIN as f64); }
            else { eprintln!("payment:      {:.8} RBO to {}", amount as f64 / COIN as f64, addr); eprintln!("miner fee:    {:.8} RBO", fee as f64 / COIN as f64); }
            if let Some((rate, f)) = &net { eprintln!("network fee:  {:.8} RBO ({}.{:02}%), paid to {}", nf as f64 / COIN as f64, rate / 100, rate % 100, address_encode(hrp, f)); }
            if !flag(&args, "--yes") { eprintln!("Nothing sent yet. Run the same command again with --yes to send."); return }
            let r = http_post(&port, "/tx", &hex(&tx.ser())); println!("{}", r); if !r.starts_with("{\"txid\"") { std::process::exit(1) }
            if let Some((_, f)) = &net { let memo = format!("{}.fee-address", arg(&args, "--key").unwrap_or("ribo.key".into())); if let Err(e) = std::fs::write(&memo, address_encode(hrp, f)) { eprintln!("warning: could not remember the fee address in {}: {}", memo, e) } } return }
        Some("reward") => { for h in [0u64, 1, 350_400, 700_800, 1_401_600, 2_803_200, 5_606_400, 7_008_000, 14_016_000] { println!("h {:>9} reward {:>12} sat", h, reward(h)); } return }
        Some("make-genesis") => { make_genesis(&arg(&args, "--genome").unwrap_or("genome.bin".into()), arg(&args, "--time").and_then(|t| t.parse().ok()).unwrap_or_else(|| fail("--time UNIX_SECONDS is required"))); return }
        Some("release-keys") => { let (n, top) = release_news(&args); println!("release {}\nr1 {}\nr3 {}\nnewest {}", news::REL, news::ssh_line(&n.keys.k1), news::ssh_line(&n.keys.k3), top); return }
        Some("check-release") => {
            let f = |i: usize| args.get(i).and_then(|p| std::fs::read(p).ok()).unwrap_or_else(|| fail("u0")); let sig = String::from_utf8(f(3)).ok().and_then(|s| unhex(s.trim())).unwrap_or_else(|| fail("u1"));
            match release_news(&args).0.list_ok(&f(2), &sig) { Ok(n) => println!("ok {}", n), Err(e) => fail(e) } return }
        Some("run") => {}
        _ => { eprintln!("usage: ribocoin run [--testnet] [--datadir D] [--genome genome.bin] [--peer host:port]... [--no-seeds] [--max-peers N] [--mine --payto ADDR] [--threads N] [--bind IP] [--port P] [--rpcport P] [--verify-chain] [--no-restart]\n       ribocoin keygen [--type mldsa|slhdsa|dual] [--no-passphrase] [--out file] [--testnet]\n       ribocoin address --key file\n       ribocoin send --key f --to addr --amount RBO [--yes]\n       ribocoin reward"); return }
    }
    let known: Vec<(&str, bool)> = vec![("--testnet", false), ("--testnet-time", true), ("--datadir", true), ("--genome", true), ("--peer", true), ("--no-seeds", false), ("--max-peers", true), ("--mine", false), ("--payto", true), ("--threads", true), ("--bind", true), ("--port", true), ("--rpcport", true), ("--verify-chain", false), ("--no-restart", false)];
    let mut i = 2; while i < args.len() { match known.iter().find(|(n, _)| *n == args[i]) { Some((_, v)) => i += if *v { 2 } else { 1 }, None => fail(&format!("unknown option {}", args[i])) } }
    let _ = STARTED.set(std::time::Instant::now()); std::panic::set_hook(Box::new(|i| { use std::io::Write; let _ = writeln!(std::io::stderr(), "{}", i); restart("internal error") }));
    let testnet = flag(&args, "--testnet");
    let datadir = arg(&args, "--datadir").unwrap_or(if testnet { ".ribocoin-testnet".into() } else { ".ribocoin".into() });
    let params = if testnet { testnet_params(arg(&args, "--testnet-time").and_then(|t| t.parse().ok()).unwrap_or(1_798_000_000)) } else { mainnet_params(&arg(&args, "--genome").unwrap_or("genome.bin".into())) };
    let magic = params.magic; let hrp = params.hrp.clone();
    let port: u16 = arg(&args, "--port").and_then(|p| p.parse().ok()).unwrap_or(if testnet { 18881 } else { 8881 });
    let rpcport: u16 = arg(&args, "--rpcport").and_then(|p| p.parse().ok()).unwrap_or(if testnet { 18880 } else { 8880 });
    let mine = flag(&args, "--mine"); let payto = arg(&args, "--payto");
    let spk = if mine { payable_address(&hrp, payto.as_deref().unwrap_or_else(|| fail("--payto ADDRESS is required with --mine"))).unwrap_or_else(|e| fail(&format!("--payto: {}", e))) } else { Vec::new() };
    let opts = chain::OpenOpts { verify: flag(&args, "--verify-chain") };
    let chain = match Chain::open(&datadir, params, opts) { Ok(c) => Arc::new(Mutex::new(c)), Err(e) => { eprintln!("[ribocoin] cannot open chain: {}", e); std::process::exit(1) } };
    let net = p2p::Net::new(chain.clone(), magic, arg(&args, "--max-peers").and_then(|n| n.parse().ok()).unwrap_or(64));
    net.listen(&arg(&args, "--bind").unwrap_or("127.0.0.1".into()), port); net.pinger();
    for (i, a) in args.iter().enumerate() { if a == "--peer" { if let Some(p) = args.get(i + 1) { net.connect_loop(p.clone(), false); } } }
    if !testnet && !flag(&args, "--no-seeds") { for s in SEEDS { net.connect_loop(s.to_string(), true); } }
    net.dialer();
    let stats = Arc::new(miner::MinerStats { hashes: Default::default(), blocks: Default::default(), started: std::time::Instant::now() });
    rpc::serve(rpcport, chain.clone(), net.clone(), stats.clone(), mine, payto.clone());
    if mine {
        let threads: usize = arg(&args, "--threads").and_then(|t| t.parse().ok()).unwrap_or(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2));
        let threads = match miner::available_kib() {
            Some(free) => { let fit = miner::threads_that_fit(threads, free); if fit < threads { eprintln!("[miner] WARNING: {} MiB RAM free, each thread needs 256 MiB: using {} threads instead of {}", free / 1024, fit, threads); } fit }
            None => threads,
        };
        let (c2, n2) = (chain.clone(), net.clone());
        let on_block: Arc<dyn Fn(Block) + Send + Sync> = Arc::new(move |b: Block| { let hash = b.header.hash(); let r = chain::submit(&c2, b); match r { Ok(true) => { eprintln!("[miner] BLOCK FOUND {}", hex(&hash)); n2.broadcast_now(p2p::C_INV, &hash) } Ok(false) => eprintln!("[miner] found side block"), Err(e) => { eprintln!("[miner] own block rejected: {}", e) } } });
        miner::run(chain.clone(), spk, threads, stats.clone(), on_block);
        eprintln!("[miner] Argon2id mining on {} threads -> {}", threads, payto.unwrap());
    }
    loop { std::thread::sleep(std::time::Duration::from_secs(60)); if let Some(n) = net.news_code() { eprintln!("[ribocoin] code {}: run update.sh, then restart the miner", n); } let c = chain.lock().unwrap(); let t = c.tip(); let el = stats.started.elapsed().as_secs_f64().max(1.0); eprintln!("[ribocoin] h={} tip {} peers {} mempool {} pow {:.1} H/s found {}", t.height, &hex(&t.hash)[..16], net.peer_count(), c.mempool.len(), stats.hashes.load(std::sync::atomic::Ordering::Relaxed) as f64 / el, stats.blocks.load(std::sync::atomic::Ordering::Relaxed)); }
}

fn own_uid() -> u32 { std::fs::read_to_string("/proc/self/status").ok().and_then(|s| s.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok())).unwrap_or(u32::MAX) }
fn own_port(t: &str, port: u16, uid: u32) -> bool {
    let l: Vec<Option<u32>> = t.lines().skip(1).filter_map(|l| { let w: Vec<&str> = l.split_whitespace().collect(); (w.len() > 7 && w[3] == "0A" && [format!("0100007F:{:04X}", port), format!("00000000:{:04X}", port)].iter().any(|a| a == w[1])).then(|| w[7].parse().ok()) }).collect();
    !l.is_empty() && l.iter().all(|u| *u == Some(0) || *u == Some(uid))
}
fn release_news(args: &[String]) -> (news::News, u64) {
    let mut n = news::News::new(unhex(GENESIS_HASH).unwrap().try_into().unwrap()); if flag(args, "--built-in") { return (n, 0) }
    let port = arg(args, "--rpc").unwrap_or("8880".into()); if !own_port(&std::fs::read_to_string("/proc/net/tcp").unwrap_or_default(), port.parse().unwrap_or(0), own_uid()) { fail("u9") }
    let t = { use std::io::{Read, Write}; let d = Some(std::time::Duration::from_secs(10)); let mut r = String::new(); let _ = std::net::TcpStream::connect(format!("127.0.0.1:{}", port)).and_then(|mut s| { s.set_read_timeout(d)?; s.set_write_timeout(d)?; s.write_all(b"GET /release HTTP/1.0\r\n\r\n")?; s.take(4096).read_to_string(&mut r) }); r.split("\r\n\r\n").nth(1).unwrap_or("").to_string() };
    let v = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)).map(|s| s.trim().to_string()); if v("net ").as_deref() != Some(GENESIS_HASH) { fail("u8") }
    if v("ready ").as_deref() != Some("yes") { fail("u7") } let k = v("keys ").and_then(|s| unhex(&s)).filter(|b| news::Keys::read(b).is_some()).unwrap_or_else(|| fail("u8")); n.set_keys(Some(&k)); (n, v("newest ").and_then(|s| s.parse().ok()).unwrap_or(0))
}
fn http_get(port: &str, path: &str) -> String { use std::io::{Read, Write}; let mut s = std::net::TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap_or_else(|e| fail(&format!("no node answering on port {}: {}", port, e))); s.write_all(format!("GET {} HTTP/1.0\r\n\r\n", path).as_bytes()).unwrap(); let mut r = String::new(); s.read_to_string(&mut r).unwrap_or_else(|e| fail(&format!("node did not answer: {}", e))); r.split("\r\n\r\n").nth(1).unwrap_or("").to_string() }
fn http_post(port: &str, path: &str, body: &str) -> String { use std::io::{Read, Write}; let mut s = std::net::TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap_or_else(|e| fail(&format!("no node answering on port {}: {}", port, e))); s.write_all(format!("POST {} HTTP/1.0\r\nContent-Length: {}\r\n\r\n{}", path, body.len(), body).as_bytes()).unwrap(); let mut r = String::new(); s.read_to_string(&mut r).unwrap_or_else(|e| fail(&format!("node did not answer: {}", e))); r.split("\r\n\r\n").nth(1).unwrap_or("").to_string() }
fn parse_utxos(j: &str) -> Vec<(Hash, u32, u64)> { let mut v = Vec::new(); for part in j.split("{\"txid\":\"").skip(1) { if part.len() < 128 { continue } let txid = &part[..128]; let rest = &part[128..]; let idx: u32 = rest.split("\"idx\":").nth(1).and_then(|x| x.split(',').next()).and_then(|x| x.trim().parse().ok()).unwrap_or(0); let val: u64 = rest.split("\"value\":").nth(1).and_then(|x| x.split('}').next()).and_then(|x| x.trim().parse().ok()).unwrap_or(0); if let Some(h) = unhex(txid) { if let Ok(a) = h.try_into() { v.push((a, idx, val)); } } } v }
