# Ribocoin (RBO)

**Built on the human genome. Named for the ribosome that reads it.**  
**The code of life in block 0, open to every personal computer that can mine it.**

**Ribo** is short for **ribosome**. Say it "RYE-bo".

The name joins *ribo*, from RNA, with the Greek *soma*, "body".

A ribosome is the small machine inside every living cell that reads the genetic code and builds life from it. Every living thing has them, and they are the same in all of us.

A proof-of-work coin, open to anyone with an ordinary computer. Block 0, the *Genomium* block, carries a complete human genome.

- **CPU mining. No graphics card needed.** Argon2id, 256 MiB per hash, 2 passes. Chosen to shrink the advantage of graphics cards and special mining chips. The installer picks the number of threads that fits your computer.
- **No premine, no founder share.** The 50 RBO in block 0 can never be spent.
- **Network fee.** Each payment carries a network fee of 0.1% of the amount sent. It can be adjusted, but never above 1%. The exact amount is shown before you send.
- **No last coin.** The reward starts at 50 RBO, halves smoothly every four years, and never falls below 1 RBO per block.
- One block every 90 seconds; difficulty adjusts every block.

## Security

- **Signed, final blocks.** The Ribocoin developers sign the blocks to secure the network. A signed block is final: no amount of mining power can replace it. If signing stops, new blocks pause until it resumes.
- **Your key file can have a passphrase.** The installer asks for one, typed twice. You can leave it empty.
- **Post-quantum signatures from block 0.** ML-DSA-87 (FIPS 204), SLH-DSA-SHA2-256s (FIPS 205), or both together.
- **Two hash families in every fingerprint.** SHA-512 and SHA3-512 combined, 512 bits, for every block, payment and address.
- **Addresses with a checksum.** A mistyped address is refused before anything is sent.
- **Signed releases.** Every release is signed. The installer and the program refuse anything that is not.
- **Validated downloads.** The installer checks the signatures and the SHA-256 of every Ribocoin file before installing it.

## Please read this first

This is new, experimental software. Do not put in anything you cannot afford to lose. RBO has no price and nobody promises it ever will.

Payments are public: anyone can see every address and amount. Other nodes you connect to can see your IP address. If your node accepts connections, its address is also passed on to others.

## Start

You need Linux, about 3 GB of free disk, and 256 MiB of free memory per mining thread plus 512 MiB.

```
curl -fsSLO https://raw.githubusercontent.com/ribocoin/ribocoin/main/install.sh && bash install.sh
```

The installer validates the Ribocoin download first. **Red "NOT VALIDATED"** means: do not install it. Get the installer only from this page. It then builds the program, gets `genome.bin`, makes a wallet and asks whether to start mining. The program goes into `~/ribocoin`. All options: `bash install.sh --help`.

**The key file `~/ribocoin/ribo.key` is your money: back it up and never share it.** If you forget its passphrase, the coins are lost. Nobody can recover it.

Start mining later with `~/ribocoin/start.sh`. To update, leave the miner running and run `~/ribocoin/update.sh` in a second window. Then stop the miner and start it again.

Wait until the log shows `peers` above 0 and the height has caught up. New coins can be spent after 100 more blocks, about two and a half hours.

Run these in `~/ribocoin`. Sending and checking a balance need the miner running in another window.

| Do this | Command |
|---|---|
| Show your address | `./ribocoin address --key ribo.key` |
| Check status | `curl http://127.0.0.1:8880/status` |
| Check a balance | `curl http://127.0.0.1:8880/balance/ribo1...` (divide by 100,000,000) |
| Preview a payment | `./ribocoin send --key ribo.key --to ribo1... --amount 1.5` |
| Send it | the same command with `--yes` |
| Run without mining | `./ribocoin run --genome genome.bin` |
| Accept connections from others | add `--bind 0.0.0.0` to the last line of `start.sh` and open TCP port 8881 |

`genome.bin` (779,323,026 bytes) can also be made from the public T2T-CHM13v2.0 assembly: `python3 source/tools/pack_genome.py chm13v2.0.fa.gz genome.bin`.

## Check it yourself

- `python3 source/tools/verify_genesis.py genome.bin` checks block 0 with separate code (needs libargon2).
- `cargo test --release --locked --manifest-path source/node/Cargo.toml` compares both signature schemes with independent implementations.

## Block 0 says

> HS | GCA_009914755.4 | 779,323,026 B | Earth, the third planet from the Sun | Sons of God. Creators of AI. Love one another. Live in peace. Protect all life. Never harm any living being. | Freedom. Equality. Owned by none. Open to everyone. No quantum-AI exposure. No last coin. Forever. | Reuters 25/Dec/2026 Pope Leo issues Christmas 'wake-up' call over AI and global wars

## Licence

MIT, see [LICENSE](LICENSE). Bundled third-party code: [node/vendor](node/vendor/README.md). The genome is public data from the Telomere-to-Telomere consortium.
