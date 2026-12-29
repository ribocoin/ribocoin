#!/usr/bin/env bash
# Ribocoin installer: gets the tools, builds the node, downloads the genome,
# makes a wallet and (if you say yes) starts mining.
#
#   bash install.sh             ask before mining starts
#   bash install.sh --start     start mining without asking
#   bash install.sh --no-start  set everything up, do not mine
#
# Optional settings:  RIBOCOIN_DIR (default ~/ribocoin)   THREADS (default: picked for this computer)
set -euo pipefail
unset CDPATH

SITES="https://github.com/ribocoin/ribocoin"
GENOME_URLS="https://github.com/ribocoin/ribocoin/releases/download/v1/genome.bin"
GENOME_SHA256=ed1702b2a9bfcd45460c4a0db79289d2e6cda5653999780b8c1bf52273be1159
GENOME_BYTES=779323026
RUSTUP=https://static.rust-lang.org/rustup/archive/1.29.4
RUSTV=1.101.0
RUSTUP_X86=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
RUSTUP_ARM=62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125
MIN=2
R1="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKZCUGS3FxlTf9BrWh6pA0v+vXPTkjOrH1joqLFHq1x1"
R3="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEGZgiA/yk/WkeHliMMIh6xDfhbd58aQAUYkiGH/tANi"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if [ -f "$HERE/.release" ]; then DIR=${RIBOCOIN_DIR:-$HERE}; else DIR=${RIBOCOIN_DIR:-$HOME/ribocoin}; fi
case "$DIR" in /*) ;; *) DIR=$PWD/$DIR ;; esac
START=ask; FRESH=; NOPASS=
for a in "$@"; do
  case "$a" in
    --start) START=yes ;;
    --no-start) START=no ;;
    --fresh) FRESH=yes ;;
    --no-passphrase) NOPASS=--no-passphrase ;;
    -h|--help) printf '%s\n' "Ribocoin installer: tools, build, genome, wallet, start script." "  --start     start mining without asking" "  --no-start  set everything up, do not mine" "  --no-passphrase  make the key file without a passphrase" "  --fresh     install as on a new computer, for a node that can no longer run; keeps your key" "              (in another folder than ~/ribocoin: set RIBOCOIN_DIR to it)" "Settings: RIBOCOIN_DIR (default ~/ribocoin), THREADS (default: picked for this computer)"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

say() { printf '\n==> %s\n' "$*"; }
die() { printf '\nSTOPPED: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
if [ -t 1 ]; then G=$(printf '\033[1;97;42m'); D=$(printf '\033[1;97;41m'); Z=$(printf '\033[0m'); else G=""; D=""; Z=""; fi
box() { local c=$1 l; shift; printf '\n'; for l in "" "$@" ""; do printf '%s   %-58s   %s\n' "$c" "$l" "$Z"; done; printf '\n'; }
genuine() { box "$G" "VERIFIED - GENUINE RIBOCOIN" "Version 1.$1. The Ribocoin signatures are valid."; }
forged() {
  box "$D" "NOT VALIDATED - DO NOT INSTALL - POSSIBLY FORGED" "Nothing from this download was installed. (code $1)" "" "Official Ribocoin is only at:" "  https://github.com/ribocoin/ribocoin" >&2
  exit 1
}

[ "$(uname -s)" = Linux ] || die "this installer is for Linux."
if [ "$(id -u)" = 0 ]; then say "Running as root: everything goes into $DIR and the miner will run as root."; fi
if [ -z "$NOPASS" ] && [ ! -f "$DIR/ribo.key" ] && ! grep -q "ribo1[0-9a-z]" "$DIR/start.sh" 2>/dev/null && ! (: </dev/tty) 2>/dev/null; then die "there is no terminal to type a passphrase in. Run this in a terminal, or add --no-passphrase."; fi
as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else have sudo || die "run this as root, or install sudo."; sudo "$@"; fi; }

# ---- 1. tools ---------------------------------------------------------------
need=""
have cc || have gcc || need="$need cc"
have make || need="$need make"
have git || need="$need git"
have curl || need="$need curl"
have ssh-keygen || need="$need ssh-keygen"
if [ -n "$need" ]; then
  say "Installing missing tools:$need"
  if have apt-get; then
    as_root apt-get update -qq
    as_root apt-get install -y build-essential git curl ca-certificates openssh-client
  elif have dnf && ! [ -e /run/ostree-booted ]; then
    as_root dnf install -y gcc make git openssh-clients $(have curl || echo curl)
  elif have pacman; then
    as_root pacman -S --needed --noconfirm base-devel git curl openssh
  elif have zypper; then
    as_root zypper install -y gcc make git curl openssh-clients
  else
    die "please install a C compiler, make, git, curl and ssh-keygen with your system's package tool, then run this again."
  fi
fi

# ---- 2. source --------------------------------------------------------------
second() {
  local r; r=$(timeout 60 "$1" check-release "$DIR/$NEW/RELEASE" "$DIR/$NEW/RELEASE.sig2" $3 2>&1 </dev/null || true)
  [ "$r" = "ok $2" ] && return 0
  case "$r" in *u7*|*u8*|*u9*|"") return 135 ;; *) return 134 ;; esac
}
KNOWN=""; NEW=source.new; NEWEST=0
ASK="--rpc $( { grep -v "^[[:space:]]*#" "$DIR/start.sh" 2>/dev/null | grep -o -- "--rpcport [0-9]*" || true; } | head -1 | sed "s/.* //" | grep . || echo 8880)"
NODE="the update needs your own node running and caught up (code 135). Start it with $DIR/start.sh, wait until it has caught up with the network, then run this again in a second window, as the same user and without sudo. If your node can no longer run, or its height has not moved for hours: $DIR/update.sh --fresh"
if [ -z "$FRESH" ] && [ -f "$DIR/ribocoin" ] && [ -f "$DIR/.release" ]; then
  grep -qE "^[0-9]{1,9}$" "$DIR/.release" || die "$DIR/.release cannot be read (code 127)."
  ks=$(timeout 30 "$DIR/ribocoin" release-keys $ASK 2>/dev/null </dev/null || true)
  R1=$(printf '%s\n' "$ks" | sed -n 's/^r1 \(ssh-ed25519 [A-Za-z0-9+/=]*\)$/\1/p'); R3=$(printf '%s\n' "$ks" | sed -n 's/^r3 \(ssh-ed25519 [A-Za-z0-9+/=]*\)$/\1/p')
  { [ -n "$R1" ] && [ -n "$R3" ]; } || die "$NODE"
  KNOWN=yes; NEWEST=$(printf '%s\n' "$ks" | sed -n 's/^newest \([0-9]*\)$/\1/p')
fi
old=$(ssh-keygen -Y verify 2>&1 || true)
case "$old" in *"unknown option"*|*"illegal option"*|*"invalid option"*) die "ssh-keygen on this computer is too old (OpenSSH 8.1 or newer is needed). Update your system, then run this again." ;; esac
check() {
  [ -z "$(find . ! -type f ! -type d ! -path './.git/*' | head -1)" ] || return 132
  [ -f RELEASE ] && [ -f RELEASE.sig1 ] && [ -f RELEASE.sig2 ] && [ -f RELEASE.sig3 ] || return 122
  [ "$(wc -c < RELEASE)" -le 4000000 ] && [ "$(wc -c < RELEASE.sig1)" -le 4000 ] && [ "$(wc -c < RELEASE.sig3)" -le 4000 ] && [ "$(wc -c < RELEASE.sig2)" -le 200000 ] || return 123
  sg=$(mktemp) || return 136; printf 'r1 %s\nr3 %s\n' "$R1" "$R3" > "$sg" || { rm -f "$sg"; return 136; }
  ssh-keygen -Y verify -q -f "$sg" -I r1 -n ribocoin-release -s RELEASE.sig1 < RELEASE >/dev/null 2>&1 || { rm -f "$sg"; return 124; }
  ssh-keygen -Y verify -q -f "$sg" -I r3 -n ribocoin-release -s RELEASE.sig3 < RELEASE >/dev/null 2>&1 || { rm -f "$sg"; return 125; }
  rm -f "$sg"
  n=$(head -1 RELEASE | sed -n 's/^ribocoin-release \([0-9]\{1,9\}\)$/\1/p'); [ -n "$n" ] || return 126
  [ "$n" -ge "$MIN" ] || return 128
  if [ -f "$DIR/.release" ]; then o=$(cat "$DIR/.release"); case "$o" in ''|*[!0-9]*) o=0 ;; esac; [ "$n" -ge "$o" ] || return 128; fi
  [ "$(tail -n +2 RELEASE | grep -cvE '^[0-9a-f]{64}  \./[^ ]')" = 0 ] || return 129
  [ "$(tail -n +2 RELEASE | grep -cE '(^|/)\.\.(/|$)')" = 0 ] || return 129
  tail -n +2 RELEASE | sha256sum -c --quiet --strict - >/dev/null 2>&1 || return 130
  a=$(tail -n +2 RELEASE | cut -c67- | LC_ALL=C sort); b=$(find . -type f ! -path './.git/*' ! -path ./RELEASE ! -path './RELEASE.sig[123]' | LC_ALL=C sort)
  [ "$a" = "$b" ] || return 131
  [ -z "$KNOWN" ] || second "$DIR/ribocoin" "$n" "$ASK" || return $?
}
if [ -e "$DIR" ] && [ -n "$(ls -A "$DIR" 2>/dev/null)" ] && ! [ -d "$DIR/.git" ] && ! [ -d "$DIR/source" ] && ! [ -d "$DIR/source.new" ] && ! [ -f "$DIR/ribo.key" ]; then
  die "$DIR already exists and is not a Ribocoin download. Move it away, or set RIBOCOIN_DIR to another folder."
fi
[ ! -d "$DIR/ribocoin" ] || die "$DIR/ribocoin is a folder. Move it away, then run this again. Look for a key file (ribo.key) in it first."
mkdir -p "$DIR"
say "Downloading the source into $DIR"
rc=1; first=""
for u in $SITES; do
  rm -rf "$DIR/source.new"
  if ! (ulimit -f 200000; GIT_TERMINAL_PROMPT=0 timeout --foreground 900 git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=60 -c core.autocrlf=false -c core.eol=lf -c core.symlinks=true clone -q --depth 1 --single-branch "$u" "$DIR/source.new" 2>/dev/null); then echo "not reachable: $u"; continue; fi
  say "This download must be validated before anything is installed. Checking"
  rc=0; (cd "$DIR/source.new" && check) || rc=$?
  [ "$rc" != 0 ] || break
  case "$rc" in 135) rm -rf "$DIR/source.new"; die "$NODE" ;; 136) rm -rf "$DIR/source.new"; die "no temporary file can be made on this computer (disk full?)." ;; esac
  echo "not validated (code $rc): $u"; [ -n "$first" ] || first=$rc
done
if [ "$rc" != 0 ]; then rm -rf "$DIR/source.new"; rmdir "$DIR" 2>/dev/null || true; [ -z "$first" ] || forged "$first"; die "GitHub could not be reached. Try again later."; fi
n=$(head -1 "$DIR/source.new/RELEASE" | awk '{print $2}')
[ -z "$KNOWN" ] || genuine "$n"
if [ "${NEWEST:-0}" -gt "$n" ]; then echo "Version 1.$NEWEST is out, but this page only has version 1.$n yet. Run this again later."; fi
cd "$DIR"

# Rust: use what is installed if it is new enough, otherwise update or install it.
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
rust_version() { cargo --version 2>/dev/null | awk '{print $2}'; }
rust_ok() {
  local v major rest minor
  have rustc || return 1
  v=$(rust_version) || return 1
  major=${v%%.*}; rest=${v#*.}; minor=${rest%%.*}
  [ "$major" -gt 1 ] || { [ "$major" -eq 1 ] && [ "$minor" -ge 89 ]; }
}
if rust_ok; then
  say "Rust is already installed (cargo $(rust_version))"
elif have rustup; then
  say "Updating Rust (1.89 or newer is needed)"
  rustup toolchain install "$RUSTV" --profile minimal
  export RUSTUP_TOOLCHAIN=$RUSTV
else
  if have cargo; then say "The installed Rust is too old or incomplete (1.89 or newer is needed)"; else say "Rust is not installed"; fi
  say "Installing Rust (into your home folder, no sudo)"
  case "$(uname -m)" in
    x86_64) ra=x86_64-unknown-linux-gnu; rs=$RUSTUP_X86 ;;
    aarch64) ra=aarch64-unknown-linux-gnu; rs=$RUSTUP_ARM ;;
    *) die "install Rust 1.89 or newer from https://rustup.rs and run this again." ;;
  esac
  rd=$(mktemp -d); rt=$rd/rustup-init
  curl --proto '=https' --tlsv1.2 -sSf -o "$rt" "$RUSTUP/$ra/rustup-init"
  [ "$(sha256sum "$rt" | awk '{print $1}')" = "$rs" ] || { rm -f "$rt"; rmdir "$rd"; die "code 110"; }
  chmod +x "$rt"; "$rt" -y --profile minimal --default-toolchain "$RUSTV" || die "Rust could not be set up. The lines above say why. Run this again."; rm -f "$rt"; rmdir "$rd"
fi
hash -r
rust_ok || die "Rust 1.89 or newer is needed and could not be set up. Install it from https://rustup.rs and run this again."
cd "$DIR"

# ---- 3. build ---------------------------------------------------------------
say "Building the node (a few minutes the first time)"
env -u CARGO_BUILD_TARGET cargo build --release --locked --manifest-path source.new/node/Cargo.toml --target-dir source.new/node/target || die "the program could not be built. The lines above say why. Nothing was changed; run this again."
cp source.new/node/target/release/ribocoin ./ribocoin.new
[ "$(./ribocoin.new release-keys --built-in 2>/dev/null | sed -n 's/^release //p')" = "$n" ] || { rm -rf ribocoin.new source.new; forged 133; }
second ./ribocoin.new "$n" --built-in >/dev/null || { rm -rf ribocoin.new source.new; forged 134; }
[ -n "$KNOWN" ] || genuine "$n"
if [ -f .release ]; then echo "$n" > .release; fi
mv ./ribocoin.new ./ribocoin
rm -rf source; mv source.new source
cp source/install.sh update.sh.new && chmod +x update.sh.new && mv update.sh.new update.sh
if [ -d .git ] && [ -d node ] && [ ! -e old-source ]; then
  mkdir old-source
  git ls-tree --name-only HEAD | while IFS= read -r f; do case "$f" in genome.bin|ribo*|start.sh|update.sh|source*) ;; *) if [ -e "$f" ]; then mv "$f" old-source/; fi ;; esac; done
  mv .git old-source/
  say "The earlier source was moved to $DIR/old-source. Look for a key file (ribo.key) in it before you delete that folder."
fi

# ---- 4. genome --------------------------------------------------------------
sha() { sha256sum "$1" | awk '{print $1}'; }
if [ -f genome.bin ] && [ "$(sha genome.bin)" = "$GENOME_SHA256" ]; then
  say "genome.bin is already here and correct"
else
  say "Downloading genome.bin ($((GENOME_BYTES / 1000000)) MB)"
  if [ -f genome.bin ]; then mv genome.bin genome.bin.part; fi
  if [ -f genome.bin.part ] && [ "$(stat -c %s genome.bin.part)" -ge "$GENOME_BYTES" ]; then rm -f genome.bin.part; fi
  got=""; for u in $GENOME_URLS; do if curl -L --fail --retry 5 --speed-limit 1000 --speed-time 60 --max-filesize "$GENOME_BYTES" -C - -o genome.bin.part "$u"; then got=yes; break; fi; done
  [ -n "$got" ] || die "genome.bin could not be downloaded. Run this again to continue."
  say "Checking genome.bin"
  [ "$(sha genome.bin.part)" = "$GENOME_SHA256" ] || { rm -f genome.bin.part; die "the downloaded genome.bin is not the right file. It was deleted; run this again."; }
  mv genome.bin.part genome.bin
fi

# ---- 5. wallet --------------------------------------------------------------
ADDR=""; PAY=""; WARN=""
if [ -f start.sh ]; then PAY=$(grep -v '^[[:space:]]*#' start.sh | grep -o 'ribo1[0-9a-z]*' | head -1 || true); fi
if [ -f ribo.key ]; then
  say "Using the wallet that is already here (ribo.key)"
  if [ ! -f start.sh ] || head -1 ribo.key | grep -q '^ribocoin-key'; then
    ADDR=$(./ribocoin address --key ribo.key | grep -o 'ribo1[0-9a-z]*' | head -1 || true)
    [ -n "$ADDR" ] || die "could not read the address from ribo.key."
  fi
  if [ -n "$PAY" ] && [ -z "$ADDR" ]; then say "The address in start.sh was not compared with ribo.key (it has a passphrase). To see its address: ./ribocoin address --key ribo.key"; fi
  if [ -n "$PAY" ] && [ -n "$ADDR" ] && [ "$PAY" != "$ADDR" ]; then WARN="Look: start.sh mines to another address than the one of this key file:"; fi
elif [ -n "$PAY" ]; then
  WARN="Look: there is no key file here. start.sh goes on mining to the address above."
else
  say "Making a wallet (ribo.key)"
  [ -n "$NOPASS" ] || printf '%s\n' "Choose a passphrase for your key file: at least 8 characters, typed twice, not shown." "For none, press Enter twice. Then anyone who copies the file can spend your coins." "If you forget it, the coins are lost. Nobody can recover it."
  trap 'stty echo </dev/tty 2>/dev/null || true; exit 130' INT TERM
  made=$(umask 077; ./ribocoin keygen --type dual --out ribo.key $NOPASS) || die "no wallet was made. Run this again."
  trap - INT TERM
  ADDR=$(printf '%s' "$made" | grep -o 'ribo1[0-9a-z]*' | head -1 || true); [ -n "$ADDR" ] || die "could not read the address from ribo.key."
fi
[ ! -f ribo.key ] || chmod 600 ribo.key

# ---- 6. how many threads ----------------------------------------------------
if [ -z "${THREADS:-}" ]; then
  cores=$( { lscpu -p=CORE,SOCKET 2>/dev/null || true; } | { grep -v '^#' || true; } | sort -u | wc -l); [ "$cores" -ge 1 ] || cores=$(nproc)
  free_mb=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
  by_mem=$(( (free_mb - 512) / 256 ))
  THREADS=$cores; if [ "$by_mem" -lt "$THREADS" ]; then THREADS=$by_mem; fi; [ "$THREADS" -ge 1 ] || THREADS=1
fi

if [ -f start.sh ]; then
  say "Keeping your start.sh"
else
cat > start.sh <<EOF
#!/usr/bin/env bash
# Starts the Ribocoin node and mines to your wallet. Stop it with Ctrl+C.
cd "\$(dirname "\$0")"
exec ./ribocoin run --genome genome.bin --mine --payto $ADDR --threads \${THREADS:-$THREADS}
EOF
fi
T=$(grep -o 'THREADS:-[0-9]*' start.sh | head -1 | sed 's/.*-//' || true)
chmod +x start.sh
PAY=$(grep -v "^[[:space:]]*#" start.sh | grep -o "ribo1[0-9a-z]*" | head -1 || true)
if [ -f ribo.key ]; then KEYAT=$DIR/ribo.key; else KEYAT="not in this folder"; fi
echo "$n" > .release

cat <<EOF

------------------------------------------------------------------------
Ribocoin is ready in $DIR

Mining to:      ${PAY:-no address: start.sh runs without mining}
Your key file:  $KEYAT

The key file IS your money. Copy it somewhere safe now, and never show or
send it to anyone. If the file or its passphrase is lost, the coins are lost.

Start mining:   $DIR/start.sh${T:+        ($T threads; change with THREADS=4 $DIR/start.sh)}
Check status:   curl http://127.0.0.1:8880/status
Check balance:  curl http://127.0.0.1:8880/balance/${PAY:-ribo1...}   (divide by 100,000,000)

Other nodes can see this computer's internet address while it runs.
New coins can be spent after 100 more blocks, about two and a half hours.
To update: leave the miner running, run $DIR/update.sh in a second window,
then stop the miner and start it again.
------------------------------------------------------------------------
EOF

if [ -n "$WARN" ]; then printf '\n%s\n' "$WARN"; [ -z "$ADDR" ] || printf '%s\n' "  start.sh:  $PAY" "  key file:  $ADDR"; fi
if [ "$START" = ask ] && [ -n "$KNOWN" ]; then START=no; fi
if [ "$START" = ask ]; then
  if [ -t 0 ]; then read -r -p "Start mining now? [y/N] " ans; case "$ans" in y|Y|yes|YES) START=yes ;; *) START=no ;; esac; else START=no; fi
fi
if [ "$START" = yes ]; then say "Starting. Stop with Ctrl+C."; exec ./start.sh; fi
