#!/usr/bin/env python3
"""Make genome.bin from the public T2T-CHM13v2.0 assembly (GCA_009914755.4), file chm13v2.0.fa.gz.
usage: pack_genome.py chm13v2.0.fa.gz genome.bin
Two bits per base (A C G T = 0 1 2 3), first base in the high bits, each chromosome padded to a whole byte.
"""
import gzip, hashlib, sys

SHA512 = "7620c83a46f4049d4a5c30559085ae9f136582e7d827ebc76f56f40aa26e5eb1fcc66bafc56c11c68fd886541877ccbc6713c634e7815425f62010f85952bd2c"
DIGITS = bytes.maketrans(b"ACGTacgt", b"01230123")
STEP = 1024  # bases per conversion, a multiple of 4


def main():
    if len(sys.argv) != 3: sys.exit(__doc__)
    digest, rest = hashlib.sha512(), b""
    with gzip.open(sys.argv[1], "rb") as src, open(sys.argv[2], "wb") as dst:
        def put(bases):
            out = b"".join(int(bases[i:i + STEP], 4).to_bytes(len(bases[i:i + STEP]) // 4, "big") for i in range(0, len(bases), STEP))
            digest.update(out); dst.write(out)
        def end_chromosome():
            if rest: put(rest + b"0" * (-len(rest) % 4))
        while lines := src.readlines(1 << 22):
            for line in lines:
                if line[:1] == b">": end_chromosome(); rest = b""
                else:
                    rest += line.strip().translate(DIGITS)
                    if len(rest) >= 1 << 16: cut = len(rest) // STEP * STEP; put(rest[:cut]); rest = rest[cut:]
        end_chromosome()
    print("genome.bin is correct" if digest.hexdigest() == SHA512 else "WRONG: this is not the expected file")


main()
