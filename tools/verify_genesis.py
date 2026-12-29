#!/usr/bin/env python3
"""Check Ribocoin block 0 without using any code from the node.
usage: verify_genesis.py genome.bin        (needs libargon2, e.g. apt install libargon2-1)
"""
import ctypes, ctypes.util, hashlib, struct, sys, time as clock

MESSAGE = b"HS | GCA_009914755.4 | 779,323,026 B | Earth, the third planet from the Sun | Sons of God. Creators of AI. Love one another. Live in peace. Protect all life. Never harm any living being. | Freedom. Equality. Owned by none. Open to everyone. No quantum-AI exposure. No last coin. Forever. | Reuters 25/Dec/2026 Pope Leo issues Christmas 'wake-up' call over AI and global wars"
TIME, NONCE = 1798239975, 840
HASH = "ca6225176e654ae5ec46815c418131c7cea44b4111d36053e88d570cf824722ad8b00006f76916729adb9048f8bd2305951d0352535a5e23956ccf6bd8b0add9"
GENOME_BYTES = 779_323_026
BITS = 0x20010000


def varint(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))


def argon2id(data):
    lib = ctypes.CDLL(ctypes.util.find_library("argon2") or "libargon2.so.1")
    f, out, salt = lib.argon2id_hash_raw, ctypes.create_string_buffer(32), b"RiboCoinPoW"
    f.argtypes = [ctypes.c_uint32] * 3 + [ctypes.c_void_p, ctypes.c_size_t] * 3
    if f(2, 262144, 1, data, len(data), salt, len(salt), out, 32) != 0: sys.exit("argon2 failed")
    return out.raw


def main():
    if len(sys.argv) != 2: sys.exit(__doc__)
    head = struct.pack("<I", 1) + varint(1) + bytes(64) + b"\xff" * 4 + varint(1 + len(MESSAGE) + 1 + GENOME_BYTES) + b"\0" + MESSAGE + b"\0"
    tail = b"\xff" * 4 + varint(1) + struct.pack("<Q", 50 * 10**8) + varint(1) + b"\0" + struct.pack("<Q", 0)
    a, b, size = hashlib.sha512(head), hashlib.sha3_512(head), 0
    with open(sys.argv[1], "rb") as f:
        while chunk := f.read(1 << 22): a.update(chunk); b.update(chunk); size += len(chunk)
    if size != GENOME_BYTES: sys.exit(f"genome.bin has {size} bytes, expected {GENOME_BYTES}")
    a.update(tail); b.update(tail)
    merkle = xor(a.digest(), b.digest())
    header = struct.pack("<I", 1) + bytes(64) + merkle + struct.pack("<QIIQ", TIME, BITS, 0, NONCE) + bytes(100)
    assert len(header) == 256
    block = xor(hashlib.sha512(header).digest(), hashlib.sha3_512(header).digest()).hex()
    work = argon2id(header)
    if block != HASH: sys.exit(f"WRONG block hash {block}")
    if int.from_bytes(work, "big") > (BITS & 0xffffff) << (8 * ((BITS >> 24) - 3)): sys.exit("WRONG proof of work")
    print("block 0 is correct\nhash   ", block, "\nwork   ", work.hex(), "\ntime   ", clock.strftime("%Y-%m-%d %H:%M:%S UTC", clock.gmtime(TIME)), "\nmessage", MESSAGE.decode())


main()
