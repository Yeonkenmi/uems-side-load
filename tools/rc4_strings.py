#!/usr/bin/env python3
# Decrypts the RC4-obfuscated strings of the fake libcurl.dll (UEMS loader).
# The 16-byte key is expanded from the embedded seed 0xB1; the keystream is
# reused from position 0 for every string.
#
#   python3 rc4_strings.py <hex>       decrypt one blob (hex), ASCII + UTF-16LE
#   echo <hex> | python3 rc4_strings.py -   read hex from stdin
import sys

def derive_key():
    k = [0xB1, 0, 0, 0] + [0] * 12
    c = 0
    for i in range(12):
        c = (k[i] + 0x5D + c * 0x83) & 0xFF   # -0x7d == 0x83 (mod 256)
        k[i + 4] = c
    return bytes(k)

def keystream(key, n):
    S = list(range(256))
    j = 0
    for i in range(256):                      # KSA
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out, i, j = bytearray(), 0, 0
    for _ in range(n):                        # PRGA
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(S[(S[i] + S[j]) & 0xFF])
    return bytes(out)

KEY = derive_key()

def decrypt(blob):
    ks = keystream(KEY, len(blob))
    p = bytes(b ^ k for b, k in zip(blob, ks))
    ascii_s = p.split(b"\x00")[0]
    wide_s = p[::2].split(b"\x00")[0] if p[1::2].strip(b"\x00") == b"" else b""
    return ascii_s, wide_s

if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else "-"
    hexs = sys.stdin.read() if arg == "-" else arg
    blob = bytes.fromhex("".join(hexs.split()))
    a, w = decrypt(blob)
    print("key    :", KEY.hex())
    print("ascii  :", a.decode("latin1"))
    if w:
        print("utf16le:", w.decode("latin1"))
