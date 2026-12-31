"""Rebuild the PSTB v3 vector hashes in dip3.txt with the standard library only.
Run: python3 -B check_v3.py   (from this directory)
This is an independent check of the Go code. It does not verify ECDSA or SHRINCS.
"""
import hashlib
import pathlib
from struct import pack, unpack_from

N, B, ACTIVATION = 1440, 100_000_000, 50


def sha(b):
    return hashlib.sha256(b).digest()


def double(b):
    return sha(sha(b))


def tag(name, data):
    return sha(sha(name.encode()) * 2 + data)


def cs(x):
    return bytes([x]) if x < 253 else b"\xfd" + pack("<H", x)


def v(b):
    return cs(len(b)) + b


def leaf(version, body):
    return tag("TapLeaf", bytes([version]) + v(body))


def read_cs(b, o):
    x = b[o]
    if x < 253:
        return x, o + 1
    return unpack_from("<H", b, o + 1)[0], o + 3


def parse(raw):
    o = 4
    assert raw[4:6] == b"\x00\x01", "witness tx expected"
    o = 6
    n, o = read_cs(raw, o)
    vin = []
    for _ in range(n):
        prev = raw[o:o+36]; o += 36
        ln, o = read_cs(raw, o)
        script = raw[o:o+ln]; o += ln
        seq = unpack_from("<I", raw, o)[0]; o += 4
        vin.append([prev, script, seq, []])
    n, o = read_cs(raw, o)
    vout = []
    for _ in range(n):
        val = unpack_from("<q", raw, o)[0]; o += 8
        ln, o = read_cs(raw, o)
        vout.append((val, raw[o:o+ln])); o += ln
    for i in vin:
        k, o = read_cs(raw, o)
        for _ in range(k):
            ln, o = read_cs(raw, o)
            i[3].append(raw[o:o+ln]); o += ln
    lock = unpack_from("<I", raw, o)[0]
    assert o + 4 == len(raw)
    return unpack_from("<I", raw, 0)[0], vin, vout, lock


def stripped(version, vin, vout, lock):
    return (pack("<I", version) + cs(len(vin)) +
            b"".join(p + v(s) + pack("<I", q) for p, s, q, _ in vin) +
            cs(len(vout)) + b"".join(pack("<q", a) + v(s) for a, s in vout) + pack("<I", lock))


def main():
    f = {}
    for line in (pathlib.Path(__file__).parent / "dip3.txt").read_text().split():
        k, h = line.split("=")
        f[k] = bytes.fromhex(h)
    version, vin, vout, lock = parse(f["TX"])
    n = len(vin) - 1
    assert version == 2 and lock == ACTIVATION - 1
    assert all(i[2] == 0xfffffffe for i in vin[:n]) and vin[n][2] == N
    p, s, body, control = vin[n][3]
    assert control == b"\xd7" and p == f["P"] and s == f["S"]
    # Each legacy scriptSig: <DER||0x02> <pubkey>.
    keys = []
    for i in vin[:n]:
        sc = i[1]
        assert sc[sc[0]] == 0x02
        keys.append(sc[sc[0]+2:])
    births, values, scripts = [3, 4], [50 * B] * 2, [f["PK0"], f["PK1"]]
    root = leaf(0xd2, bytes.fromhex("0001040101") + tag("DogePQ/SegWitKey/v1", b"\x04" + v(p)))
    rows = b"".join(vin[i][0] + pack("<I", births[i]) + pack("<q", values[i]) + v(scripts[i]) + v(keys[i])
                    for i in range(n))
    # One plan hash. The funding value and the delay are not inside it.
    m = tag("DogePQ/PSTB/v3/Plan", f["G"] + root + cs(n) + rows)
    assert m == f["M"], "M"
    # No output carries M. Payments start at vout 0 and hold no data.
    assert vout and all(not s.startswith(b"\x6a") for _, s in vout), "payments"
    # The body holds the network delay, M itself and R, the policy B root
    # of the witness key. It is always 72 bytes.
    assert body == b"PSTB" + pack("<I", N) + m + root and len(body) == 72, "body"
    # SIGHASH_NONE preimage: all outpoints, own script and sequence, other
    # sequences zero, no outputs. It covers the commitment outpoint.
    for i in range(n):
        ins = b"".join(p + (v(scripts[i]) + pack("<I", q) if j == i else b"\x00" + pack("<I", 0))
                       for j, (p, _, q, _) in enumerate(vin))
        pre = pack("<I", version) + cs(n + 1) + ins + cs(0) + pack("<I", lock) + pack("<I", 2)
        assert double(pre) == f["H%d" % i], "legacy digest %d" % i
        assert len(pre) == 4 + 1 + 41 * (n + 1) + 25 + 1 + 4 + 4, "budget bound"
    r = leaf(0xd6, body)
    assert r == f["ROOT"], "ROOT"
    y = double(stripped(version, vin, vout, lock))
    assert y == f["Y"], "Y"
    anchor = pack("<q", B) + v(b"\x52\x20" + r)
    coins = b"".join(pack("<q", values[i]) + v(scripts[i]) for i in range(n)) + anchor
    d = tag("DogePQ/PSTB/v3/Release", f["G"] + y + cs(n + 1) + coins + r)
    assert d == f["D"], "D"
    print("PSTB v3 vector OK", d.hex())


if __name__ == "__main__":
    main()
