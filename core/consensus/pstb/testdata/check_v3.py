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
    # The d6 witness is [sig, body, d7]. The key P is inside the body.
    assert len(vin[n][3]) == 3, "three witness items"
    s, body, control = vin[n][3]
    assert control == b"\xd7" and s == f["S"] and body == f["BODY"]
    assert len(body) == 80, "body is C || P"
    p = body[32:]
    assert p == f["P"], "P"
    # Each legacy scriptSig: <DER||0x81> <pubkey>.
    for i in vin[:n]:
        sc = i[1]
        assert sc[sc[0]] == 0x81
    values, scripts = [50 * B] * 2, [f["PK0"], f["PK1"]]
    root = leaf(0xd2, bytes.fromhex("0001040101") + tag("DogePQ/SegWitKey/v1", b"\x04" + v(p)))
    assert root == f["R"], "R"
    # Exactly one output. It pays the migration key's own root.
    assert len(vout) == 1 and vout[0][0] > 0 and vout[0][1] == b"\x52\x20" + root, "output"
    # T0 is the sweep without its last input. X is its txid.
    t0 = stripped(version, vin[:n], vout, lock)
    assert t0 == f["T0"] and double(t0) == f["X"], "X"
    # One record hash. It holds the exact legacy signatures through X.
    c = tag("DogePQ/PSTB/v3/Record", f["G"] + f["X"])
    assert c == f["C"], "C"
    # The body is C || P. R is derived from P, never stored.
    assert body == c + p, "body"
    # ALL|ANYONECANPAY preimage: one input with its script, the one output.
    for i in range(n):
        prev, _, seq, _ = vin[i]
        pre = (pack("<I", version) + cs(1) + prev + v(scripts[i]) + pack("<I", seq) +
               cs(1) + pack("<q", vout[0][0]) + v(vout[0][1]) + pack("<I", lock) + pack("<I", 0x81))
        assert double(pre) == f["H%d" % i], "legacy digest %d" % i
        assert len(pre) == 123, "budget bound"
    r = leaf(0xd6, body)
    assert r == f["ROOT"], "ROOT"
    y = double(stripped(version, vin, vout, lock))
    assert y == f["Y"], "Y"
    anchor = pack("<q", B) + v(b"\x52\x20" + r)
    coins = b"".join(pack("<q", values[i]) + v(scripts[i]) for i in range(n)) + anchor
    # The last coin already holds 52 20 root, so root is not repeated.
    d = tag("DogePQ/PSTB/v3/Release", f["G"] + y + cs(n + 1) + coins)
    assert d == f["D"], "D"
    print("PSTB v3 vector OK", d.hex())


if __name__ == "__main__":
    main()
