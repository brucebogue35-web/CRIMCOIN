"""The four proof-of-work algorithms CRIM COIN accepts, one for each family of ASIC miner.

    0  Scrypt        Antminer L series, Mini Doge and other Litecoin/Dogecoin ASICs
    1  kHeavyHash    IceRiver KS0, KS0 Pro, KS0 Ultra, KS1, KS2, KS3, KS5, KS7 (the Kaspa algorithm)
    2  Blake3        IceRiver AL0, AL2 Lite, AL3 (the Alephium algorithm)
    3  SHA512/256d   IceRiver RX0 (the Radiant algorithm)

Pure standard-library Python: nothing to install. Each function is checked against the official
test data of the coin it comes from (see tests/test_crimcoin.py).
"""

import hashlib
import struct

M64 = (1 << 64) - 1


# ============================================================================ Keccak (for kHeavyHash)
_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
       0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
       0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]


def _rol(v, n):
    return ((v << n) | (v >> (64 - n))) & M64 if n else v


def keccak_f1600(a):
    """The Keccak-f[1600] permutation on 25 lanes (a[x + 5*y])."""
    for rc in _RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(a[x + 5 * y], _ROT[x + 5 * y])
        a = [b[i] ^ ((~b[(i % 5 + 1) % 5 + 5 * (i // 5)]) & b[(i % 5 + 2) % 5 + 5 * (i // 5)])
             for i in range(25)]
        a[0] ^= rc
    return a


# The starting states of cSHAKE256("ProofOfWorkHash") and cSHAKE256("HeavyHash") with the padding
# already applied, exactly as in Kaspa's reference code (rusty-kaspa, crypto/hashes/pow_hashers.rs).
_POW_STATE = [
    1242148031264380989, 3008272977830772284, 2188519011337848018, 1992179434288343456, 8876506674959887717,
    5399642050693751366, 1745875063082670864, 8605242046444978844, 17936695144567157056, 3343109343542796272,
    1123092876221303306, 4963925045340115282, 17037383077651887893, 16629644495023626889, 12833675776649114147,
    3784524041015224902, 1082795874807940378, 13952716920571277634, 13411128033953605860, 15060696040649351053,
    9928834659948351306, 5237849264682708699, 12825353012139217522, 6706187291358897596, 196324915476054915]
_HEAVY_STATE = [
    4239941492252378377, 8746723911537738262, 8796936657246353646, 1272090201925444760, 16654558671554924250,
    8270816933120786537, 13907396207649043898, 6782861118970774626, 9239690602118867528, 11582319943599406348,
    17596056728278508070, 15212962468105129023, 7812475424661425213, 3370482334374859748, 5690099369266491460,
    8596393687355028144, 570094237299545110, 9119540418498120711, 16901969272480492857, 13372017233735502424,
    14372891883993151831, 5171152063242093102, 10573107899694386186, 6096431547456407061, 1592359455985097269]


def _words(b32):
    return struct.unpack("<4Q", b32)


def pow_hash(pre_pow_hash: bytes, timestamp: int, nonce: int) -> bytes:
    """cSHAKE256("ProofOfWorkHash", pre_pow_hash | timestamp | 32 zero bytes | nonce)."""
    s = list(_POW_STATE)
    for i, w in enumerate(_words(pre_pow_hash)):
        s[i] ^= w
    s[4] ^= timestamp & M64
    s[9] ^= nonce & M64
    return struct.pack("<4Q", *keccak_f1600(s)[:4])


def heavy_hash_final(b32: bytes) -> bytes:
    s = list(_HEAVY_STATE)
    for i, w in enumerate(_words(b32)):
        s[i] ^= w
    return struct.pack("<4Q", *keccak_f1600(s)[:4])


class XoShiRo256PlusPlus:
    def __init__(self, b32):
        self.s = list(_words(b32))

    def u64(self):
        s0, s1, s2, s3 = self.s
        res = (s0 + _rol((s0 + s3) & M64, 23)) & M64
        t = (s1 << 17) & M64
        s2 ^= s0
        s3 ^= s1
        s1 ^= s2
        s0 ^= s3
        s2 ^= t
        s3 = _rol(s3, 45)
        self.s = [s0, s1, s2, s3]
        return res


def _rank(m):
    """Matrix rank, computed exactly like Kaspa's reference (floating point, same order, same EPS)."""
    eps = 1e-9
    f = [[float(v) for v in row] for row in m]
    rank = 0
    selected = [False] * 64
    for i in range(64):
        j = 0
        while j < 64:
            if not selected[j] and abs(f[j][i]) > eps:
                break
            j += 1
        if j != 64:
            rank += 1
            selected[j] = True
            fj = f[j]
            piv = fj[i]
            for p in range(i + 1, 64):
                fj[p] /= piv
            for k in range(64):
                fk = f[k]
                if k != j and abs(fk[i]) > eps:
                    c = fk[i]
                    for p in range(i + 1, 64):
                        fk[p] -= fj[p] * c
    return rank


def generate_matrix(pre_pow_hash: bytes):
    g = XoShiRo256PlusPlus(pre_pow_hash)
    while True:
        m = []
        for _ in range(64):
            row = []
            for _ in range(4):
                v = g.u64()
                row.extend((v >> (4 * s)) & 0x0F for s in range(16))
            m.append(row)
        if _rank(m) == 64:
            return m


def matrix_heavy_hash(m, h: bytes) -> bytes:
    vec = []
    for b in h:
        vec.append(b >> 4)
        vec.append(b & 0x0F)
    out = bytearray(32)
    for i in range(32):
        r1, r2 = m[2 * i], m[2 * i + 1]
        s1 = sum(a * b for a, b in zip(r1, vec))
        s2 = sum(a * b for a, b in zip(r2, vec))
        out[i] = ((((s1 >> 10) & 0x0F) << 4) | ((s2 >> 10) & 0x0F)) ^ h[i]
    return heavy_hash_final(bytes(out))


_MATRIX_CACHE = {}


def kheavyhash_value(pre_pow_hash: bytes, timestamp: int, nonce: int) -> int:
    """kHeavyHash proof-of-work value as Kaspa compares it with the target (little-endian)."""
    m = _MATRIX_CACHE.get(pre_pow_hash)
    if m is None:
        if len(_MATRIX_CACHE) > 64:
            _MATRIX_CACHE.clear()
        m = _MATRIX_CACHE[pre_pow_hash] = generate_matrix(pre_pow_hash)
    return int.from_bytes(matrix_heavy_hash(m, pow_hash(pre_pow_hash, timestamp, nonce)), "little")


# ============================================================================ BLAKE3 (for Alephium miners)
_B3_IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
_B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
_CHUNK_START, _CHUNK_END, _PARENT, _ROOT = 1, 2, 4, 8
M32 = 0xFFFFFFFF


def _g(s, a, b, c, d, x, y):
    s[a] = (s[a] + s[b] + x) & M32
    v = s[d] ^ s[a]
    s[d] = ((v >> 16) | (v << 16)) & M32
    s[c] = (s[c] + s[d]) & M32
    v = s[b] ^ s[c]
    s[b] = ((v >> 12) | (v << 20)) & M32
    s[a] = (s[a] + s[b] + y) & M32
    v = s[d] ^ s[a]
    s[d] = ((v >> 8) | (v << 24)) & M32
    s[c] = (s[c] + s[d]) & M32
    v = s[b] ^ s[c]
    s[b] = ((v >> 7) | (v << 25)) & M32


def _compress(cv, block_words, counter, block_len, flags):
    s = list(cv) + _B3_IV[:4] + [counter & M32, (counter >> 32) & M32, block_len, flags]
    m = list(block_words)
    for r in range(7):
        _g(s, 0, 4, 8, 12, m[0], m[1])
        _g(s, 1, 5, 9, 13, m[2], m[3])
        _g(s, 2, 6, 10, 14, m[4], m[5])
        _g(s, 3, 7, 11, 15, m[6], m[7])
        _g(s, 0, 5, 10, 15, m[8], m[9])
        _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7, 8, 13, m[12], m[13])
        _g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _B3_PERM]
    return [s[i] ^ s[i + 8] for i in range(8)] + [s[i + 8] ^ cv[i] for i in range(8)]


def _chunk_output(chunk, counter):
    """Returns (cv, last block words, block length, flags) for one chunk of up to 1024 bytes."""
    cv = list(_B3_IV)
    blocks = [chunk[i:i + 64] for i in range(0, len(chunk), 64)] or [b""]
    for n, blk in enumerate(blocks):
        flags = (_CHUNK_START if n == 0 else 0) | (_CHUNK_END if n == len(blocks) - 1 else 0)
        words = struct.unpack("<16I", blk.ljust(64, b"\0"))
        if n == len(blocks) - 1:
            return cv, words, counter, len(blk), flags
        cv = _compress(cv, words, counter, 64, flags)[:8]


def blake3(data: bytes) -> bytes:
    """BLAKE3 hash, 32-byte output."""
    chunks = [data[i:i + 1024] for i in range(0, len(data), 1024)] or [b""]
    outputs = [_chunk_output(c, n) for n, c in enumerate(chunks)]
    if len(outputs) == 1:
        cv, words, counter, blen, flags = outputs[0]
        return struct.pack("<8I", *_compress(cv, words, counter, blen, flags | _ROOT)[:8])
    cvs = [_compress(cv, w, c, bl, f)[:8] for cv, w, c, bl, f in outputs]
    # merge like the reference stack: left subtrees are the largest power of two
    def merge(nodes):
        if len(nodes) == 1:
            return nodes[0], None
        k = 1
        while k * 2 < len(nodes):
            k *= 2
        left, _ = merge(nodes[:k])
        right, _ = merge(nodes[k:])
        return _compress(_B3_IV, left + right, 0, 64, _PARENT)[:8], (left, right)
    k = 1
    while k * 2 < len(cvs):
        k *= 2
    left, _ = merge(cvs[:k])
    right, _ = merge(cvs[k:])
    return struct.pack("<8I", *_compress(_B3_IV, left + right, 0, 64, _PARENT | _ROOT)[:8])


def blake3_value(nonce24: bytes, header: bytes) -> int:
    """Alephium proof of work: BLAKE3(BLAKE3(nonce | header)) compared big-endian."""
    return int.from_bytes(blake3(blake3(nonce24 + header)), "big")


# ============================================================================ SHA-512/256 (for Radiant miners)
try:
    hashlib.new("sha512_256", b"")

    def sha512_256(b: bytes) -> bytes:
        return hashlib.new("sha512_256", b).digest()
except ValueError:                                      # very old OpenSSL: pure-Python fallback
    _K512 = [int(x, 16) for x in (
        "428a2f98d728ae22 7137449123ef65cd b5c0fbcfec4d3b2f e9b5dba58189dbbc 3956c25bf348b538 59f111f1b605d019 "
        "923f82a4af194f9b ab1c5ed5da6d8118 d807aa98a3030242 12835b0145706fbe 243185be4ee4b28c 550c7dc3d5ffb4e2 "
        "72be5d74f27b896f 80deb1fe3b1696b1 9bdc06a725c71235 c19bf174cf692694 e49b69c19ef14ad2 efbe4786384f25e3 "
        "0fc19dc68b8cd5b5 240ca1cc77ac9c65 2de92c6f592b0275 4a7484aa6ea6e483 5cb0a9dcbd41fbd4 76f988da831153b5 "
        "983e5152ee66dfab a831c66d2db43210 b00327c898fb213f bf597fc7beef0ee4 c6e00bf33da88fc2 d5a79147930aa725 "
        "06ca6351e003826f 142929670a0e6e70 27b70a8546d22ffc 2e1b21385c26c926 4d2c6dfc5ac42aed 53380d139d95b3df "
        "650a73548baf63de 766a0abb3c77b2a8 81c2c92e47edaee6 92722c851482353b a2bfe8a14cf10364 a81a664bbc423001 "
        "c24b8b70d0f89791 c76c51a30654be30 d192e819d6ef5218 d69906245565a910 f40e35855771202a 106aa07032bbd1b8 "
        "19a4c116b8d2d0c8 1e376c085141ab53 2748774cdf8eeb99 34b0bcb5e19b48a8 391c0cb3c5c95a63 4ed8aa4ae3418acb "
        "5b9cca4f7763e373 682e6ff3d6b2b8a3 748f82ee5defb2fc 78a5636f43172f60 84c87814a1f0ab72 8cc702081a6439ec "
        "90befffa23631e28 a4506cebde82bde9 bef9a3f7b2c67915 c67178f2e372532b ca273eceea26619c d186b8c721c0c207 "
        "eada7dd6cde0eb1e f57d4f7fee6ed178 06f067aa72176fba 0a637dc5a2c898a6 113f9804bef90dae 1b710b35131c471b "
        "28db77f523047d84 32caab7b40c72493 3c9ebe0a15c9bebc 431d67c49c100d4c 4cc5d4becb3e42b6 597f299cfc657e2a "
        "5fcb6fab3ad6faec 6c44198c4a475817").split()]
    _H512_256 = [0x22312194FC2BF72C, 0x9F555FA3C84C64C2, 0x2393B86B6F53B151, 0x963877195940EABD,
                 0x96283EE2A88EFFE3, 0xBE5E1E2553863992, 0x2B0199FC2C85B8AA, 0x0EB72DDC81C52CA2]

    def _r(v, n):
        return ((v >> n) | (v << (64 - n))) & M64

    def sha512_256(b: bytes) -> bytes:
        h = list(_H512_256)
        ml = len(b) * 8
        b += b"\x80" + b"\0" * ((111 - len(b)) % 128) + ml.to_bytes(16, "big")
        for off in range(0, len(b), 128):
            w = list(struct.unpack(">16Q", b[off:off + 128]))
            for i in range(16, 80):
                s0 = _r(w[i - 15], 1) ^ _r(w[i - 15], 8) ^ (w[i - 15] >> 7)
                s1 = _r(w[i - 2], 19) ^ _r(w[i - 2], 61) ^ (w[i - 2] >> 6)
                w.append((w[i - 16] + s0 + w[i - 7] + s1) & M64)
            a, bb, c, d, e, f, g, hh = h
            for i in range(80):
                t1 = (hh + (_r(e, 14) ^ _r(e, 18) ^ _r(e, 41)) + ((e & f) ^ (~e & g)) + _K512[i] + w[i]) & M64
                t2 = ((_r(a, 28) ^ _r(a, 34) ^ _r(a, 39)) + ((a & bb) ^ (a & c) ^ (bb & c))) & M64
                hh, g, f, e, d, c, bb, a = g, f, e, (d + t1) & M64, c, bb, a, (t1 + t2) & M64
            h = [(x + y) & M64 for x, y in zip(h, [a, bb, c, d, e, f, g, hh])]
        return struct.pack(">8Q", *h)[:32]


def sha512_256d_value(header80: bytes) -> int:
    """Radiant proof of work: double SHA-512/256 of the 80-byte header, compared little-endian."""
    return int.from_bytes(sha512_256(sha512_256(header80)), "little")


# ============================================================================ Scrypt (Litecoin)
def scrypt_value(header80: bytes) -> int:
    return int.from_bytes(hashlib.scrypt(header80, salt=header80, n=1024, r=1, p=1, dklen=32), "little")
