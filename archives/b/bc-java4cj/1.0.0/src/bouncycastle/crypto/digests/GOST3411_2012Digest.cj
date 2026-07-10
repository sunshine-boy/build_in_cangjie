// GOST3411_2012Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.GOST3411_2012Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use bouncycastle::util::Memoable

class for {

    public func getByteLength(): Int64 {
    return 64
    }

    public func update(in: Int8) {
    block[--bOff] = in
    if (bOff == 0)        {
            g_N(h, N, block);
            addMod512(N, 512);
            addMod512(Sigma, block) {
        ;
            bOff = 64
    }
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let lenM: Int64 = 64 - bOff
    // At this point it is certain that lenM is smaller than 64
    r than 64        for (int i = 0; i != 64 - lenM; i++)        {
            m[i] = 0;
        }
    m[63 - lenM] = 1
    if (bOff != 64)        {
            System.arraycopy(block, bOff, m, 64 - lenM, lenM) {
    }
    g_N(h, N, m)
    addMod512(N, lenM * 8)
    addMod512(Sigma, m)
    g_N(h, Zero, N)
    g_N(h, Zero, Sigma)
    reverse(h, tmp)
    Array::copyOf(tmp,  64)
    reset()
    return 64
    }

    public func reset() {
    bOff = 64
    N.fill((byte)0)
    Sigma.fill((byte)0)
    Array::copyOf(IV,  64)
    block.fill((byte)0)
    }

    public func F(V: Array<Int8>) {
    let res: Array<Int64> = Array<Int64>(8)
    var r: Int64
    r = 0
    r ^= T[0][(V[56] & 0xFF)]
    r ^= T[1][(V[48] & 0xFF)]
    r ^= T[2][(V[40] & 0xFF)]
    r ^= T[3][(V[32] & 0xFF)]
    r ^= T[4][(V[24] & 0xFF)]
    r ^= T[5][(V[16] & 0xFF)]
    r ^= T[6][(V[8] & 0xFF)]
    r ^= T[7][(V[0] & 0xFF)]
    res[0] = r
    r = 0
    r ^= T[0][(V[57] & 0xFF)]
    r ^= T[1][(V[49] & 0xFF)]
    r ^= T[2][(V[41] & 0xFF)]
    r ^= T[3][(V[33] & 0xFF)]
    r ^= T[4][(V[25] & 0xFF)]
    r ^= T[5][(V[17] & 0xFF)]
    r ^= T[6][(V[9] & 0xFF)]
    r ^= T[7][(V[1] & 0xFF)]
    res[1] = r
    r = 0
    r ^= T[0][(V[58] & 0xFF)]
    r ^= T[1][(V[50] & 0xFF)]
    r ^= T[2][(V[42] & 0xFF)]
    r ^= T[3][(V[34] & 0xFF)]
    r ^= T[4][(V[26] & 0xFF)]
    r ^= T[5][(V[18] & 0xFF)]
    r ^= T[6][(V[10] & 0xFF)]
    r ^= T[7][(V[2] & 0xFF)]
    res[2] = r
    r = 0
    r ^= T[0][(V[59] & 0xFF)]
    r ^= T[1][(V[51] & 0xFF)]
    r ^= T[2][(V[43] & 0xFF)]
    r ^= T[3][(V[35] & 0xFF)]
    r ^= T[4][(V[27] & 0xFF)]
    r ^= T[5][(V[19] & 0xFF)]
    r ^= T[6][(V[11] & 0xFF)]
    r ^= T[7][(V[3] & 0xFF)]
    res[3] = r
    r = 0
    r ^= T[0][(V[60] & 0xFF)]
    r ^= T[1][(V[52] & 0xFF)]
    r ^= T[2][(V[44] & 0xFF)]
    r ^= T[3][(V[36] & 0xFF)]
    r ^= T[4][(V[28] & 0xFF)]
    r ^= T[5][(V[20] & 0xFF)]
    r ^= T[6][(V[12] & 0xFF)]
    r ^= T[7][(V[4] & 0xFF)]
    res[4] = r
    r = 0
    r ^= T[0][(V[61] & 0xFF)]
    r ^= T[1][(V[53] & 0xFF)]
    r ^= T[2][(V[45] & 0xFF)]
    r ^= T[3][(V[37] & 0xFF)]
    r ^= T[4][(V[29] & 0xFF)]
    r ^= T[5][(V[21] & 0xFF)]
    r ^= T[6][(V[13] & 0xFF)]
    r ^= T[7][(V[5] & 0xFF)]
    res[5] = r
    r = 0
    r ^= T[0][(V[62] & 0xFF)]
    r ^= T[1][(V[54] & 0xFF)]
    r ^= T[2][(V[46] & 0xFF)]
    r ^= T[3][(V[38] & 0xFF)]
    r ^= T[4][(V[30] & 0xFF)]
    r ^= T[5][(V[22] & 0xFF)]
    r ^= T[6][(V[14] & 0xFF)]
    r ^= T[7][(V[6] & 0xFF)]
    res[6] = r
    r = 0
    r ^= T[0][(V[63] & 0xFF)]
    r ^= T[1][(V[55] & 0xFF)]
    r ^= T[2][(V[47] & 0xFF)]
    r ^= T[3][(V[39] & 0xFF)]
    r ^= T[4][(V[31] & 0xFF)]
    r ^= T[5][(V[23] & 0xFF)]
    r ^= T[6][(V[15] & 0xFF)]
    r ^= T[7][(V[7] & 0xFF)]
    res[7] = r
    r = res[0]
    V[7] = (byte)(r >> 56)
    V[6] = (byte)(r >> 48)
    V[5] = (byte)(r >> 40)
    V[4] = (byte)(r >> 32)
    V[3] = (byte)(r >> 24)
    V[2] = (byte)(r >> 16)
    V[1] = (byte)(r >> 8)
    V[0] = (byte)(r)
    r = res[1]
    V[15] = (byte)(r >> 56)
    V[14] = (byte)(r >> 48)
    V[13] = (byte)(r >> 40)
    V[12] = (byte)(r >> 32)
    V[11] = (byte)(r >> 24)
    V[10] = (byte)(r >> 16)
    V[9] = (byte)(r >> 8)
    V[8] = (byte)(r)
    r = res[2]
    V[23] = (byte)(r >> 56)
    V[22] = (byte)(r >> 48)
    V[21] = (byte)(r >> 40)
    V[20] = (byte)(r >> 32)
    V[19] = (byte)(r >> 24)
    V[18] = (byte)(r >> 16)
    V[17] = (byte)(r >> 8)
    V[16] = (byte)(r)
    r = res[3]
    V[31] = (byte)(r >> 56)
    V[30] = (byte)(r >> 48)
    V[29] = (byte)(r >> 40)
    V[28] = (byte)(r >> 32)
    V[27] = (byte)(r >> 24)
    V[26] = (byte)(r >> 16)
    V[25] = (byte)(r >> 8)
    V[24] = (byte)(r)
    r = res[4]
    V[39] = (byte)(r >> 56)
    V[38] = (byte)(r >> 48)
    V[37] = (byte)(r >> 40)
    V[36] = (byte)(r >> 32)
    V[35] = (byte)(r >> 24)
    V[34] = (byte)(r >> 16)
    V[33] = (byte)(r >> 8)
    V[32] = (byte)(r)
    r = res[5]
    V[47] = (byte)(r >> 56)
    V[46] = (byte)(r >> 48)
    V[45] = (byte)(r >> 40)
    V[44] = (byte)(r >> 32)
    V[43] = (byte)(r >> 24)
    V[42] = (byte)(r >> 16)
    V[41] = (byte)(r >> 8)
    V[40] = (byte)(r)
    r = res[6]
    V[55] = (byte)(r >> 56)
    V[54] = (byte)(r >> 48)
    V[53] = (byte)(r >> 40)
    V[52] = (byte)(r >> 32)
    V[51] = (byte)(r >> 24)
    V[50] = (byte)(r >> 16)
    V[49] = (byte)(r >> 8)
    V[48] = (byte)(r)
    r = res[7]
    V[63] = (byte)(r >> 56)
    V[62] = (byte)(r >> 48)
    V[61] = (byte)(r >> 40)
    V[60] = (byte)(r >> 32)
    V[59] = (byte)(r >> 24)
    V[58] = (byte)(r >> 16)
    V[57] = (byte)(r >> 8)
    V[56] = (byte)(r)
    }

    static public func xor512(A: Array<Int8>, B: Array<Int8>) {
    Bytes.xorTo(64, B, A)
    }

    public func E(K: Array<Int8>, m: Array<Int8>) {
    Array::copyOf(K,  64)
    xor512(K, m)
    F(K)
    for (i in 0..11) {
        xor512(Ki, C[i])
        F(Ki)
        xor512(K, Ki)
        F(K)
    }
    xor512(Ki, C[11])
    F(Ki)
    xor512(K, Ki)
    }

    public func g_N(h: Array<Int8>, N: Array<Int8>, m: Array<Int8>) {
    Array::copyOf(h,  64)
    xor512(h, N)
    F(h)
    E(h, m)
    xor512(h, tmp)
    xor512(h, m)
    }

    public func addMod512(A: Array<Int8>, num: Int64) {
    var c: Int64
    c = (A[63] & 0xFF) + (num & 0xFF)
    A[63] = (byte)c
    c = (A[62] & 0xFF) + ((num >> 8) & 0xFF) + (c >> 8)
    A[62] = (byte)c
    var i = 61
    while ((i >= 0) && (c > 0)) {
        c = (A[i] & 0xFF) + (c >> 8)
        A[i] = (byte)c
        --i
    }
    }

    public func reverse(src: Array<Int8>, dst: Array<Int8>) {
    final int len = src.size
    for (i in 0..len) {
        dst[len - 1 - i] = src[i]
    }
    }

}