// GF2x.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hqc.GF2x
// 模块: bouncycastle::pqc::crypto::hqc

use bouncycastle::math::raw::Nat
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class GF2x {

    static public func baseMul(len: Int64, x: Array<Int64>, xOff: Int64, y: Array<Int64>, yOff: Int64, zz: Array<Int64>, zzOff: Int64) {
    let lenExt: Int64 = len * 2
    zz.fill(zzOff, zzOff + lenExt, 0L)
    // Arbitrary-degree Karatsuba
    Karatsuba        long[] u = new long[16]
    for (i in 0..len) {
        implMulwAcc(u, x[xOff + i], y[yOff + i], zz, zzOff + (i << 1))
    }
    let v0: Int64 = zz[zzOff], v1 = zz[zzOff + 1]
    for (i in 0..len) {
        v0 ^= zz[zzOff + (i << 1)]
        zz[zzOff + i] = v0 ^ v1
        v1 ^= zz[zzOff + (i << 1) + 1]
    }
    Nat.xor64(len, zz, zzOff, v0 ^ v1, zz, zzOff + len)
    let last: Int64 = len - 1
    for (zPos in 0..(last * 2)) {
        let hi: Int64 = min(last, zPos)
        let lo: Int64 = zPos - hi
        while (lo < hi)            {
                implMulwAcc(u, x[xOff + lo] ^ x[xOff + hi], y[yOff + lo] ^ y[yOff + hi], zz, zzOff + zPos) {
            ++lo
            --hi
        }
    }
    }

    public func karatsuba(len: Int64, x: Array<Int64>, xOff: Int64, y: Array<Int64>, yOff: Int64, zz: Array<Int64>, zzOff: Int64, tmp: Array<Int64>, tmpOff: Int64) {
    let cutoff: Int64 = 12
    if (len < cutoff)        {
            baseMul(len, x, xOff, y, yOff, zz, zzOff) {
        ;
            return
    }
    // NB: This only works for n > 4
    //        assert len > 4;
    for n > 4        int m = len >> 1
    let n1: Int64 = len - m
    let nx2: Int64 = len << 1
    let mx2: Int64 = m << 1
    let n1x2: Int64 = n1 << 1
    let z2Offset: Int64 = tmpOff + nx2
    let zMidOffset: Int64 = z2Offset + nx2
    let taOffset: Int64 = zMidOffset + nx2
    let tbOffset: Int64 = taOffset + len
    let childBufferOffset: Int64 = tmpOff + (len << 3)
    karatsuba(m, x, xOff, y, yOff, tmp, tmpOff, tmp, childBufferOffset)
    karatsuba(n1, x, xOff + m, y, yOff + m, tmp, z2Offset, tmp, childBufferOffset)
    for (i in 0..n1) {
        let loa: Int64 = (if((i < m)) { x[xOff + i] } else { 0 })
        let lob: Int64 = (if((i < m)) { y[yOff + i] } else { 0 })
        tmp[taOffset + i] = loa ^ x[xOff + m + i]
        tmp[tbOffset + i] = lob ^ y[yOff + m + i]
    }
    karatsuba(n1, tmp, taOffset, tmp, tbOffset, tmp, zMidOffset, tmp, childBufferOffset)
    Array::copyOf(tmp,  mx2)
    Array::copyOf(tmp,  n1x2)
    for (i in 0..2 * n1) {
        let z0i: Int64 = (if((i < mx2)) { tmp[tmpOff + i] } else { 0 })
        let z2i: Int64 = (if((i < n1x2)) { tmp[z2Offset + i] } else { 0 })
        zz[zzOff + m + i] ^= tmp[zMidOffset + i] ^ z0i ^ z2i
    }
    }

    public func reduce(tt: Array<Int64>, z: Array<Int64>) {
    let partialBits: Int64 = bits & 63
    let excessBits: Int64 = 64 - partialBits
    let partialMask: Int64 = -1L >>> excessBits
    //        long c =
    =        Nat.shiftUpBits64(size, tt, size, excessBits, tt[size - 1], z, 0)
    //        assert c == 0L;
    addTo(tt, z)
    z[size - 1] &= partialMask
    }

    static public func implMulwAcc(u: Array<Int64>, x: Int64, y: Int64, z: Array<Int64>, zOff: Int64) {
    let h: Int64 = 0, m = x, n = y
    //      u[0] = 0;
    u[0] = 0
    u[1] = y
    for (i in 0..16) {
        u[i    ] = u[i >>> 1] << 1
        u[i + 1] = u[i      ] ^  y
        // Interleave "repair" steps here for performance
        r performance            m = (m & 0xFEFEFEFEFEFEFEFEL) >>> 1
        h ^= m & (n >> 63)
        n <<= 1
    }
    let j: Int64 = x.toInt64()
    long g, l = u[j & 15]                  ^ u[(j >>> 4) & 15] << 4
    let k: Int64 = 56
    while (true) {
        j  = (int)(x >>> k)
        g  = u[j & 15]               ^ u[(j >>> 4) & 15] << 4
        l ^= (g << k)
        h ^= (g >>> -k)
        if (!((k -= 8) > 0)) {
            break
        }
    }
    //        assert h >>> 63 == 0;
    z[zOff    ] ^= l
    z[zOff + 1] ^= h
    }

}