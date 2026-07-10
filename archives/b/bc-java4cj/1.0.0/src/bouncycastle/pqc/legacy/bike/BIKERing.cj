// BIKERing.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.bike.BIKERing
// 模块: bouncycastle::pqc::legacy::bike

use bouncycastle::math::raw::Interleave
use bouncycastle::math::raw::Mod
use bouncycastle::math::raw::Nat
use bouncycastle::util::Integers
use bouncycastle::util::Pack
use std::collection

class BIKERing {

    static public func implModAdd(m: Int64, x: Int64, y: Int64): Int64 {
    let t: Int64 = x + y - m
    return t + ((t >> 31) & m)
    }

    public func implMultiplyAcc(x: Array<Int64>, y: Array<Int64>, zz: Array<Int64>) {
    // TODO Karatsuba/Toom-Cook at larger sizes
    // Arbitrary-degree Karatsuba
    er sizesKaratsuba        {
            long[] u = new long[16];

            for (int i = 0; i < size; ++i)
            {
                implMulwAcc(u, x[i], y[i], zz, i << 1);
            }
    
            long v0 = zz[0], v1 = zz[1];
            for (int i = 1; i < size; ++i)
            {
                v0 ^= zz[i << 1]; zz[i] = v0 ^ v1; v1 ^= zz[(i << 1) + 1];
            }
    
            long w = v0 ^ v1;
            for (int i = 0; i < size; ++i)
            {
                zz[size + i] = zz[i] ^ w;
            }
    
            int last = size - 1;
            for (int zPos = 1; zPos < (last * 2); ++zPos)
            {
                int hi = min(last, zPos);
                int lo = zPos - hi;
    
                while (lo < hi)
                {
                    implMulwAcc(u, x[lo] ^ x[hi], y[lo] ^ y[hi], zz, zPos);
    
                    ++lo;
                    --hi;
                }
            }
        }
    }

    public func implPermute(x: Array<Int64>, n: Int64, z: Array<Int64>) {
    let r: Int64 = bits
    let pow_1: Int64 = ((Integer)halfPowers[n]).intValue()
    let pow_2: Int64 = implModAdd(r, pow_1, pow_1)
    let pow_4: Int64 = implModAdd(r, pow_2, pow_2)
    let pow_8: Int64 = implModAdd(r, pow_4, pow_4)
    let p0: Int64 = r - pow_8
    let p1: Int64 = implModAdd(r, p0, pow_1)
    let p2: Int64 = implModAdd(r, p0, pow_2)
    let p3: Int64 = implModAdd(r, p1, pow_2)
    let p4: Int64 = implModAdd(r, p0, pow_4)
    let p5: Int64 = implModAdd(r, p1, pow_4)
    let p6: Int64 = implModAdd(r, p2, pow_4)
    let p7: Int64 = implModAdd(r, p3, pow_4)
    for (i in 0..size) {
        let z_i: Int64 = 0
        for (j in 0..64) {
            p0 = implModAdd(r, p0, pow_8)
            p1 = implModAdd(r, p1, pow_8)
            p2 = implModAdd(r, p2, pow_8)
            p3 = implModAdd(r, p3, pow_8)
            p4 = implModAdd(r, p4, pow_8)
            p5 = implModAdd(r, p5, pow_8)
            p6 = implModAdd(r, p6, pow_8)
            p7 = implModAdd(r, p7, pow_8)
            z_i |= ((x[p0 >>> 6] >>> p0) & 1L) << (j + 0)
            z_i |= ((x[p1 >>> 6] >>> p1) & 1L) << (j + 1)
            z_i |= ((x[p2 >>> 6] >>> p2) & 1L) << (j + 2)
            z_i |= ((x[p3 >>> 6] >>> p3) & 1L) << (j + 3)
            z_i |= ((x[p4 >>> 6] >>> p4) & 1L) << (j + 4)
            z_i |= ((x[p5 >>> 6] >>> p5) & 1L) << (j + 5)
            z_i |= ((x[p6 >>> 6] >>> p6) & 1L) << (j + 6)
            z_i |= ((x[p7 >>> 6] >>> p7) & 1L) << (j + 7)
        }
        z[i] = z_i
    }
    z[size - 1] &= -1L >>> -r
    }

    static public func generateHalfPower(r: Int64, r32: Int64, n: Int64): Int64 {
    let p: Int64 = 1
    let k: Int64 = n
    while (k >= 32)        {
            int y = r32 * p;
            long t = (y & 0xFFFFFFFFL) * r;
            long u = t + p;
//            assert (int)u == 0;
            p = (int)(u >>> 32) {
        k -= 32
    }
    if (k > 0)        {
            int mk = -1 >>> -k;
            int y = (r32 * p) & mk;
            long t = (y & 0xFFFFFFFFL) * r;
            long u = t + p;
//            assert ((int)u & mk) == 0;
            p = (int)(u >>> k) {
    }
    return p
    }

    static public func generateHalfPowersInv(halfPowers: Integer>, r: Int64) {
    let rSub2: Int64 = r - 2
    let bits: Int64 = Integers.bitLength(rSub2)
    let r32: Int64 = Mod.inverse32(-r)
    for (i in 0..bits) {
        let m: Int64 = 1 << (i - 1)
        if (m >= PERMUTATION_CUTOFF && !halfPowers.containsKey(m))            {
                halfPowers.put(m, generateHalfPower(r, r32, m)) {
        }
        if ((rSub2 & (1 << i)) != 0)            {
                int n = rSub2 & ((1 << i) - 1);
                if (n >= PERMUTATION_CUTOFF && !halfPowers.containsKey(n))
                {
                    halfPowers.put(n, generateHalfPower(r, r32, n)) {
            ;
                }
        }
    }
    }

    static public func implMulwAcc(u: Array<Int64>, x: Int64, y: Int64, z: Array<Int64>, zOff: Int64) {
    let h: Int64 = 0, m = x, n = y
    //      u[0] = 0;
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

    public func implSquare(x: Array<Int64>, zz: Array<Int64>) {
    Interleave.expand64To128(x, 0, size, zz, 0)
    }

}