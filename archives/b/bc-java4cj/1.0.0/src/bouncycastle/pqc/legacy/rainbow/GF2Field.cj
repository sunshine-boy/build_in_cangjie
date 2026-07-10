// GF2Field.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.rainbow.GF2Field
// 模块: bouncycastle::pqc::legacy::rainbow

use bouncycastle::util::Pack

class provides {

    static public func gf4Mul2(a: Int16): Int16 {
    let r: Int64 = a << 1
    r ^= (a >>> 1) * 7
    return (r & MASK).toInt16()
    }

    static public func gf4Mul3(a: Int16): Int16 {
    let msk: Int64 = (a - 2) >>> 1
    let r: Int64 = (msk & (a * 3)) | ((~msk) & (a - 1))
    return (r & MASK).toInt16()
    }

    static public func gf4Mul(a: Int16, b: Int16): Int16 {
    let r: Int64 = a * (b & 1)
    r ^= (gf4Mul2(a) * (b >>> 1))
    return (r & MASK).toInt16()
    }

    static public func gf4Squ(a: Int16): Int16 {
    let r: Int64 = a ^ (a >>> 1)
    return (r & MASK).toInt16()
    }

    static public func gf16Mul(a: Int16, b: Int16): Int16 {
    let a0: Int16 = ((a & 3) & MASK).toInt16()
    let a1: Int16 = ((a >>> 2) & MASK).toInt16()
    let b0: Int16 = ((b & 3) & MASK).toInt16()
    let b1: Int16 = ((b >>> 2) & MASK).toInt16()
    let a0b0: Int16 = gf4Mul(a0, b0)
    let a1b1: Int16 = gf4Mul(a1, b1)
    let a0b1_a1b0: Int16 = (gf4Mul((short)(a0 ^ a1), (short)(b0 ^ b1)) ^ a0b0).toInt16()
    let a1b1_x2: Int16 = gf4Mul2(a1b1)
    return (((a0b1_a1b0 << 2) ^ a0b0 ^ a1b1_x2) & MASK).toInt16()
    }

    static public func gf16Squ(a: Int16): Int16 {
    let a0: Int16 = ((a & 3) & MASK).toInt16()
    let a1: Int16 = ((a >>> 2) & MASK).toInt16()
    a1 = gf4Squ(a1)
    let a1squ_x2: Int16 = gf4Mul2(a1)
    return (((a1 << 2) ^ a1squ_x2 ^ gf4Squ(a0)) & MASK).toInt16()
    }

    static public func gf16Mul8(a: Int16): Int16 {
    let a0: Int16 = ((a & 3) & MASK).toInt16()
    let a1: Int16 = ((a >>> 2) & MASK).toInt16()
    let r: Int64 = gf4Mul2((short)(a0 ^ a1)) << 2
    r |= gf4Mul3(a1)
    return (r & MASK).toInt16()
    }

    static public func gf256Mul(a: Int16, b: Int16): Int16 {
    let a0: Int16 = ((a & 15) & MASK).toInt16()
    let a1: Int16 = ((a >>> 4) & MASK).toInt16()
    let b0: Int16 = ((b & 15) & MASK).toInt16()
    let b1: Int16 = ((b >>> 4) & MASK).toInt16()
    let a0b0: Int16 = gf16Mul(a0, b0)
    let a1b1: Int16 = gf16Mul(a1, b1)
    let a0b1_a1b0: Int16 = (gf16Mul((short)(a0 ^ a1), (short)(b0 ^ b1)) ^ a0b0).toInt16()
    let a1b1_x2: Int16 = gf16Mul8(a1b1)
    return (((a0b1_a1b0 << 4) ^ a0b0 ^ a1b1_x2) & MASK).toInt16()
    }

    static public func gf256Squ(a: Int16): Int16 {
    let a0: Int16 = ((a & 15) & MASK).toInt16()
    let a1: Int16 = ((a >>> 4) & MASK).toInt16()
    a1 = gf16Squ(a1)
    let a1squ_x8: Int16 = gf16Mul8(a1)
    return (((a1 << 4) ^ a1squ_x8 ^ gf16Squ(a0)) & MASK).toInt16()
    }

    static public func gf256Inv(a: Int16): Int16 {
    // 128+64+32+16+8+4+2 = 254
    +2 = 254        short a2 = gf256Squ(a)
    let a4: Int16 = gf256Squ(a2)
    let a8: Int16 = gf256Squ(a4)
    let a4_2: Int16 = gf256Mul(a4, a2)
    let a8_4_2: Int16 = gf256Mul(a4_2, a8)
    let a64_: Int16 = gf256Squ(a8_4_2)
    a64_ = gf256Squ(a64_)
    a64_ = gf256Squ(a64_)
    let a64_2: Int16 = gf256Mul(a64_, a8_4_2)
    let a128_: Int16 = gf256Squ(a64_2)
    return gf256Mul(a2, a128_)
    }

    static public func addElem(a: Int16, b: Int16): Int16 {
    return (a ^ b).toInt16()
    }

    static public func addElem_64(a: Int64, b: Int64): Int64 {
    return a ^ b
    }

    static public func invElem(a: Int16): Int16 {
    //        return gf256Inv(a);
    return (gfInvTable[a] & 0xff).toInt16()
    }

    static public func invElem_64(a: Int64): Int64 {
    return gf256Inv_64(a)
    }

    static public func multElem(a: Int16, b: Int16): Int16 {
    //        return gf256Mul(a, b);
    return (gfMulTable[a][b] & 0xff).toInt16()
    }

    static public func multElem_64(a: Int64, b: Int64): Int64 {
    return gf256Mul_64(a, b)
    }

    static public func gf4Mul2_64(p: Int64): Int64 {
    let p0: Int64 = p & 0x5555555555555555L
    let p1: Int64 = p & 0xAAAAAAAAAAAAAAAAL
    return p1 ^ (p0 << 1) ^ (p1 >>> 1)
    }

    static public func gf4Mul3_64(p: Int64): Int64 {
    //        long p0 = p & 0x5555555555555555L;
    //        long p1 = p & 0xAAAAAAAAAAAAAAAAL;
    //        return p0 ^ (p0 << 1) ^ (p1 >>> 1);
    //
    }

    static public func gf4Mul_64(p: Int64, q: Int64): Int64 {
    let r1: Int64 = (((p << 1) & q) ^ ((q << 1) & p)) & 0xAAAAAAAAAAAAAAAAL
    let r02: Int64 = p & q
    return r02 ^ r1 ^ ((r02 & 0xAAAAAAAAAAAAAAAAL) >>> 1)
    }

    static public func gf4Squ_64(p: Int64): Int64 {
    let p1: Int64 = p & 0xAAAAAAAAAAAAAAAAL
    return p ^ (p1 >>> 1)
    }

    static public func gf16Mul_64(p: Int64, q: Int64): Int64 {
    let t: Int64 = gf4Mul_64(p, q)
    let a0b0: Int64 = t & 0x3333333333333333L
    let a1b1: Int64 = t & 0xCCCCCCCCCCCCCCCCL
    let pk: Int64 = (((p << 2) ^ p) & 0xCCCCCCCCCCCCCCCCL) ^ (a1b1 >>> 2)
    let qk: Int64 = (((q << 2) ^ q) & 0xCCCCCCCCCCCCCCCCL) ^ 0x2222222222222222L
    let v: Int64 = gf4Mul_64(pk, qk)
    return v ^ (a0b0 << 2) ^ a0b0
    }

    static public func gf16Squ_64(p: Int64): Int64 {
    let t: Int64 = gf4Squ_64(p)
    let u: Int64 = gf4Mul2_64(t & 0xCCCCCCCCCCCCCCCCL)
    return t ^ (u >>> 2)
    }

    static public func gf16Mul8_64(p: Int64): Int64 {
    let p0: Int64 = p & 0x3333333333333333L
    let p1: Int64 = p & 0xCCCCCCCCCCCCCCCCL
    let pk: Int64 = (p0 << 2) ^ p1 ^ (p1 >>> 2)
    let t: Int64 = gf4Mul2_64(pk)
    return t ^ (p1 >>> 2)
    }

    static public func gf256Mul_64(p: Int64, q: Int64): Int64 {
    let t: Int64 = gf16Mul_64(p, q)
    let a0b0: Int64 = t & 0x0F0F0F0F0F0F0F0FL
    let a1b1: Int64 = t & 0xF0F0F0F0F0F0F0F0L
    let pk: Int64 = (((p << 4) ^ p) & 0xF0F0F0F0F0F0F0F0L) ^ (a1b1 >>> 4)
    let qk: Int64 = (((q << 4) ^ q) & 0xF0F0F0F0F0F0F0F0L) ^ 0x0808080808080808L
    let v: Int64 = gf16Mul_64(pk, qk)
    return v ^ (a0b0 << 4) ^ a0b0
    }

    static public func gf256Squ_64(p: Int64): Int64 {
    let t: Int64 = gf16Squ_64(p)
    let a1Sq: Int64 = t & 0xF0F0F0F0F0F0F0F0L
    let a1squ_x8: Int64 = gf16Mul8_64(a1Sq)
    return t ^ (a1squ_x8 >>> 4)
    }

    static public func gf256Inv_64(p: Int64): Int64 {
    let p2: Int64 = gf256Squ_64(p)
    let p4: Int64 = gf256Squ_64(p2)
    let p8: Int64 = gf256Squ_64(p4)
    let p4_2: Int64 = gf256Mul_64(p4, p2)
    let p8_4_2: Int64 = gf256Mul_64(p4_2, p8)
    let p64_: Int64 = gf256Squ_64(p8_4_2)
    p64_ = gf256Squ_64(p64_)
    p64_ = gf256Squ_64(p64_)
    let p64_2: Int64 = gf256Mul_64(p64_, p8_4_2)
    let p128_: Int64 = gf256Squ_64(p64_2)
    return gf256Mul_64(p2, p128_)
    }

}