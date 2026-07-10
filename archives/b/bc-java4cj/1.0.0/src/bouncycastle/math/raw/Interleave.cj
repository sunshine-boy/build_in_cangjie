// Interleave.cj — 自动翻译
// 源: org.bouncycastle.math.raw.Interleave
// 模块: bouncycastle::math::raw

class Interleave {

    static public func expand4to8(x: Int64): Int64 {
    x &= 0xF
    x  = (x | (x << 2)) & 0x33
    x  = (x | (x << 1)) & 0x55
    return x
    }

    static public func expand8to16(x: Int64): Int64 {
    x &= 0xFF
    x  = (x | (x << 4)) & 0x0F0F
    x  = (x | (x << 2)) & 0x3333
    x  = (x | (x << 1)) & 0x5555
    return x
    }

    static public func expand16to32(x: Int64): Int64 {
    x &= 0xFFFF
    x  = (x | (x << 8)) & 0x00FF00FF
    x  = (x | (x << 4)) & 0x0F0F0F0F
    x  = (x | (x << 2)) & 0x33333333
    x  = (x | (x << 1)) & 0x55555555
    return x
    }

    static public func expand32to64(x: Int64): Int64 {
    // "shuffle" low half to even bits and high half to odd bits
    odd bits        x = Bits.bitPermuteStep(x, 0x0000FF00, 8)
    x = Bits.bitPermuteStep(x, 0x00F000F0, 4)
    x = Bits.bitPermuteStep(x, 0x0C0C0C0C, 2)
    x = Bits.bitPermuteStep(x, 0x22222222, 1)
    return ((x >>> 1) & M32) << 32 | (x & M32)
    }

    static public func expand64To128(x: Int64, z: Array<Int64>, zOff: Int64) {
    // "shuffle" low half to even bits and high half to odd bits
    odd bits        x = Bits.bitPermuteStep(x, 0x00000000FFFF0000L, 16)
    x = Bits.bitPermuteStep(x, 0x0000FF000000FF00L, 8)
    x = Bits.bitPermuteStep(x, 0x00F000F000F000F0L, 4)
    x = Bits.bitPermuteStep(x, 0x0C0C0C0C0C0C0C0CL, 2)
    x = Bits.bitPermuteStep(x, 0x2222222222222222L, 1)
    z[zOff    ] = (x      ) & M64
    z[zOff + 1] = (x >>> 1) & M64
    }

    static public func expand64To128Rev(x: Int64, z: Array<Int64>, zOff: Int64) {
    // "shuffle" low half to even bits and high half to odd bits
    odd bits        x = Bits.bitPermuteStep(x, 0x00000000FFFF0000L, 16)
    x = Bits.bitPermuteStep(x, 0x0000FF000000FF00L, 8)
    x = Bits.bitPermuteStep(x, 0x00F000F000F000F0L, 4)
    x = Bits.bitPermuteStep(x, 0x0C0C0C0C0C0C0C0CL, 2)
    x = Bits.bitPermuteStep(x, 0x2222222222222222L, 1)
    z[zOff    ] = (x     ) & M64R
    z[zOff + 1] = (x << 1) & M64R
    }

    static public func shuffle(x: Int64): Int64 {
    // "shuffle" low half to even bits and high half to odd bits
    odd bits        x = Bits.bitPermuteStep(x, 0x0000FF00, 8)
    x = Bits.bitPermuteStep(x, 0x00F000F0, 4)
    x = Bits.bitPermuteStep(x, 0x0C0C0C0C, 2)
    x = Bits.bitPermuteStep(x, 0x22222222, 1)
    return x
    }

    static public func shuffle2(x: Int64): Int64 {
    // "shuffle" (twice) low half to even bits and high half to odd bits
    odd bits        x = Bits.bitPermuteStep(x, 0x00AA00AA, 7)
    x = Bits.bitPermuteStep(x, 0x0000CCCC, 14)
    x = Bits.bitPermuteStep(x, 0x00F000F0, 4)
    x = Bits.bitPermuteStep(x, 0x0000FF00, 8)
    return x
    }

    static public func shuffle3(x: Int64): Int64 {
    // "shuffle" (thrice) low half to even bits and high half to odd bits
    odd bits        x = Bits.bitPermuteStep(x, 0x00AA00AA00AA00AAL, 7)
    x = Bits.bitPermuteStep(x, 0x0000CCCC0000CCCCL, 14)
    x = Bits.bitPermuteStep(x, 0x00000000F0F0F0F0L, 28)
    return x
    }

    static public func unshuffle(x: Int64): Int64 {
    // "unshuffle" even bits to low half and odd bits to high half
    igh half        x = Bits.bitPermuteStep(x, 0x22222222, 1)
    x = Bits.bitPermuteStep(x, 0x0C0C0C0C, 2)
    x = Bits.bitPermuteStep(x, 0x00F000F0, 4)
    x = Bits.bitPermuteStep(x, 0x0000FF00, 8)
    return x
    }

    static public func unshuffle2(x: Int64): Int64 {
    // "unshuffle" (twice) even bits to low half and odd bits to high half
    igh half        x = Bits.bitPermuteStep(x, 0x0000FF00, 8)
    x = Bits.bitPermuteStep(x, 0x00F000F0, 4)
    x = Bits.bitPermuteStep(x, 0x0000CCCC, 14)
    x = Bits.bitPermuteStep(x, 0x00AA00AA, 7)
    return x
    }

    static public func unshuffle3(x: Int64): Int64 {
    // "unshuffle" (thrice) even bits to low half and odd bits to high half
    igh half        return shuffle3(x)
    }

}