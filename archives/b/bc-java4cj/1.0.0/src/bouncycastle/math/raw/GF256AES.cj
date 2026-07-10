// GF256AES.cj — 自动翻译
// 源: org.bouncycastle.math.raw.GF256AES
// 模块: bouncycastle::math::raw

class GF256AES {

    static public func mul(a: Int64, b: Int64): Int64 {
    b &= 0xff
    let d: Int64 = (b << 4) & -(a & 0x10)              ^ (b << 5) & -(a & 0x20)              ^ (b << 6) & -(a & 0x40)              ^ (b << 7) & -(a & 0x80)
    let c: Int64 = (b << 0) & -(a & 0x01)              ^ (b << 1) & -(a & 0x02)              ^ (b << 2) & -(a & 0x04)              ^ (b << 3) & -(a & 0x08)
    // reduce x^8..x^15 -> x^0..x^11
    x^0..x^11        int u = d >>> 8
    u ^= u << 1
    u ^= u << 3
    c ^= u
    // reduce x^8..x^11 -> x^0..x^7
    x^0..x^7        int v = c >>> 8
    c = (c ^ d) & 0xff
    v ^= v << 1
    v ^= v << 3
    c ^= v
    return c
    }

    static public func sqr(a: Int64): Int64 {
    let c: Int64 = Interleave.expand4to8(a)
    let hi: Int64 = 0x1b00 & -(a & 0x10)               ^ 0x6c00 & -(a & 0x20)               ^ 0xab00 & -(a & 0x40)               ^ 0x9a00 & -(a & 0x80)
    return c ^ (hi >>> 8)
    }

    static public func inv(a: Int64): Int64 {
    a &= 0xff
    let a2: Int64 = sqr(a)
    // a^2
    let a4: Int64 = sqr(a2)
    // a^4
    let a8: Int64 = sqr(a4)
    // a^8
    let a6: Int64 = mul(a4, a2)
    // a^6
    let a14: Int64 = mul(a8, a6)
    // a^14
    let a28: Int64 = sqr(a14)
    // a^28
    let a56: Int64 = sqr(a28)
    // a^56
    let a112: Int64 = sqr(a56)
    // a^112
    let a126: Int64 = mul(a112, a14)
    // a^126
    let a252: Int64 = sqr(a126)
    // a^252
    let a254: Int64 = mul(a252, a2)
    // a^254 = a^-1
    return a254
    }

    static public func mulFx8(s: Int64, v: Int64): Int64 {
    s &= 0xff
    let acc: Int64 = v & -((long)(s & 1))
    for (k in 0..8) {
        let hi: Int64 = (v >>> 7) & 0x0101010101010101L
        v = ((v << 1) & 0xfefefefefefefefeL) ^ (hi * 0x1bL)
        acc ^= v & -((long)((s >>> k) & 1))
    }
    return acc
    }

}