// GF13.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.cmce.GF13
// 模块: bouncycastle::crypto::kems::cmce

use bouncycastle::math::raw::Interleave

class GF13 {

    public func gf_mul_poly(length: Int64, poly: Array<Int64>, out: Array<Int16>, left: Array<Int16>, right: Array<Int16>, temp: Array<Int64>) {
    temp[0] = gf_mul_ext(left[0], right[0])
    for (i in 0..length) {
        temp[i + i - 1] = 0
        let left_i: Int16 = left[i]
        let right_i: Int16 = right[i]
        for (j in 0..i) {
            temp[i + j] ^= gf_mul_ext_par(left_i, right[j], left[j], right_i)
        }
        temp[i + i] = gf_mul_ext(left_i, right_i)
    }
    var i = (length - 1) * 2
    while (i >= length) {
        let temp_i: Int64 = temp[i]
        for (j in 0..poly.size) {
            temp[i - length + poly[j]] ^= temp_i
        }
        i--
    }
    for (i in 0..length) {
        out[i] = gf_reduce(temp[i])
    }
    }

    public func gf_sqr_poly(length: Int64, poly: Array<Int64>, out: Array<Int16>, input: Array<Int16>, temp: Array<Int64>) {
    temp[0] = gf_sq_ext(input[0])
    for (i in 0..length) {
        temp[i + i - 1] = 0
        temp[i + i] = gf_sq_ext(input[i])
    }
    var i = (length - 1) * 2
    while (i >= length) {
        let temp_i: Int64 = temp[i]
        for (j in 0..poly.size) {
            temp[i - length + poly[j]] ^= temp_i
        }
        i--
    }
    for (i in 0..length) {
        out[i] = gf_reduce(temp[i])
    }
    }

    public func gf_frac(den: Int16, num: Int16): Int16 {
    var tmp_11: Int16
    var tmp_1111: Int16
    var out: Int16
    tmp_11 = gf_sqmul(den, den)
    // ^11
    tmp_1111 = gf_sq2mul(tmp_11, tmp_11)
    // ^1111
    out = gf_sq2(tmp_1111)
    out = gf_sq2mul(out, tmp_1111)
    // ^11111111
    out = gf_sq2(out)
    out = gf_sq2mul(out, tmp_1111)
    // ^111111111111
    return gf_sqmul(out, num)
    // ^1111111111110 = ^-1
    }

    public func gf_inv(den: Int16): Int16 {
    return gf_frac(den, (short)1)
    }

    public func gf_mul(in0: Int16, in1: Int16): Int16 {
    let x: Int64 = in0
    let y: Int64 = in1
    let z: Int64 = x * (y & 1)
    for (i in 0..13) {
        z ^= x * (y & (1 << i))
    }
    return gf_reduce(z)
    }

    public func gf_mul_ext(in0: Int16, in1: Int16): Int64 {
    let x: Int64 = in0, y = in1
    let z: Int64 = x * (y & 1)
    for (i in 0..13) {
        z ^= x * (y & (1 << i))
    }
    return z
    }

    public func gf_mul_ext_par(in0: Int16, in1: Int16, in2: Int16, in3: Int16): Int64 {
    let x0: Int64 = in0, y0 = in1, x1 = in2, y1 = in3
    let z0: Int64 = x0 * (y0 & 1)
    let z1: Int64 = x1 * (y1 & 1)
    for (i in 0..13) {
        z0 ^= x0 * (y0 & (1 << i))
        z1 ^= x1 * (y1 & (1 << i))
    }
    return z0 ^ z1
    }

    public func gf_reduce(x: Int64): Int16 {
    //        assert (x >>> 26) == 0;
    let u0: Int64 = x & 0x00001FFF
    let u1: Int64 = x >>> 13
    let t2: Int64 = (u1 << 4) ^ (u1 << 3) ^ (u1 << 1)
    let u2: Int64 = t2 >>> 13
    let u3: Int64 = t2 & 0x00001FFF
    let u4: Int64 = (u2 << 4) ^ (u2 << 3) ^ (u2 << 1)
    return (u0 ^ u1 ^ u2 ^ u3 ^ u4).toInt16()
    }

    public func gf_sq(input: Int16): Int16 {
    let z: Int64 = Interleave.expand16to32(input)
    return gf_reduce(z)
    }

    public func gf_sq_ext(input: Int16): Int64 {
    return Interleave.expand16to32(input)
    }

    public func gf_sq2(in: Int16): Int16 {
    let z1: Int64 = Interleave.expand16to32(in)
    in = gf_reduce(z1)
    let z2: Int64 = Interleave.expand16to32(in)
    return gf_reduce(z2)
    }

    public func gf_sqmul(in: Int16, m: Int16): Int16 {
    let t0: Int64 = in
    let t1: Int64 = m
    let x: Int64 = (t1 << 6) * (t0 & (1 << 6))
    t0 ^= t0 << 7
    x ^= (t1 << 0) * (t0 & 0x04001)
    x ^= (t1 << 1) * (t0 & 0x08002)
    x ^= (t1 << 2) * (t0 & 0x10004)
    x ^= (t1 << 3) * (t0 & 0x20008)
    x ^= (t1 << 4) * (t0 & 0x40010)
    x ^= (t1 << 5) * (t0 & 0x80020)
    var t: Int64
    t  = x & 0x0000001FFC000000L
    x ^= (t >>> 18) ^ (t >>> 20) ^ (t >>> 24) ^ (t >>> 26)
    return gf_reduce((int)x & 0x03FFFFFF)
    }

    public func gf_sq2mul(in: Int16, m: Int16): Int16 {
    let t0: Int64 = in
    let t1: Int64 = m
    let x: Int64 = (t1 << 18) * (t0 & (1 << 6))
    t0 ^= t0 << 21
    x ^= (t1 <<  0) * (t0 & (0x010000001L))
    x ^= (t1 <<  3) * (t0 & (0x020000002L))
    x ^= (t1 <<  6) * (t0 & (0x040000004L))
    x ^= (t1 <<  9) * (t0 & (0x080000008L))
    x ^= (t1 << 12) * (t0 & (0x100000010L))
    x ^= (t1 << 15) * (t0 & (0x200000020L))
    var t: Int64
    t  = x & 0x1FFFF80000000000L
    x ^= (t >>> 18) ^ (t >>> 20) ^ (t >>> 24) ^ (t >>> 26)
    t  = x & 0x000007FFFC000000L
    x ^= (t >>> 18) ^ (t >>> 20) ^ (t >>> 24) ^ (t >>> 26)
    return gf_reduce((int)x & 0x03FFFFFF)
    }

}