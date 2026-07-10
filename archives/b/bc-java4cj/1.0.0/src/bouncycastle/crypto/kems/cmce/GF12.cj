// GF12.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.cmce.GF12
// 模块: bouncycastle::crypto::kems::cmce

use bouncycastle::math::raw::Interleave

class GF12 {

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
        for (j in 0..poly.size - 1) {
            temp[i - length + poly[j]] ^= temp_i
        }
        {
                // NOTE: Safe because gf_reduce allows up to 24 bits, but gf_mul_ext(_par) only produces 23.
                temp[i - length] ^= temp_i << 1;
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
        for (j in 0..poly.size -1) {
            temp[i - length + poly[j]] ^= temp_i
        }
        {
                // NOTE: Safe because gf_reduce allows up to 24 bits, but gf_sq_ext only produces 23.
                temp[i - length] ^= temp_i << 1;
            }
        i--
    }
    for (i in 0..length) {
        out[i] = gf_reduce(temp[i])
    }
    }

    public func gf_frac(den: Int16, num: Int16): Int16 {
    return gf_mul(gf_inv(den), num)
    }

    public func gf_inv(input: Int16): Int16 {
    var tmp_11: Int16
    var tmp_1111: Int16
    let out: Int16 = input
    out = gf_sq(out)
    tmp_11 = gf_mul(out, input)
    // 11
    out = gf_sq(tmp_11)
    out = gf_sq(out)
    tmp_1111 = gf_mul(out, tmp_11)
    // 1111
    out = gf_sq(tmp_1111)
    out = gf_sq(out)
    out = gf_sq(out)
    out = gf_sq(out)
    out = gf_mul(out, tmp_1111)
    // 11111111
    out = gf_sq(out)
    out = gf_sq(out)
    out = gf_mul(out, tmp_11)
    // 1111111111
    out = gf_sq(out)
    out = gf_mul(out, input)
    // 11111111111
    return gf_sq(out)
    // 111111111110
    }

    public func gf_mul(left: Int16, right: Int16): Int16 {
    let x: Int64 = left
    let y: Int64 = right
    let z: Int64 = x * (y & 1)
    for (i in 0..12) {
        z ^= x * (y & (1 << i))
    }
    return gf_reduce(z)
    }

    public func gf_mul_ext(left: Int16, right: Int16): Int64 {
    let x: Int64 = left, y = right
    let z: Int64 = x * (y & 1)
    for (i in 0..12) {
        z ^= x * (y & (1 << i))
    }
    return z
    }

    public func gf_mul_ext_par(left0: Int16, right0: Int16, left1: Int16, right1: Int16): Int64 {
    let x0: Int64 = left0, y0 = right0, x1 = left1, y1 = right1
    let z0: Int64 = x0 * (y0 & 1)
    let z1: Int64 = x1 * (y1 & 1)
    for (i in 0..12) {
        z0 ^= x0 * (y0 & (1 << i))
        z1 ^= x1 * (y1 & (1 << i))
    }
    return z0 ^ z1
    }

    public func gf_reduce(x: Int64): Int16 {
    //        assert (x >>> 24) == 0;
    let u0: Int64 = x & 0x00000FFF
    let u1: Int64 = x >>> 12
    let u2: Int64 = (x & 0x001FF000) >>> 9
    let u3: Int64 = (x & 0x00E00000) >>> 18
    let u4: Int64 = x >>> 21
    return (u0 ^ u1 ^ u2 ^ u3 ^ u4).toInt16()
    }

    public func gf_sq(input: Int16): Int16 {
    let z: Int64 = Interleave.expand16to32(input)
    return gf_reduce(z)
    }

    public func gf_sq_ext(input: Int16): Int64 {
    return Interleave.expand16to32(input)
    }

}