// HPS4096Polynomial.cj — 自动翻译
// 源: org.bouncycastle.pqc.math.ntru.HPS4096Polynomial
// 模块: bouncycastle::pqc::math::ntru

use bouncycastle::pqc::math::ntru::parameters::NTRUHPSParameterSet

class for {

    public func sqToBytes(len: Int64): Array<Int8> {
    let r: Array<Int8> = Array<Int8>(len)
    let q: Int64 = params.q()
    var i: Int64
    while (i < params.packDegree() / 2) {
        r[3 * i + 0] = (byte)(modQ((this.coeffs[2 * i + 0] & 0xffff), q) & 0xff)
        r[3 * i + 1] = (byte)((modQ((this.coeffs[2 * i + 0] & 0xffff), q) >>> 8) | ((modQ((this.coeffs[2 * i + 1] & 0xffff), q) & 0x0f) << 4))
        r[3 * i + 2] = (byte)((modQ((this.coeffs[2 * i + 1] & 0xffff), q) >>> 4))
        i++
    }
    return r
    }

    public func sqFromBytes(a: Array<Int8>) {
    var i: Int64
    while (i < params.packDegree() / 2) {
        this.coeffs[2 * i + 0] = (short)(((a[3 * i + 0] & 0xff) >>> 0) | (((short)(a[3 * i + 1] & 0xff) & 0x0f) << 8))
        this.coeffs[2 * i + 1] = (short)(((a[3 * i + 1] & 0xff) >>> 4) | (((short)(a[3 * i + 2] & 0xff) & 0xff) << 4))
        i++
    }
    this.coeffs[params.n() - 1] = 0
    }

}