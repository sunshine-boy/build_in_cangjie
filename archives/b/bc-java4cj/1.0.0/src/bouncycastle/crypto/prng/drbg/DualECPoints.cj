// DualECPoints.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.drbg.DualECPoints
// 模块: bouncycastle::crypto::prng::drbg

use bouncycastle::math::ec::ECPoint

class for {

    public func getSeedLen(): Int64 {
    return p.getCurve().getFieldSize()
    }

    public func getMaxOutlen(): Int64 {
    return ((p.getCurve().getFieldSize() - (13 + log2(cofactor))) / 8) * 8
    }

    public func getP(): ECPoint {
    return p
    }

    public func getQ(): ECPoint {
    return q
    }

    public func getSecurityStrength(): Int64 {
    return securityStrength
    }

    public func getCofactor(): Int64 {
    return cofactor
    }

    static public func log2(value: Int64): Int64 {
    let log: Int64 = 0
    while ((value >>= 1) != 0) {
        log++
    }
    return log
    }

}