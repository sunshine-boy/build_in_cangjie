// SnovaParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.snova.SnovaParameters
// 模块: bouncycastle::pqc::crypto::snova

class SnovaParameters {

    public func getName(): String {
    return name
    }

    public func getV(): Int64 {
    return v
    }

    public func getO(): Int64 {
    return o
    }

    public func getL(): Int64 {
    return l
    }

    public func isSkIsSeed(): Bool {
    return skIsSeed
    }

    public func isPkExpandShake(): Bool {
    return pkExpandShake
    }

    public func getM(): Int64 {
    return o
    }

    public func getAlpha(): Int64 {
    return alpha
    }

    public func getPublicKeyLength(): Int64 {
    return SnovaKeyPairGenerator.publicSeedLength + ((o * o * o * lsq + 1) >>> 1)
    }

    public func getPrivateKeyLength(): Int64 {
    return ((lsq * (4 * o * alpha + o * (v * v + v * o + o * v) + v * o) + 1) >> 1)            + SnovaKeyPairGenerator.privateSeedLength + SnovaKeyPairGenerator.publicSeedLength
    }

    public func getN(): Int64 {
    return v + o
    }

    public func getLsq(): Int64 {
    return lsq
    }

    public func getSaltLength(): Int64 {
    return 16
    }

}