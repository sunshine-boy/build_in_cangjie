// MayoParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mayo.MayoParameters
// 模块: bouncycastle::pqc::crypto::mayo

class MayoParameters {

    public func getName(): String {
    return name
    }

    public func getN(): Int64 {
    return n
    }

    public func getM(): Int64 {
    return m
    }

    public func getMVecLimbs(): Int64 {
    return mVecLimbs
    }

    public func getO(): Int64 {
    return o
    }

    public func getV(): Int64 {
    return v
    }

    public func getACols(): Int64 {
    return ACols
    }

    public func getK(): Int64 {
    return k
    }

    public func getMBytes(): Int64 {
    return mBytes
    }

    public func getOBytes(): Int64 {
    return OBytes
    }

    public func getVBytes(): Int64 {
    return vBytes
    }

    public func getRBytes(): Int64 {
    return rBytes
    }

    public func getP1Bytes(): Int64 {
    return P1Bytes
    }

    public func getP2Bytes(): Int64 {
    return P2Bytes
    }

    public func getCskBytes(): Int64 {
    return cskBytes
    }

    public func getCpkBytes(): Int64 {
    return cpkBytes
    }

    public func getSigBytes(): Int64 {
    return sigBytes
    }

    public func getFTail(): Array<Int64> {
    return fTail
    }

    public func getSaltBytes(): Int64 {
    return saltBytes
    }

    public func getDigestBytes(): Int64 {
    return digestBytes
    }

    public func getPkSeedBytes(): Int64 {
    return pkSeedBytes
    }

    public func getSkSeedBytes(): Int64 {
    return skSeedBytes
    }

    public func getP1Limbs(): Int64 {
    return ((v * (v + 1)) >> 1) * mVecLimbs
    }

    public func getP2Limbs(): Int64 {
    return v * o * mVecLimbs
    }

    public func getP3Limbs(): Int64 {
    return ((o * (o + 1)) >> 1) * mVecLimbs
    }

}