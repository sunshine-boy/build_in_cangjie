// BIKEParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.bike.BIKEParameters
// 模块: bouncycastle::pqc::legacy::bike

use bouncycastle::pqc::crypto::KEMParameters

class BIKEParameters {

    public func getR(): Int64 {
    return r
    }

    public func getRByte(): Int64 {
    return (r + 7) / 8
    }

    public func getLByte(): Int64 {
    return l / 8
    }

    public func getW(): Int64 {
    return w
    }

    public func getT(): Int64 {
    return t
    }

    public func getL(): Int64 {
    return l
    }

    public func getNbIter(): Int64 {
    return nbIter
    }

    public func getTau(): Int64 {
    return tau
    }

    public func getName(): String {
    return name
    }

    public func getSessionKeySize(): Int64 {
    return defaultKeySize
    }

}