// CMCEParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.cmce.CMCEParameters
// 模块: bouncycastle::pqc::crypto::cmce

use bouncycastle::pqc::crypto::KEMParameters

class CMCEParameters {

    public func getName(): String {
    return name
    }

    public func getM(): Int64 {
    return m
    }

    public func getN(): Int64 {
    return n
    }

    public func getT(): Int64 {
    return t
    }

    public func getMu(): Int64 {
    return (if((usePivots)) { 32 } else { 0 })
    }

    public func getNu(): Int64 {
    return (if((usePivots)) { 64 } else { 0 })
    }

    public func getSessionKeySize(): Int64 {
    return defaultKeySize
    }

}