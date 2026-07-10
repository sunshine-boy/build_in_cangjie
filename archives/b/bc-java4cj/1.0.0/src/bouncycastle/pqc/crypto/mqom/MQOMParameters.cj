// MQOMParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mqom.MQOMParameters
// 模块: bouncycastle::pqc::crypto::mqom

class MQOMParameters {

    public func getName(): String {
    return name
    }

    public func getSecurityBits(): Int64 {
    return securityBits
    }

    public func getBaseFieldLog2(): Int64 {
    return baseFieldLog2
    }

    public func getExtFieldLog2(): Int64 {
    return extFieldLog2
    }

    public func getMu(): Int64 {
    return extFieldLog2 / baseFieldLog2
    }

    public func getMqN(): Int64 {
    return mqN
    }

    public func getMqM(): Int64 {
    return mqM
    }

    public func getTau(): Int64 {
    return tau
    }

    public func getNbEvalsLog(): Int64 {
    return nbEvalsLog
    }

    public func getNbEvals(): Int64 {
    return 1 << nbEvalsLog
    }

    public func getFullTreeSize(): Int64 {
    return (1 << (nbEvalsLog + 1)) - 1
    }

    public func getEta(): Int64 {
    return eta
    }

    public func getW(): Int64 {
    return w
    }

    public func getTradeoff(): Int64 {
    return tradeoff
    }

    public func getVariant(): Int64 {
    return variant
    }

    public func getSeedSize(): Int64 {
    return securityBits / 8
    }

    public func getSaltSize(): Int64 {
    return securityBits / 8
    }

    public func getDigestSize(): Int64 {
    return 2 * securityBits / 8
    }

    public func getByteSizeFieldBase(num: Int64): Int64 {
    return (num * baseFieldLog2) / 8
    }

    public func getByteSizeFieldExt(num: Int64): Int64 {
    return (num * extFieldLog2) / 8
    }

    public func getPublicKeySize(): Int64 {
    return 2 * getSeedSize() + getByteSizeFieldExt(mqM / getMu())
    }

    public func getPrivateKeySize(): Int64 {
    return getPublicKeySize() + getByteSizeFieldBase(mqN)
    }

    public func getOpeningSize(): Int64 {
    return tau * (            getByteSizeFieldBase(mqN) - getSeedSize()                + nbEvalsLog * getSeedSize()                + getDigestSize())
    }

    public func getSignatureSize(): Int64 {
    return 4            + tau * getByteSizeFieldBase(eta * getMu())            + getSaltSize()            + 2 * getDigestSize()            + getOpeningSize()
    }

}