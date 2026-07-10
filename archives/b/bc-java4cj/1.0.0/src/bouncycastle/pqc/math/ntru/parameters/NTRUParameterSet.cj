// NTRUParameterSet.cj — 自动翻译
// 源: org.bouncycastle.pqc.math.ntru.parameters.NTRUParameterSet
// 模块: bouncycastle::pqc::math::ntru::parameters

use bouncycastle::pqc::math::ntru::Polynomial

class for {

    public func n(): Int64 {
    return n
    }

    public func logQ(): Int64 {
    return logQ
    }

    public func q(): Int64 {
    return 1 << logQ
    }

    public func seedBytes(): Int64 {
    return seedBytes
    }

    public func prfKeyBytes(): Int64 {
    return prfKeyBytes
    }

    public func sharedKeyBytes(): Int64 {
    return sharedKeyBytes
    }

    public func sampleIidBytes(): Int64 {
    return n - 1
    }

    public func sampleFixedTypeBytes(): Int64 {
    return (30 * (n - 1) + 7) / 8
    }

    public func packDegree(): Int64 {
    return n - 1
    }

    public func packTrinaryBytes(): Int64 {
    return (packDegree() + 4) / 5
    }

    public func owcpaMsgBytes(): Int64 {
    return 2 * packTrinaryBytes()
    }

    public func owcpaPublicKeyBytes(): Int64 {
    return (logQ * packDegree() + 7) / 8
    }

    public func owcpaSecretKeyBytes(): Int64 {
    return 2 * packTrinaryBytes() + owcpaPublicKeyBytes()
    }

    public func owcpaBytes(): Int64 {
    return (logQ * packDegree() + 7) / 8
    }

    public func ntruPublicKeyBytes(): Int64 {
    return owcpaPublicKeyBytes()
    }

    public func ntruSecretKeyBytes(): Int64 {
    return owcpaSecretKeyBytes() + prfKeyBytes
    }

    public func ntruCiphertextBytes(): Int64 {
    return owcpaBytes()
    }

}