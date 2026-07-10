// ElGamalParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ElGamalParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use std::math

class ElGamalParameters {

    public func getP(): BigInt {
    return p
    }

    public func getG(): BigInt {
    return g
    }

    public func getL(): Int64 {
    return l
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof ElGamalParameters)) {
        return false
    }
    let pm: ElGamalParameters = (obj as ElGamalParameters)
    return pm.getP().equals(p) && pm.getG().equals(g) && pm.getL() == l
    }

    public func hashCode(): Int64 {
    return (getP().hashCode() ^ getG().hashCode()) + l
    }

}