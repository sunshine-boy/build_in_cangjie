// ElGamalPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ElGamalPrivateKeyParameters
// 模块: bouncycastle::crypto::params

use std::math

class ElGamalPrivateKeyParameters {

    public func getX(): BigInt {
    return x
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof ElGamalPrivateKeyParameters)) {
        return false
    }
    let pKey: ElGamalPrivateKeyParameters = (obj as ElGamalPrivateKeyParameters)
    if (!pKey.getX().equals(x)) {
        return false
    }
    return super == obj
    }

    public func hashCode(): Int64 {
    let params: ElGamalParameters = getParameters()
    let y: BigInt = params.getG().modPow(x, params.getP())
    return y.hash() ^ super.hash()
    }

}