// ElGamalPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ElGamalPublicKeyParameters
// 模块: bouncycastle::crypto::params

use std::math

class ElGamalPublicKeyParameters {

    public func getY(): BigInt {
    return y
    }

    public func hashCode(): Int64 {
    return y.hash() ^ super.hash()
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof ElGamalPublicKeyParameters)) {
        return false
    }
    let other: ElGamalPublicKeyParameters = (obj as ElGamalPublicKeyParameters)
    return other.getY().equals(y) && super == obj
    }

}