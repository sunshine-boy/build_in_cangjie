// DHPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DHPrivateKeyParameters
// 模块: bouncycastle::crypto::params

use std::math

class DHPrivateKeyParameters {

    public func getX(): BigInt {
    return x
    }

    public func hashCode(): Int64 {
    let params: DHParameters = getParameters()
    let y: BigInt = params.getG().modPow(x, params.getP())
    return y.hash() ^ super.hash()
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof DHPrivateKeyParameters)) {
        return false
    }
    let other: DHPrivateKeyParameters = (obj as DHPrivateKeyParameters)
    return other.getX().equals(this.x) && super == obj
    }

}