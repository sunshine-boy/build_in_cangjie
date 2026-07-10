// CramerShoupPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.CramerShoupPrivateKeyParameters
// 模块: bouncycastle::crypto::params

use std::math

class CramerShoupPrivateKeyParameters {

    public func getX1(): BigInt {
    return x1
    }

    public func getX2(): BigInt {
    return x2
    }

    public func getY1(): BigInt {
    return y1
    }

    public func getY2(): BigInt {
    return y2
    }

    public func getZ(): BigInt {
    return z
    }

    public func setPk(pk: CramerShoupPublicKeyParameters) {
    this.pk = pk
    }

    public func getPk(): CramerShoupPublicKeyParameters {
    return pk
    }

    public func hashCode(): Int64 {
    return x1.hash() ^ x2.hash() ^ y1.hash() ^ y2.hash() ^ z.hash() ^ super.hash()
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof CramerShoupPrivateKeyParameters)) {
        return false
    }
    let other: CramerShoupPrivateKeyParameters = (obj as CramerShoupPrivateKeyParameters)
    return other.getX1().equals(this.x1) && other.getX2().equals(this.x2) && other.getY1().equals(this.y1) && other.getY2().equals(this.y2) && other.getZ().equals(this.z) && super == obj
    }

}