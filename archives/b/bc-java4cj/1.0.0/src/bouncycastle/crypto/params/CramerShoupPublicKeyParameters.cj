// CramerShoupPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.CramerShoupPublicKeyParameters
// 模块: bouncycastle::crypto::params

use std::math

class CramerShoupPublicKeyParameters {

    public func getC(): BigInt {
    return c
    }

    public func getD(): BigInt {
    return d
    }

    public func getH(): BigInt {
    return h
    }

    public func hashCode(): Int64 {
    return c.hash() ^ d.hash() ^ h.hash() ^ super.hash()
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof CramerShoupPublicKeyParameters)) {
        return false
    }
    let other: CramerShoupPublicKeyParameters = (obj as CramerShoupPublicKeyParameters)
    return other.getC().equals(c) && other.getD().equals(d) && other.getH().equals(h) && super == obj
    }

}