// CramerShoupParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.CramerShoupParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::util::Memoable
use std::math

class CramerShoupParameters {

    public func equals(obj: Any): Bool {
    if (!(obj instanceof CramerShoupParameters)) {
        return false
    }
    let pm: CramerShoupParameters = (obj as CramerShoupParameters)
    return (pm.getP().equals(p) && pm.getG1().equals(g1) && pm.getG2().equals(g2))
    }

    public func hashCode(): Int64 {
    return getP().hashCode() ^ getG1().hashCode() ^ getG2().hashCode()
    }

    public func getG1(): BigInt {
    return g1
    }

    public func getG2(): BigInt {
    return g2
    }

    public func getP(): BigInt {
    return p
    }

    public func getH(): Digest {
    return (((Memoable)H).copy() as Digest)
    }

}