// ECPair.cj — 自动翻译
// 源: org.bouncycastle.crypto.ec.ECPair
// 模块: bouncycastle::crypto::ec

use bouncycastle::math::ec::ECPoint

class ECPair {

    public func getX(): ECPoint {
    return x
    }

    public func getY(): ECPoint {
    return y
    }

    public func equals(other: ECPair): Bool {
    return other.getX().equals(getX()) && other.getY().equals(getY())
    }

    public func hashCode(): Int64 {
    return x.hash() + 37 * y.hash()
    }

}