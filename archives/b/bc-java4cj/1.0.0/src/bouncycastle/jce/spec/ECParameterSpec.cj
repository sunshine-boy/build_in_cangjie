// ECParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jce.spec.ECParameterSpec
// 模块: bouncycastle::jce::spec

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math
use std::security

class ECParameterSpec {

    public func getCurve(): ECCurve {
    return curve
    }

    public func getG(): ECPoint {
    return G
    }

    public func getN(): BigInt {
    return n
    }

    public func getH(): BigInt {
    return h
    }

    public func getSeed(): Array<Int8> {
    return seed
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof ECParameterSpec)) {
        return false
    }
    let other: ECParameterSpec = (o as ECParameterSpec)
    return this.getCurve().equals(other.getCurve()) && this.getG().equals(other.getG())
    }

    public func hashCode(): Int64 {
    return this.getCurve().hashCode() ^ this.getG().hashCode()
    }

}