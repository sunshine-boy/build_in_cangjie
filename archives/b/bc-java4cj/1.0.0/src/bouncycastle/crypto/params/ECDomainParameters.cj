// ECDomainParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ECDomainParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math

class ECDomainParameters {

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

    public func getHInv(): BigInt {
    if (hInv == null)        {
            hInv = BigIntegers.modOddInverseVar(n, h) {
    }
    return hInv
    }

    public func getSeed(): Array<Int8> {
    return Arrays.clone(seed)
    }

    public func equals(obj: Any): Bool {
    if (this == obj) {
        return true
    }
    if (!(obj instanceof ECDomainParameters)) {
        return false
    }
    let other: ECDomainParameters = (obj as ECDomainParameters)
    return this.curve == other.curve            && this.G == other.G            && this.n == other.n
    }

    public func hashCode(): Int64 {
    //        return Arrays.hashCode(new Object[]{ curve, G, n });
    let hc: Int64 = 4
    hc *= 257
    hc ^= curve.hash()
    hc *= 257
    hc ^= G.hash()
    hc *= 257
    hc ^= n.hash()
    return hc
    }

    public func validatePrivateScalar(d: BigInt): BigInt {
    if (null == d)        {
            throw new NullPointerException("Scalar cannot be null") {
    }
    if (d.compareTo(ECConstants.ONE) < 0  || (d.compareTo(getN()) >= 0))        {
            throw new IllegalArgumentException("Scalar is not in the interval [1, n - 1]") {
    }
    return d
    }

    public func validatePublicPoint(q: ECPoint): ECPoint {
    return validatePublicPoint(getCurve(), q)
    }

}