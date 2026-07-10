// SAKKEPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.SAKKEPublicKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::WNafUtil
use bouncycastle::util::encoders::Hex
use std::math

class encapsulates {

    static public func configureBasepoint(curve: ECCurve, x: BigInt, y: BigInt): ECPoint {
    let G: ECPoint = curve.createPoint(x, y)
    WNafUtil.configureBasepoint(G)
    return G
    }

    public func getIdentifier(): BigInt {
    return identifier
    }

    public func getZ(): ECPoint {
    return Z
    }

    public func getCurve(): ECCurve {
    return curve
    }

    public func getPoint(): ECPoint {
    return P
    }

    public func getPrime(): BigInt {
    return p
    }

    public func getQ(): BigInt {
    return q
    }

    public func getN(): Int64 {
    return n
    }

    public func getDigest(): Digest {
    return digest
    }

    public func getG(): BigInt {
    return g
    }

}