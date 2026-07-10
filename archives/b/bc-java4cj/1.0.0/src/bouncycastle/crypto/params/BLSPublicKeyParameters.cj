// BLSPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.BLSPublicKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::bls::BLS12_381BasicScheme
use bouncycastle::crypto::bls::BLS12_381Serialization
use bouncycastle::math::ec::ECPoint

class BLSPublicKeyParameters {

    public func getPublicPoint(): ECPoint {
    return publicPoint
    }

    public func getEncoded(): Array<Int8> {
    return BLS12_381Serialization.compressG1(publicPoint)
    }

}