// BLSPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.BLSPrivateKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::bls::BLS12_381G1
use bouncycastle::util::BigIntegers
use std::math

class BLSPrivateKeyParameters {

    public func getSecret(): BigInt {
    return sk
    }

    public func getEncoded(): Array<Int8> {
    return BigIntegers.asUnsignedByteArray(32, sk)
    }

}