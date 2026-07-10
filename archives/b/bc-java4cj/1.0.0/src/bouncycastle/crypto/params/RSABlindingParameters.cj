// RSABlindingParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.RSABlindingParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use std::math

class RSABlindingParameters {

    public func getPublicKey(): RSAKeyParameters {
    return publicKey
    }

    public func getBlindingFactor(): BigInt {
    return blindingFactor
    }

}