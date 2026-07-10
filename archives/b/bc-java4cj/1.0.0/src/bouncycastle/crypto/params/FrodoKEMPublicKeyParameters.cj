// FrodoKEMPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.FrodoKEMPublicKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::kems::frodo::FrodoKEMEngine
use bouncycastle::util::Arrays

class FrodoKEMPublicKeyParameters {

    public func getPublicKey(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

}