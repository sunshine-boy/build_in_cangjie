// FrodoKEMPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.FrodoKEMPrivateKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::kems::frodo::FrodoKEMEngine
use bouncycastle::util::Arrays

class FrodoKEMPrivateKeyParameters {

    public func getPrivateKey(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

}