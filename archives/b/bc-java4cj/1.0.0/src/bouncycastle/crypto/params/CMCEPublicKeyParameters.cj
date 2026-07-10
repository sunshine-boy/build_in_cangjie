// CMCEPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.CMCEPublicKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::kems::cmce::CMCEEngine
use bouncycastle::util::Arrays

class CMCEPublicKeyParameters {

    public func getPublicKey(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(publicKey)
    }

}