// CMCEPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.CMCEPrivateKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::kems::cmce::CMCEEngine
use bouncycastle::util::Arrays

class CMCEPrivateKeyParameters {

    public func getPrivateKey(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

}