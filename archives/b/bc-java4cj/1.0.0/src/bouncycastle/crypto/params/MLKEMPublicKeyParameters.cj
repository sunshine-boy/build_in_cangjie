// MLKEMPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::kems::mlkem::MLKEMEngine
use bouncycastle::util::Arrays

class MLKEMPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return getEncoded(t, rho)
    }

    public func getRho(): Array<Int8> {
    return Arrays.clone(rho)
    }

    public func getT(): Array<Int8> {
    return Arrays.clone(t)
    }

}