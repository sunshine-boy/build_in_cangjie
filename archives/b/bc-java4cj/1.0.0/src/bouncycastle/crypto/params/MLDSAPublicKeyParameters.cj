// MLDSAPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::signers::mldsa::MLDSAEngine
use bouncycastle::util::Arrays

class MLDSAPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return getEncoded(rho, t1)
    }

    public func getRho(): Array<Int8> {
    return Arrays.clone(rho)
    }

    public func getT1(): Array<Int8> {
    return Arrays.clone(t1)
    }

}