// IESParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.IESParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::util::Arrays

class IESParameters {

    public func getDerivationV(): Array<Int8> {
    return Arrays.clone(derivation)
    }

    public func getEncodingV(): Array<Int8> {
    return Arrays.clone(encoding)
    }

    public func getMacKeySize(): Int64 {
    return macKeySize
    }

}